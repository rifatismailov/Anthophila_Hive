// Package seclog — журнал подій безпеки для SIEM (Wazuh): кожна подія — рядок у форматі syslog
// ("Mmm dd hh:mm:ss <host> anthophila-hive: {json}"), у файл (агент Wazuh читає його як syslog) і / або на syslog-сервер
// (менеджер Wazuh, <remote><connection>syslog</connection>). Декодер і правила — deploy/wazuh/.
//
// Секрети (паролі, токени, ключі) сюди не потрапляють ніколи: лише хто, звідки, що і результат.
package seclog

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Severity — важливість (у Wazuh — рівень правила; тут — для syslog PRI і читача файлу).
const (
	Info     = "info"
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

// Event — подія. Назви полів — як у Wazuh (srcip, srcuser): частота «з тієї самої адреси» працює без перейменувань.
type Event struct {
	TS        string `json:"ts"`                  // RFC3339 UTC
	Event     string `json:"hive_event"`          // auth.login_failed, mirror.denied, user.created …
	Severity  string `json:"severity"`            // info | low | medium | high | critical
	Outcome   string `json:"outcome,omitempty"`   // success | failure
	User      string `json:"srcuser,omitempty"`   // хто (користувач Hive; для дзеркала — порожньо)
	SrcIP     string `json:"srcip,omitempty"`     // звідки
	Workspace string `json:"workspace,omitempty"` // простір
	Target    string `json:"target,omitempty"`    // ціль / дзеркало / об'єкт дії
	Path      string `json:"url,omitempty"`       // шлях запиту
	Detail    string `json:"detail,omitempty"`    // подробиці (без секретів)
	Host      string `json:"hive_host,omitempty"` // сервер Hive
}

// Logger — куди писати. Нульовий Logger нічого не пише.
type Logger struct {
	mu      sync.Mutex
	file    string
	f       *os.File
	size    int64
	maxSize int64
	keep    int
	host    string
	sys     chan string // рядки на syslog-сервер
	dropped int
}

var std = &Logger{}

// Default — журнал процесу.
func Default() *Logger { return std }

// Config — налаштування (зі змінних середовища: HIVE_SECLOG, HIVE_SYSLOG, HIVE_SECLOG_HOST).
type Config struct {
	File   string // файл журналу; "" — без файлу
	Syslog string // udp://host:514 | tcp://host:514; "" — без syslog
	Host   string // ім'я сервера в рядку; "" — os.Hostname
}

// FromEnv — налаштування зі змінних середовища; файл за замовчуванням — <data>/logs/security.log ("off" — вимкнено).
func FromEnv(data string) Config {
	c := Config{File: os.Getenv("HIVE_SECLOG"), Syslog: os.Getenv("HIVE_SYSLOG"), Host: os.Getenv("HIVE_SECLOG_HOST")}
	switch c.File {
	case "":
		c.File = filepath.Join(data, "logs", "security.log")
	case "off":
		c.File = ""
	}
	return c
}

// Setup — увімкнути журнал процесу.
func Setup(c Config) error {
	l := std
	l.mu.Lock()
	defer l.mu.Unlock()
	l.host = c.Host
	if l.host == "" {
		l.host, _ = os.Hostname()
	}
	l.host = strings.Map(func(r rune) rune {
		if r <= ' ' || r == ':' {
			return '-'
		}
		return r
	}, l.host)
	if l.host == "" {
		l.host = "hive"
	}
	l.maxSize, l.keep = 50<<20, 5
	if c.File != "" {
		if err := os.MkdirAll(filepath.Dir(c.File), 0o750); err != nil {
			return fmt.Errorf("security log: %w", err)
		}
		f, err := os.OpenFile(c.File, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return fmt.Errorf("security log: %w", err)
		}
		fi, _ := f.Stat()
		l.file, l.f = c.File, f
		if fi != nil {
			l.size = fi.Size()
		}
	}
	if c.Syslog != "" {
		network, addr, ok := strings.Cut(c.Syslog, "://")
		if !ok || (network != "udp" && network != "tcp") || addr == "" {
			return fmt.Errorf("HIVE_SYSLOG: want udp://host:514 or tcp://host:514, got %q", c.Syslog)
		}
		l.sys = make(chan string, 4096)
		go sender(network, addr, l.sys)
	}
	return nil
}

// Log — записати подію (не блокує запит: syslog — у фоні; файл — один рядок).
func Log(e Event) { std.Log(e) }

func (l *Logger) Log(e Event) {
	if l == nil {
		return
	}
	now := time.Now().UTC()
	if e.TS == "" {
		e.TS = now.Format(time.RFC3339)
	}
	if e.Severity == "" {
		e.Severity = Info
	}
	e.User, e.Detail, e.Target, e.Path = clean(e.User, 128), clean(e.Detail, 1024), clean(e.Target, 256), clean(e.Path, 512)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil && l.sys == nil {
		return
	}
	e.Host = l.host
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	// RFC 3164: попередній декодер Wazuh розбирає час, хост і програму; далі — JSON (декодер anthophila-hive)
	line := now.Format("Jan _2 15:04:05") + " " + l.host + " anthophila-hive: " + string(b)
	if l.f != nil {
		if l.size+int64(len(line))+1 > l.maxSize {
			l.rotate()
		}
		if n, err := l.f.WriteString(line + "\n"); err == nil {
			l.size += int64(n)
		}
	}
	if l.sys != nil {
		select {
		case l.sys <- fmt.Sprintf("<%d>", pri(e.Severity)) + line:
		default:
			l.dropped++ // syslog-сервер не встигає — запит не чекає; файл має все
		}
	}
}

// rotate — security.log -> .1 … .keep (агент Wazuh стежить за файлом за іменем і помічає заміну).
func (l *Logger) rotate() {
	l.f.Close()
	for i := l.keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", l.file, i), fmt.Sprintf("%s.%d", l.file, i+1))
	}
	os.Rename(l.file, l.file+".1")
	f, err := os.OpenFile(l.file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		l.f = nil
		return
	}
	l.f, l.size = f, 0
}

// pri — authpriv (10) * 8 + важливість syslog.
func pri(sev string) int {
	s := map[string]int{Critical: 2, High: 3, Medium: 4, Low: 5, Info: 6}[sev]
	if s == 0 {
		s = 6
	}
	return 10*8 + s
}

func sender(network, addr string, ch <-chan string) {
	var c net.Conn
	for line := range ch {
		for try := 0; try < 2; try++ {
			if c == nil {
				var err error
				if c, err = net.DialTimeout(network, addr, 5*time.Second); err != nil {
					c = nil
					time.Sleep(2 * time.Second)
					continue
				}
			}
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte(line + "\n")); err != nil {
				c.Close()
				c = nil
				continue
			}
			break
		}
	}
}

// clean — без керівних символів (рядок журналу не розривається і не підробляється), не довше n.
func clean(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= n {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}

// FromAudit — подія з запису журналу Hive (store.Audit): кожна дія потрапляє в SIEM, важливі — з власною назвою.
func FromAudit(ws, who, action, detail string) Event {
	if ws == "*" {
		ws = ""
	}
	e := Event{Event: "audit." + action, Severity: Low, User: who, Workspace: ws, Detail: detail, Outcome: "success"}
	low := strings.ToLower(detail)
	failed := strings.Contains(low, "error") || strings.Contains(low, "fail") || strings.Contains(low, "refused") || strings.Contains(low, "denied")
	switch action {
	case "login":
		e.Event, e.Severity, e.SrcIP, e.Detail = "auth.login", Low, detail, ""
	case "login-failed":
		e.Event, e.Severity, e.Outcome, e.SrcIP, e.Detail = "auth.login_failed", Medium, "failure", detail, ""
	case "user":
		e.Severity = High
		switch {
		case strings.HasPrefix(detail, "add "):
			e.Event = "user.created"
		case strings.HasPrefix(detail, "role "):
			e.Event = "user.role_changed"
		case strings.Contains(detail, "disabled=true"):
			e.Event = "user.disabled"
		case strings.Contains(detail, "disabled=false"):
			e.Event = "user.enabled"
		case strings.HasPrefix(detail, "reset password") || strings.HasPrefix(detail, "password of"):
			e.Event = "user.password_reset"
		case detail == "changed own password":
			e.Event, e.Severity = "user.password_changed", Medium
		case strings.HasPrefix(detail, "TOTP false"):
			e.Event = "user.totp_disabled"
		case strings.HasPrefix(detail, "TOTP"):
			e.Event, e.Severity = "user.totp_enabled", Medium
		default:
			e.Event = "user.changed"
		}
	case "keystore":
		e.Event, e.Severity = "keystore.changed", High
	case "secret":
		e.Event, e.Severity = "secret.changed", High
	case "key":
		e.Event, e.Severity = "key.created", High
	case "target":
		e.Event, e.Severity = "target.changed", High
	case "create":
		e.Event, e.Severity = "workspace.created", High
	case "publish":
		e.Event, e.Severity = "publish", Low
		if strings.Contains(detail, "PUBLIC") {
			e.Event, e.Severity = "publish.public_allowed", High
		}
	case "feeds":
		e.Event = "feeds"
	case "lab":
		e.Event = "lab.run"
		if strings.HasSuffix(detail, "RED") {
			e.Severity, e.Outcome = Medium, "failure"
		}
	case "lab-set":
		e.Event, e.Severity = "lab.set_changed", Medium
	case "download":
		e.Event = "release.download"
	}
	if failed && e.Outcome == "success" && action != "login" {
		e.Outcome = "failure"
		if e.Severity == Low || e.Severity == Info {
			e.Severity = Medium
		}
	}
	return e
}
