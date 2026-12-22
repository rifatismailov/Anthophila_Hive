// Package seclog — журнал подій безпеки для SIEM (Wazuh).
//
// Файл (SECURITY_LOG_PATH; у контейнері /var/log/app/security.json) — NDJSON: одна подія = один об'єкт JSON
// у рядку, без префікса; агент Wazuh читає його як <log_format>json</log_format>. Syslog (HIVE_SYSLOG) отримує
// той самий JSON з заголовком RFC 3164 ("Mmm dd hh:mm:ss <host> anthophila-hive: {json}"). Декодер і правила —
// deploy/wazuh/. Схема рядка — Record (у шарі DTO — dto.SecurityEventLog).
//
// Секрети (паролі, токени, ключі, cookie, Authorization) сюди не потрапляють: Log очищає повідомлення і
// metadata (Sanitize) — навіть якщо викликач передав зайве.
package seclog

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// AppName — app_name кожної події.
const AppName = "anthophila-hive"

// Severity — важливість події (у Wazuh — рівень правила; metadata.severity).
const (
	Info     = "info"
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

// Level — рівень рядка журналу (поле level).
const (
	LevelInfo     = "INFO"
	LevelWarn     = "WARN"
	LevelCritical = "CRITICAL"
)

// Event — подія (те, що передають викликачі; у файл іде Record).
type Event struct {
	TS        string         // RFC3339 UTC; "" — зараз
	Event     string         // event_type: auth.login_failed, mirror.denied, http.forbidden …
	Severity  string         // info | low | medium | high | critical
	Level     string         // INFO | WARN | CRITICAL; "" — з Severity
	Outcome   string         // success | failure
	User      string         // user_id: хто (користувач Hive; для дзеркала — порожньо)
	SrcIP     string         // client_ip: звідки
	Method    string         // метод HTTP
	Path      string         // endpoint: шлях запиту (без query)
	Status    int            // status_code відповіді (0 — не HTTP)
	Workspace string         // простір
	Target    string         // ціль / дзеркало / об'єкт дії
	Detail    string         // message: подробиці (без секретів)
	Meta      map[string]any // додатково (очищується: ключі з паролями / токенами — [REDACTED])
}

// Record — рядок журналу (схема для Wazuh). Усі поля є в кожному рядку: правила не залежать від їхньої наявності.
type Record struct {
	Timestamp  string         `json:"timestamp"`   // RFC3339 UTC з мілісекундами
	AppName    string         `json:"app_name"`    // anthophila-hive
	Level      string         `json:"level"`       // INFO | WARN | CRITICAL
	EventType  string         `json:"event_type"`  // auth.login_failed, http.forbidden …
	UserID     string         `json:"user_id"`     // користувач Hive ("" — без входу)
	ClientIP   string         `json:"client_ip"`   // адреса клієнта
	Method     string         `json:"method"`      // GET / POST ("" — не HTTP)
	Endpoint   string         `json:"endpoint"`    // шлях без query
	StatusCode int            `json:"status_code"` // код відповіді (0 — не HTTP)
	Message    string         `json:"message"`     // що сталося (очищено)
	Metadata   map[string]any `json:"metadata"`    // severity, outcome, workspace, target, host і додаткове (очищено)
}

// LevelOf — рівень з важливості: info / low — INFO, medium / high — WARN, critical — CRITICAL.
func LevelOf(sev string) string {
	switch sev {
	case Critical:
		return LevelCritical
	case Medium, High:
		return LevelWarn
	}
	return LevelInfo
}

// RecordOf — рядок журналу з події (очищений; host — сервер Hive).
func RecordOf(e Event, host string, now time.Time) Record {
	if e.Severity == "" {
		e.Severity = Info
	}
	lvl := e.Level
	if lvl != LevelInfo && lvl != LevelWarn && lvl != LevelCritical {
		lvl = LevelOf(e.Severity)
	}
	ts := e.TS
	if ts == "" {
		ts = now.UTC().Format("2006-01-02T15:04:05.000Z07:00")
	}
	endpoint, _, _ := strings.Cut(e.Path, "?")
	meta := map[string]any{"severity": e.Severity}
	for k, v := range Sanitize(e.Meta) {
		meta[k] = v
	}
	for k, v := range map[string]string{"outcome": e.Outcome, "workspace": clean(e.Workspace, 128), "target": clean(Redact(e.Target), 256), "host": host} {
		if v != "" {
			meta[k] = v
		}
	}
	return Record{Timestamp: ts, AppName: AppName, Level: lvl, EventType: clean(e.Event, 128), UserID: clean(e.User, 128),
		ClientIP: clean(e.SrcIP, 64), Method: clean(e.Method, 16), Endpoint: clean(endpoint, 512), StatusCode: e.Status,
		Message: clean(Redact(e.Detail), 1024), Metadata: meta}
}

// ---------------------------------------------------------------- очищення

// sensitiveKey — ключ metadata, значення якого не пишеться ніколи.
func sensitiveKey(k string) bool {
	k = strings.ToLower(strings.NewReplacer("-", "_", " ", "_").Replace(k))
	for _, s := range []string{"pass", "pwd", "token", "secret", "totp", "otp", "csrf", "authorization", "cookie",
		"session", "credential", "private", "apikey", "api_key", "signature"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return k == "key" || k == "auth" || strings.HasSuffix(k, "_key")
}

var redactions = []struct {
	re   *regexp.Regexp
	with string
}{
	// password=…, token: …, "secret":"…" (значення до пробілу, коми або в лапках)
	{regexp.MustCompile(`(?i)(\b(?:password|passwd|passphrase|pass|pwd|token|secret|api[_-]?key|authorization|cookie|session|csrf|totp)"?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), `$1 [REDACTED]`},
	// токени GitHub / GitLab / Forgejo, JWT
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})`), `[REDACTED]`},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), `[REDACTED]`},
	// облікові дані в адресі: https://user:pass@host
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), `${1}[REDACTED]@`},
	// PII: адреси e-mail (git@host — адреса сервера git, не людина)
	{regexp.MustCompile(`\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b`), `[EMAIL]`},
}

// Redact — рядок без паролів, токенів, облікових даних в адресах і e-mail.
func Redact(s string) string {
	for _, r := range redactions {
		if r.with == "[EMAIL]" {
			s = r.re.ReplaceAllStringFunc(s, func(m string) string {
				if strings.HasPrefix(m, "git@") {
					return m
				}
				return "[EMAIL]"
			})
			continue
		}
		s = r.re.ReplaceAllString(s, r.with)
	}
	return s
}

// Sanitize — копія metadata: значення чутливих ключів — [REDACTED], рядки — без секретів і керівних символів,
// вкладеність — до 3 рівнів, не більше 32 ключів.
func Sanitize(m map[string]any) map[string]any { return sanitize(m, 0) }

func sanitize(m map[string]any, depth int) map[string]any {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]any{}
	for i, k := range keys {
		if i == 32 {
			out["_truncated"] = true
			break
		}
		name := clean(k, 64)
		if sensitiveKey(k) {
			out[name] = "[REDACTED]"
			continue
		}
		out[name] = sanitizeValue(m[k], depth)
	}
	return out
}

func sanitizeValue(v any, depth int) any {
	switch x := v.(type) {
	case nil, bool, int, int32, int64, uint, uint32, uint64, float32, float64:
		return x
	case string:
		return clean(Redact(x), 512)
	case []string:
		out := make([]string, 0, len(x))
		for i, s := range x {
			if i == 32 {
				break
			}
			out = append(out, clean(Redact(s), 256))
		}
		return out
	case map[string]any:
		if depth >= 2 {
			return "[nested]"
		}
		return sanitize(x, depth+1)
	case map[string]string:
		if depth >= 2 {
			return "[nested]"
		}
		m := make(map[string]any, len(x))
		for k, s := range x {
			m[k] = s
		}
		return sanitize(m, depth+1)
	case error:
		return clean(Redact(x.Error()), 512)
	case fmt.Stringer:
		return clean(Redact(x.String()), 512)
	}
	return clean(Redact(fmt.Sprint(v)), 256)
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

// Config — налаштування (зі змінних середовища: SECURITY_LOG_PATH або HIVE_SECLOG, HIVE_SYSLOG, HIVE_SECLOG_HOST).
type Config struct {
	File   string // файл журналу; "" — без файлу
	Syslog string // udp://host:514 | tcp://host:514; "" — без syslog
	Host   string // ім'я сервера в рядку; "" — os.Hostname
}

// FromEnv — налаштування зі змінних середовища. Файл: SECURITY_LOG_PATH (у образі Docker —
// /var/log/app/security.json), інакше HIVE_SECLOG (стара назва), інакше <data>/logs/security.json; "off" — вимкнено.
func FromEnv(data string) Config {
	c := Config{File: os.Getenv("SECURITY_LOG_PATH"), Syslog: os.Getenv("HIVE_SYSLOG"), Host: os.Getenv("HIVE_SECLOG_HOST")}
	if c.File == "" {
		c.File = os.Getenv("HIVE_SECLOG")
	}
	switch c.File {
	case "":
		c.File = filepath.Join(data, "logs", "security.json")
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil && l.sys == nil {
		return
	}
	b, err := json.Marshal(RecordOf(e, l.host, now))
	if err != nil {
		return
	}
	if l.f != nil {
		if l.size+int64(len(b))+1 > l.maxSize {
			l.rotate()
		}
		if l.f != nil {
			if n, err := l.f.Write(append(b, '\n')); err == nil {
				l.size += int64(n)
			}
		}
	}
	if l.sys != nil {
		// RFC 3164: попередній декодер Wazuh розбирає час, хост і програму; далі — той самий JSON
		line := now.Format("Jan _2 15:04:05") + " " + l.host + " " + AppName + ": " + string(b)
		sev := e.Severity
		if e.Level == LevelCritical {
			sev = Critical
		}
		select {
		case l.sys <- fmt.Sprintf("<%d>", pri(sev)) + line:
		default:
			l.dropped++ // syslog-сервер не встигає — запит не чекає; файл має все
		}
	}
}

// rotate — security.json -> .1 … .keep (агент Wazuh стежить за файлом за іменем і помічає заміну).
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
