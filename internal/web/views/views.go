// Package views — подання веб-інтерфейсу: html/template (вбудовані шаблони), спільна рамка сторінки (Page),
// статичні файли і прості HTML-відповіді дзеркала. Шаблони бачать лише View DTO (internal/dto) і готові звіти
// перевірок; моделей сховища й конфігурації тут немає.
package views

import (
	"embed"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Page — спільні дані сторінки (рамка layout.html) і дані самої сторінки (Data — …View з dto).
type Page struct {
	Title    string
	CSRF     string
	WS       *dto.WorkspaceView
	All      []string // усі простори
	Flash    string
	Error    string
	Tools    bool // DocScan yara / yarac задано
	Data     any
	KeePass  bool // у формі потрібне поле пароля KeePassXC
	Keystore bool // у формі потрібне поле пароля сховища ключів Hive
	User     *dto.UserView
	Can      map[string]bool // editor / reviewer / publisher / admin
	Path     string          // поточна сторінка (активний пункт навігації)
	KeysOK   bool            // пароль сховища ключів задано
	Now      time.Time
	Version  string
}

// Renderer — шаблони сторінок.
type Renderer struct{ tpl *template.Template }

// New — розібрати вбудовані шаблони.
func New() (*Renderer, error) {
	funcs := template.FuncMap{
		"short": func(s string) string {
			if len(s) > 8 {
				return s[:8]
			}
			return s
		},
		"join":      strings.Join,
		"pin":       vendor.ShowPin,
		"add":       func(a, b int) int { return a + b },
		"q":         url.QueryEscape,
		"keyid":     KeyID,
		"ts":        func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") },
		"lower":     strings.ToLower,
		"list4":     func(a ...any) []any { return a },
		"mb":        func(b int64) float64 { return float64(b) / 1e6 },
		"utc":       func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04Z") },
		"hasPrefix": strings.HasPrefix,
		"docAnchor": DocAnchor,
	}
	tpl, err := template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Renderer{tpl: tpl}, nil
}

// Render — сторінка name (шаблон) з рамкою p.
func (v *Renderer) Render(w http.ResponseWriter, name string, p Page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := v.tpl.ExecuteTemplate(w, name, p); err != nil {
		fmt.Fprintf(os.Stderr, "template %s: %v\n", name, err)
	}
}

// Static — /static/… (стиль).
func Static() http.Handler { return http.FileServer(http.FS(assets)) }

// StaticFS — вбудовані файли (для тестів).
func StaticFS() fs.FS { return assets }

// KeyID — короткий id публічного ключа ("—" — не ключ).
func KeyID(pub string) string {
	k, err := manifest.ParseKey(pub)
	if err != nil {
		return "—"
	}
	return manifest.KeyID(k)
}

// DocAnchor — розділ документації для сторінки (кнопка «? документація» у верхній смузі).
func DocAnchor(path string) string {
	switch {
	case path == "/" || strings.HasPrefix(path, "/cycle"):
		return "state"
	case strings.HasPrefix(path, "/sources") || path == "/report" || strings.HasPrefix(path, "/forge"):
		return "sources"
	case strings.HasPrefix(path, "/rules") || strings.HasPrefix(path, "/critical"):
		return "rules"
	case strings.HasPrefix(path, "/lists"):
		return "lists"
	case path == "/release" || path == "/release/download" || path == "/publish" || path == "/approve":
		return "release"
	case path == "/settings" || path == "/keys" || path == "/users" || path == "/ws/create":
		return "settings"
	case path == "/profile":
		return "roles"
	}
	return "state"
}

// MirrorListing — вміст теки дзеркала (для людини в браузері; ПК читають файли напряму).
func MirrorListing(w http.ResponseWriter, id, dir string, names []string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>mirror %s</title><h1>/mirror/%s%s</h1><ul>", html.EscapeString(id), html.EscapeString(id), html.EscapeString(dir))
	if dir != "/" {
		fmt.Fprint(w, `<li><a href="../">../</a></li>`)
	}
	for _, n := range names {
		fmt.Fprintf(w, `<li><a href="%s">%s</a></li>`, html.EscapeString(n), html.EscapeString(n))
	}
	fmt.Fprint(w, "</ul>")
}

// MirrorIndex — цілі, які відкриває токен.
func MirrorIndex(w http.ResponseWriter, ids []string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><meta charset=utf-8><title>mirror</title><h1>/mirror/</h1><ul>")
	for _, id := range ids {
		fmt.Fprintf(w, `<li><a href="%s/">%s/</a></li>`, html.EscapeString(id), html.EscapeString(id))
	}
	fmt.Fprint(w, "</ul>")
}

// Text — коротка відповідь text/plain (healthz).
func Text(w http.ResponseWriter, code int, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	fmt.Fprintln(w, s)
}
