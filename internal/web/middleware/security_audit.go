// Package middleware — HTTP-обгортки безпеки веб-інтерфейсу: журнал відмов і збоїв для Wazuh (Audit), межі
// запиту — розмір тіла і час (Limits), обмеження частоти (RateLimiter).
package middleware

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
)

// ---------------------------------------------------------------- хто робить запит

type identityKey struct{}

type identity struct{ user string }

// SetUser — користувач запиту (маршрутизатор ставить після перевірки сесії): потрапляє в user_id подій Audit.
func SetUser(r *http.Request, name string) {
	if id, ok := r.Context().Value(identityKey{}).(*identity); ok {
		id.user = name
	}
}

// User — користувач запиту ("" — без входу).
func User(r *http.Request) string {
	if id, ok := r.Context().Value(identityKey{}).(*identity); ok {
		return id.user
	}
	return ""
}

// ---------------------------------------------------------------- код відповіді

// Recorder — ResponseWriter, що запам'ятовує код відповіді (Unwrap — для http.ResponseController).
type Recorder struct {
	http.ResponseWriter
	Status int
	wrote  bool
}

func (w *Recorder) WriteHeader(code int) {
	if !w.wrote {
		w.Status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *Recorder) Write(b []byte) (int, error) {
	if !w.wrote {
		w.Status, w.wrote = http.StatusOK, true
	}
	return w.ResponseWriter.Write(b)
}

func (w *Recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush — для потокових відповідей (якщо їх підтримує сервер).
func (w *Recorder) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ---------------------------------------------------------------- журнал

// Audit — журнал безпеки HTTP: кожна відповідь 401 / 403 / 429 / 5xx і кожна паніка обробника — подія для Wazuh.
// Окремі події (вхід, CSRF, дзеркало …) пишуть контролери через Event; Audit — нижня межа: відмову не пропустить.
type Audit struct {
	Log      services.SecurityLogger
	ClientIP func(*http.Request) string
	// Repeats — скільки однакових відмов 429 з адреси писати (решта — тиша): заблокований клієнт, що стукає
	// далі, не заповнює журнал. nil — писати всі.
	Repeats *RateLimiter
	// Quiet — запити, чиї коди відповіді не пишуться (паніка пишеться завжди): /healthz відповідає 503, коли
	// дзеркало несправне, — це стан, про нього вже є mirror.unhealthy і перевірка агента, а не збій сервера.
	Quiet func(*http.Request) bool
}

// Wrap — обгорнути обробник.
func (a Audit) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), identityKey{}, &identity{}))
		rec := &Recorder{ResponseWriter: w, Status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler { // обірване з'єднання — не збій
					panic(p)
				}
				// стек — у журнал процесу (для розробника); у журнал безпеки — лише факт і місце
				log.Printf("panic: %s %s: %v\n%s", r.Method, r.URL.Path, p, debug.Stack())
				a.record(r, http.StatusInternalServerError, "http.panic", seclog.Critical, fmt.Sprint(p))
				if !rec.wrote {
					http.Error(rec, "internal error", http.StatusInternalServerError)
				}
				return
			}
			a.after(r, rec.Status)
		}()
		next.ServeHTTP(rec, r)
	})
}

func (a Audit) after(r *http.Request, status int) {
	if a.Quiet != nil && a.Quiet(r) {
		return
	}
	switch {
	case status == http.StatusUnauthorized:
		a.record(r, status, "http.unauthorized", seclog.Medium, "")
	case status == http.StatusForbidden:
		a.record(r, status, "http.forbidden", seclog.Medium, "")
	case status == http.StatusTooManyRequests:
		if a.Repeats == nil || a.ClientIP == nil || a.Repeats.Allow(a.ClientIP(r), time.Now()) {
			a.record(r, status, "http.rate_limited", seclog.High, "")
		}
	case status == http.StatusRequestEntityTooLarge:
		a.record(r, status, "http.too_large", seclog.Medium, "request body over the limit")
	case status >= 500:
		a.record(r, status, "http.server_error", seclog.Critical, http.StatusText(status))
	}
}

func (a Audit) record(r *http.Request, status int, typ, sev, msg string) {
	if a.Log == nil {
		return
	}
	ip := ""
	if a.ClientIP != nil {
		ip = a.ClientIP(r)
	}
	a.Log.Log(dto.SecurityEventFrom(r, dto.SecurityEvent{Type: typ, Severity: sev, Outcome: "failure", User: User(r), IP: ip,
		Status: status, Message: msg}))
}

// Event — бізнес-подія запиту (вхід, зміна прав, дія з ключами): метод, шлях, користувач, адреса і простір —
// із запиту; meta — додатково (журнал очищує секрети).
func Event(l services.SecurityLogger, r *http.Request, ip, typ, sev, outcome, msg string, meta map[string]any) {
	if l == nil {
		return
	}
	user := ""
	if r != nil {
		user = User(r)
	}
	l.Log(dto.SecurityEventFrom(r, dto.SecurityEvent{Type: typ, Severity: sev, Outcome: outcome, User: user, IP: ip,
		Message: msg, Meta: meta}))
}
