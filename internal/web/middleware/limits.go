package middleware

import (
	"net/http"
	"sync"
	"time"
)

// Policy — межі одного запиту: найбільше тіло і скільки часу на читання запиту та запис відповіді.
type Policy struct {
	Body  int64         // байтів тіла (0 — без тіла: 64 KB на випадок, якщо клієнт його все ж надіслав)
	Read  time.Duration // від початку обробки до кінця тіла
	Write time.Duration // від початку обробки до кінця відповіді
}

// Limits — межі запиту за policy: тіло обрізається http.MaxBytesReader (далі — 413), строки читання й запису —
// через http.ResponseController (довгим діям — більше, сторінкам і входу — мало: повільний клієнт не тримає
// з'єднання годинами).
func Limits(next http.Handler, policy func(*http.Request) Policy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := policy(r)
		rc := http.NewResponseController(w)
		now := time.Now()
		if p.Read > 0 {
			rc.SetReadDeadline(now.Add(p.Read)) // ErrNotSupported (тести) — без строку
		}
		if p.Write > 0 {
			rc.SetWriteDeadline(now.Add(p.Write))
		}
		body := p.Body
		if body <= 0 {
			body = 64 << 10
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, body)
		}
		next.ServeHTTP(w, r)
	})
}

// RateLimiter — не більше Max спроб за Window з одного ключа (адреса, користувач). Пам'ять обмежена: старі
// ключі прибираються, а коли ключів понад maxKeys — нові відхиляються (захист від підробки адрес).
type RateLimiter struct {
	Max    int
	Window time.Duration

	mu    sync.Mutex
	m     map[string]*window
	swept time.Time
}

type window struct {
	n     int
	since time.Time
}

const maxKeys = 50000

// Allow — спробу зараховано; false — ліміт вичерпано.
func (l *RateLimiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*window{}
	}
	if now.Sub(l.swept) > l.Window {
		for k, w := range l.m {
			if now.Sub(w.since) > l.Window {
				delete(l.m, k)
			}
		}
		l.swept = now
	}
	w := l.m[key]
	if w == nil || now.Sub(w.since) > l.Window {
		if w == nil && len(l.m) >= maxKeys {
			return false
		}
		w = &window{since: now}
		l.m[key] = w
	}
	w.n++
	return w.n <= l.Max
}
