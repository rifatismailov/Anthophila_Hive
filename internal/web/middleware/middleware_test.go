package middleware

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
)

type memLog struct {
	mu sync.Mutex
	ev []seclog.Event
}

func (m *memLog) Log(e seclog.Event) { m.mu.Lock(); m.ev = append(m.ev, e); m.mu.Unlock() }

func (m *memLog) types() []string {
	var out []string
	for _, e := range m.ev {
		out = append(out, e.Event)
	}
	return out
}

func TestAuditStatuses(t *testing.T) {
	l := &memLog{}
	a := Audit{Log: l, ClientIP: func(*http.Request) string { return "10.0.0.9" }, Repeats: &RateLimiter{Max: 2, Window: time.Minute}}
	h := a.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetUser(r, "ivan")
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte("ok"))
		case "/401":
			w.WriteHeader(401)
		case "/403":
			http.Error(w, "no", 403)
		case "/429":
			w.WriteHeader(429)
		case "/500":
			w.WriteHeader(502)
		case "/panic":
			panic("boom password=hunter2")
		}
	}))
	for _, p := range []string{"/ok", "/401", "/403", "/429", "/429", "/429", "/500", "/panic"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", p+"?ws=org&token=zzz", nil))
		if p == "/panic" && rec.Code != 500 {
			t.Fatalf("panic answered %d", rec.Code)
		}
	}
	q := Audit{Log: l, Quiet: func(r *http.Request) bool { return r.URL.Path == "/healthz" }}
	q.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))
	want := []string{"http.unauthorized", "http.forbidden", "http.rate_limited", "http.rate_limited", "http.server_error", "http.panic"}
	if got := strings.Join(l.types(), ","); got != strings.Join(want, ",") {
		t.Fatalf("events: %s", got)
	}
	e := l.ev[0]
	if e.User != "ivan" || e.SrcIP != "10.0.0.9" || e.Method != "POST" || e.Path != "/401" || e.Status != 401 || e.Workspace != "org" {
		t.Fatalf("fields: %+v", e)
	}
	if r := seclog.RecordOf(l.ev[5], "h", time.Now()); r.Level != "CRITICAL" || strings.Contains(r.Message, "hunter2") || r.StatusCode != 500 {
		t.Fatalf("panic record: %+v", r)
	}
}

func TestLimitsBody(t *testing.T) {
	h := Limits(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			w.WriteHeader(413)
			return
		}
		w.WriteHeader(200)
	}), func(r *http.Request) Policy {
		if r.URL.Path == "/upload" {
			return Policy{Body: 1 << 20}
		}
		return Policy{Body: 1 << 10}
	})
	for _, c := range []struct {
		path string
		n    int
		want int
	}{{"/form", 1 << 10, 200}, {"/form", 1<<10 + 1, 413}, {"/upload", 1 << 19, 200}, {"/upload", 2 << 20, 413}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", c.path, strings.NewReader(strings.Repeat("a", c.n))))
		if rec.Code != c.want {
			t.Errorf("%s %d bytes: %d, want %d", c.path, c.n, rec.Code, c.want)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	l := &RateLimiter{Max: 3, Window: time.Minute}
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !l.Allow("a", now) {
			t.Fatal("refused under the limit")
		}
	}
	if l.Allow("a", now) || !l.Allow("b", now) {
		t.Fatal("limit per key")
	}
	if !l.Allow("a", now.Add(2*time.Minute)) {
		t.Fatal("window did not reset")
	}
	// старі ключі прибираються — пам'ять не росте
	for i := 0; i < 1000; i++ {
		l.Allow(strings.Repeat("x", i%50)+string(rune('a'+i%26)), now)
	}
	l.Allow("z", now.Add(5*time.Minute))
	if len(l.m) != 1 {
		t.Fatalf("keys kept: %d", len(l.m))
	}
}
