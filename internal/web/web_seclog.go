package web

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
)

// Журнал безпеки з веб-частини: те, чого немає в журналі дій (store.Audit) — дзеркало, CSRF, права, блокування,
// старт / зупинка, стан дзеркал. Секрети (паролі, токени) в подію не потрапляють ніколи.

func (s *Server) secEvent(r *http.Request, event, sev, outcome, detail string) {
	e := seclog.Event{Event: event, Severity: sev, Outcome: outcome, Detail: detail}
	if r != nil {
		e.SrcIP, e.Path = s.clientIP(r), r.URL.Path
		e.User = who(r)
		if r.PostForm != nil {
			e.Workspace = r.PostForm.Get("ws")
		}
		if e.Workspace == "" {
			e.Workspace = r.URL.Query().Get("ws")
		}
	}
	seclog.Log(e)
}

// mirrorHealth — стан дзеркал (ціль -> проблема; "" — гаразд) і коли востаннє повідомляли про проблему.
type mirrorHealth struct {
	mu       sync.Mutex
	problem  map[string]string
	reported map[string]time.Time
	checked  time.Time
}

// checkMirrors — кожна ціль-тека з токеном читання: тека є і не порожня, токен читається. Подія — при зміні стану
// і щогодини, поки проблема лишається.
func (s *Server) checkMirrors(now time.Time) {
	cur := map[string]string{}
	for _, name := range s.app.Workspaces() {
		ws, err := s.app.WS(name)
		if err != nil {
			continue
		}
		for _, t := range ws.Cfg.Targets {
			if !mirrorKind(t.Kind) || t.Path == "" || t.PCsToken == "" {
				continue
			}
			key := name + "/" + t.ID
			ents, err := os.ReadDir(t.Path)
			switch {
			case err != nil:
				cur[key] = "folder not readable: " + errClass(err)
			case len(ents) == 0:
				cur[key] = "folder is empty (nothing published)"
			default:
				if b, err := s.app.SecretForMirror(t.PCsToken); err != nil || len(b) == 0 {
					cur[key] = "read token not available (" + t.PCsToken + ")"
				} else {
					for i := range b {
						b[i] = 0
					}
					cur[key] = ""
				}
			}
		}
	}
	h := &s.mhealth
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.problem == nil {
		h.problem, h.reported = map[string]string{}, map[string]time.Time{}
	}
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, was := cur[k], h.problem[k]
		ws, id, _ := strings.Cut(k, "/")
		switch {
		case p != "" && (p != was || now.Sub(h.reported[k]) >= time.Hour):
			seclog.Log(seclog.Event{Event: "mirror.unhealthy", Severity: seclog.Critical, Outcome: "failure", Workspace: ws, Target: id, Detail: p})
			h.reported[k] = now
		case p == "" && was != "":
			seclog.Log(seclog.Event{Event: "mirror.recovered", Severity: seclog.Low, Outcome: "success", Workspace: ws, Target: id})
			delete(h.reported, k)
		}
	}
	h.problem, h.checked = cur, now
}

func errClass(err error) string {
	switch {
	case os.IsNotExist(err):
		return "does not exist"
	case os.IsPermission(err):
		return "permission denied"
	}
	return "error"
}

// healthy — усі дзеркала гаразд (за останньою перевіркою).
func (s *Server) healthy() bool {
	s.mhealth.mu.Lock()
	defer s.mhealth.mu.Unlock()
	for _, p := range s.mhealth.problem {
		if p != "" {
			return false
		}
	}
	return true
}

// healthz — без входу, для моніторингу (агент Wazuh, Docker healthcheck): 200 ok | 503 degraded. Подробиць немає —
// вони в журналі безпеки.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !s.healthy() {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "degraded")
		return
	}
	fmt.Fprintln(w, "ok")
}

// mirrorLog — подія дзеркала не частіше разу на хвилину з адреси (перебір не засмічує журнал; Wazuh рахує частоту
// за подіями mirror.denied, яких досить).
func (s *Server) mirrorLog(r *http.Request, event, sev, target, detail string) {
	ip := s.clientIP(r)
	s.mlogMu.Lock()
	if s.mlog == nil || len(s.mlog) > 10000 {
		s.mlog = map[string]time.Time{}
	}
	k := event + "|" + ip
	last := s.mlog[k]
	now := time.Now()
	if event != "mirror.denied" && now.Sub(last) < time.Minute {
		s.mlogMu.Unlock()
		return
	}
	s.mlog[k] = now
	s.mlogMu.Unlock()
	seclog.Log(seclog.Event{Event: event, Severity: sev, Outcome: "failure", SrcIP: ip, Target: target, Path: r.URL.Path, Detail: detail})
}
