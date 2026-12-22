package web

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func (s *Server) scheduleRoutes() map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		"/forge/check": s.forgeCheck, "/forge/file": s.forgeFile,
		"/keys/allow": s.keysAllow, "/keys/deny": s.keysDeny,
	}
}

// forgeCheck — перевірити останній реліз YARA-Forge зараз (не чекаючи розкладу).
func (s *Server) forgeCheck(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		s.fail(w, r, fmt.Errorf("POST"))
		return
	}
	rel, isNew, err := s.app.ForgeCheck(who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	msg := "YARA-Forge " + rel.Tag + ": уже в дзеркалі"
	if isNew {
		msg = "YARA-Forge " + rel.Tag + ": новий реліз забрано в дзеркало"
	}
	s.back(w, r, "/sources", msg)
}

// forgeFile — файл релізу YARA-Forge з дзеркала Hive (вхід для збирання правил).
func (s *Server) forgeFile(w http.ResponseWriter, r *http.Request) {
	p, err := s.app.ForgeMirror().File(r.FormValue("tag"), r.FormValue("name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(p)+`"`)
	http.ServeContent(w, r, filepath.Base(p), st.ModTime(), f)
}

// keysAllow — дозволити щоденним задачам секрет сховища (пароль сховища — підтвердження).
func (s *Server) keysAllow(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		s.fail(w, r, fmt.Errorf("POST"))
		return
	}
	name := r.FormValue("name")
	if err := s.app.AllowSecret(name, []byte(r.FormValue("keystore_password")), who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/keys", "hive:"+name+" дозволено щоденним задачам (без пароля, і після перезапуску)")
}

// keysDeny — більше не дозволяти щоденним задачам.
func (s *Server) keysDeny(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		s.fail(w, r, fmt.Errorf("POST"))
		return
	}
	name := r.FormValue("name")
	if err := s.app.DenySecret(name, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/keys", "hive:"+name+": щоденним задачам більше не дозволено")
}

// ---------------------------------------------------------------- розклад

// forgeHour — о котрій (UTC) щодня перевіряти YARA-Forge.
const forgeHour = 3

// scheduler — щохвилини: стан дзеркал (раз на 5 хвилин) і YARA-Forge (раз на добу).
func (s *Server) scheduler(stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			s.scheduleTick(now)
		}
	}
}

// scheduleTick — один крок розкладу (тести викликають напряму); true — сьогодні перевірено YARA-Forge.
func (s *Server) scheduleTick(now time.Time) bool {
	now = now.UTC()
	if now.Sub(s.mhealth.checked) >= 5*time.Minute {
		s.checkMirrors(now) // дзеркала — раз на 5 хвилин; проблема -> подія mirror.unhealthy і /healthz 503
	}
	s.cycleTick(now)
	today := now.Format("2006-01-02")
	if s.forgeDay == today || now.Hour() < forgeHour {
		return false
	}
	s.forgeDay = today
	s.app.ForgeCheck("schedule")
	return true
}

// cycleTick — щоденний цикл кожного простору з auto.enabled: раз на добу, у auto.schedule (час сервера) або
// пізніше того ж дня (сервер був вимкнений). Цикл іде у фоні — розклад не чекає.
func (s *Server) cycleTick(now time.Time) {
	local := now.Local()
	for _, name := range s.app.Workspaces() {
		ws, err := s.app.WS(name)
		if err != nil || !ws.Cfg.Auto.Enabled {
			continue
		}
		at, err := time.ParseInLocation("15:04", ws.Cfg.Auto.At(), time.Local)
		if err != nil {
			continue
		}
		due := time.Date(local.Year(), local.Month(), local.Day(), at.Hour(), at.Minute(), 0, 0, time.Local)
		if local.Before(due) {
			continue
		}
		if c := s.app.LastCycle(name); c != nil && !c.Started.Local().Before(due) {
			continue
		}
		if _, busy := s.cycles.LoadOrStore(name, true); busy {
			continue
		}
		go func(ws *workspace.WS) {
			defer s.cycles.Delete(ws.Cfg.Name)
			s.app.RunCycle(ws, "schedule")
		}(ws)
	}
}
