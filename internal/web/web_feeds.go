package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func (s *Server) feedsRoutes() map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		"/feeds": s.feedsPage, "/feeds/save": s.feedsSave, "/feeds/run": s.feedsRun, "/feeds/run/view": s.feedsRunView,
		"/feeds/progress": s.feedsProgress,
		"/forge/check":    s.forgeCheck, "/forge/file": s.forgeFile,
		"/keys/allow": s.keysAllow, "/keys/deny": s.keysDeny,
	}
}

type feedsData struct {
	Cfg       *workspace.Feeds
	YAML      string
	Secrets   []hive.FeedSecret
	NeedPass  bool // якийсь секрет не дозволено розкладу — ручний запуск просить пароль сховища
	Targets   []workspace.Target
	Limit     int64
	Runs      []store.FeedRun
	LastError *store.FeedRun
	Snapshot  *hive.FeedSnapshot
	Updater   bool
	Next      string
	Keys      []string // назви в сховищі (підказка, якщо вказаного немає)
	Job       *feedJobView
}

func (s *Server) feedsPage(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := feedsData{Cfg: ws.Cfg.Feeds, YAML: hive.FeedsYAML(ws.Cfg.Feeds), Limit: lists.Limit(ws.Cfg.ListsMaxBytes()),
		Updater: s.app.Updater != "", Secrets: s.app.FeedSecrets(ws)}
	for _, x := range d.Secrets {
		d.NeedPass = d.NeedPass || !x.Allowed
	}
	for _, e := range s.app.Keys.List() {
		d.Keys = append(d.Keys, "hive:"+e.Name)
	}
	for _, t := range ws.Cfg.Targets {
		if hive.IsEditionsTarget(t) || t.Kind == "lists-folder" || t.Kind == "lists-branch" {
			d.Targets = append(d.Targets, t)
		}
	}
	d.Runs, _ = s.app.DB.FeedRuns(ws.Cfg.Name, 15)
	if len(d.Runs) > 0 && d.Runs[0].Result != "ok" && d.Runs[0].Result != "dry-run" {
		d.LastError = &d.Runs[0]
	}
	d.Snapshot, _ = s.app.LoadFeedSnapshot(ws.Cfg.Name)
	if j := s.currentJob(ws.Cfg.Name); j != nil {
		v := j.view()
		d.Job = &v
	}
	if f := ws.Cfg.Feeds; f != nil && f.Enabled && f.Schedule != "" {
		d.Next = nextRun(time.Now().UTC(), f.Schedule, s.app.DB.LastScheduledFeedRun(ws.Cfg.Name)).Format("2006-01-02 15:04 UTC")
	}
	s.render(w, r, "feeds", "Стрічки", d)
}

// nextRun — наступний запуск: сьогодні о HH:MM UTC, якщо сьогодні ще не запускалось, інакше завтра.
func nextRun(now time.Time, hhmm, lastDay string) time.Time {
	h, _ := strconv.Atoi(hhmm[:2])
	m, _ := strconv.Atoi(hhmm[3:])
	t := time.Date(now.Year(), now.Month(), now.Day(), h, m, 0, 0, time.UTC)
	if lastDay == now.Format("2006-01-02") {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

// feedsSave — налаштування стрічок з вікна YAML.
func (s *Server) feedsSave(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if err := s.app.SaveFeedsYAML(ws, r.FormValue("yaml"), who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/feeds", "налаштування стрічок збережено")
}

type feedRunView struct {
	Run *store.FeedRun
	Log hive.FeedLog
}

func (s *Server) feedsRunView(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	run, err := s.app.DB.FeedRunByID(id)
	if err != nil || run == nil || run.WS != ws.Cfg.Name {
		s.fail(w, r, fmt.Errorf("no feeds run #%d in %s", id, ws.Cfg.Name))
		return
	}
	v := feedRunView{Run: run}
	json.Unmarshal(run.Log, &v.Log)
	s.render(w, r, "feedrun", fmt.Sprintf("Запуск стрічок #%d", id), v)
}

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
	s.back(w, r, "/feeds", msg)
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

// keysAllow — дозволити розкладу секрет сховища (пароль сховища — підтвердження).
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
	s.back(w, r, back(r, "/keys"), "hive:"+name+" дозволено щоденним задачам (без пароля, і після перезапуску)")
}

// keysDeny — більше не дозволяти розкладу.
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
	s.back(w, r, back(r, "/keys"), "hive:"+name+": щоденним задачам більше не дозволено")
}

// back — сторінка повернення з форми (лише свої шляхи).
func back(r *http.Request, def string) string {
	if p := r.FormValue("back"); p == "/feeds" || p == "/keys" {
		return p
	}
	return def
}

// ---------------------------------------------------------------- розклад

// scheduler — щохвилини: стрічки просторів, у яких настав час (раз на добу), і перевірка YARA-Forge.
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

// scheduleTick — один крок розкладу (тести викликають напряму).
func (s *Server) scheduleTick(now time.Time) []int64 {
	now = now.UTC()
	if now.Sub(s.mhealth.checked) >= 5*time.Minute {
		s.checkMirrors(now) // дзеркала — раз на 5 хвилин; проблема -> подія mirror.unhealthy і /healthz 503
	}
	today := now.Format("2006-01-02")
	var ran []int64
	for _, name := range s.app.Workspaces() {
		ws, err := s.app.WS(name)
		if err != nil || ws.Cfg.Feeds == nil || !ws.Cfg.Feeds.Enabled || ws.Cfg.Feeds.Schedule == "" {
			continue
		}
		if s.app.DB.LastScheduledFeedRun(name) == today || now.Before(nextRun(now, ws.Cfg.Feeds.Schedule, "")) {
			continue
		}
		j := s.runFeeds(ws, "schedule", "schedule", false, "")
		ran = append(ran, j.RunID)
	}
	if len(ran) > 0 && s.forgeDay != today {
		s.forgeDay = today
		s.app.ForgeCheck("schedule")
	}
	return ran
}
