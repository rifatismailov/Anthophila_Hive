package web

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Запуск стрічок у фоні з прогресом: «Запустити зараз» не тримає сторінку хвилинами (вивантаження MalwareBazaar —
// сотні МБ, перевірка CIRCL — десятки тисяч хешів); сторінка /feeds/progress оновлюється сама (meta refresh, без JS).

type feedJob struct {
	mu       sync.Mutex
	WS, By   string
	Trigger  string
	DryRun   bool
	Started  time.Time
	Finished time.Time
	Lines    []feedLine
	RunID    int64
	Err      string
	Done     bool
}

type feedLine struct {
	At   time.Time
	Text string
}

func (j *feedJob) say(f string, a ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Lines = append(j.Lines, feedLine{At: time.Now(), Text: fmt.Sprintf(f, a...)})
	if len(j.Lines) > 500 {
		j.Lines = j.Lines[len(j.Lines)-500:]
	}
}

// view — копія для шаблону.
func (j *feedJob) view() feedJobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := feedJobView{WS: j.WS, By: j.By, Trigger: j.Trigger, DryRun: j.DryRun, Started: j.Started, RunID: j.RunID, Err: j.Err, Done: j.Done,
		Lines: append([]feedLine(nil), j.Lines...)}
	end := time.Now()
	if j.Done {
		end = j.Finished
	}
	v.Elapsed = end.Sub(j.Started).Round(time.Second).String()
	return v
}

type feedJobView struct {
	WS, By, Trigger string
	DryRun, Done    bool
	Started         time.Time
	Elapsed         string
	Lines           []feedLine
	RunID           int64
	Err             string
}

// currentJob — останній запуск простору (nil — не було з моменту старту Hive).
func (s *Server) currentJob(ws string) *feedJob {
	s.jobsMu.Lock()
	defer s.jobsMu.Unlock()
	return s.jobs[ws]
}

// runFeeds — запуск стрічок простору з прогресом (синхронно; веб викликає у фоні). Тримає s.mu, як кожна дія.
func (s *Server) runFeeds(ws *workspace.WS, who, trigger string, dry bool, pass string) *feedJob {
	j := &feedJob{WS: ws.Cfg.Name, By: who, Trigger: trigger, DryRun: dry, Started: time.Now()}
	s.jobsMu.Lock()
	if s.jobs == nil {
		s.jobs = map[string]*feedJob{}
	}
	s.jobs[ws.Cfg.Name] = j
	s.jobsMu.Unlock()
	j.say("очікує на інші дії Hive…")
	s.mu.Lock()
	j.say("почато")
	s.app.Unlock = func(string) ([]byte, error) {
		if pass == "" {
			return nil, fmt.Errorf("the key is not allowed for the schedule: Ключі -> «дозволити розкладу» (or enter the keystore passphrase)")
		}
		return []byte(pass), nil
	}
	lg, id, err := s.app.FeedRun(ws, who, hive.FeedOptions{Trigger: trigger, DryRun: dry, Say: j.say})
	s.app.Unlock = nil
	s.mu.Unlock()
	j.mu.Lock()
	j.RunID, j.Done, j.Finished = id, true, time.Now()
	if err != nil {
		j.Err = err.Error()
	}
	j.mu.Unlock()
	if err == nil && lg != nil {
		j.say("готово: записів стрічок %d, організації %d", lg.Feed, lg.Own)
	}
	return j
}

func (s *Server) feedsRun(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if j := s.currentJob(ws.Cfg.Name); j != nil && !j.view().Done {
		s.back(w, r, "/feeds/progress", "запуск уже йде")
		return
	}
	pass, dry := r.FormValue("keystore_password"), r.FormValue("dry") == "on"
	go s.runFeeds(ws, who(r), "manual", dry, pass) // дія тримає s.mu до відповіді — фоновий запуск почнеться одразу після
	s.back(w, r, "/feeds/progress", "")
}

func (s *Server) feedsProgress(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	j := s.currentJob(ws.Cfg.Name)
	if j == nil {
		s.back(w, r, "/feeds", "запусків з моменту старту Hive не було — журнал запусків нижче")
		return
	}
	v := j.view()
	if !v.Done {
		w.Header().Set("Refresh", "2") // оновлення сторінки, поки йде запуск
	}
	s.render(w, r, "feedprogress", "Запуск стрічок", v)
}
