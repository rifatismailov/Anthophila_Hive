package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func (s *Server) adminRoutes() map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		"/settings": s.settings, "/settings/floor": s.settingsFloor, "/target/delete": s.targetDelete,
		"/reproduce": s.reproduce, "/verify": s.verify,
	}
}

func (s *Server) postWS(w http.ResponseWriter, r *http.Request) *workspace.WS {
	ws, err := s.wsOf(r)
	if err != nil || !post(r) {
		s.fail(w, r, fmt.Errorf("POST with a workspace"))
		return nil
	}
	return ws
}

// ---------------------------------------------------------------- дублікати

type dropPlan struct {
	Pattern string
	N       int
	Lines   []string
}

// ---------------------------------------------------------------- налаштування

type settingsData struct {
	Tokens    []string // hive:<назва> токенів у сховищі ключів
	KeysOK    bool
	RulesAuto bool
	ListsAuto bool
	Reproduce *reproduceResult
	Verify    *contract.Report
	VerifyErr string
	Path      string
}

type reproduceResult struct {
	Version string
	Files   int
	Diff    []string
	Err     string
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	if _, err := s.wsOf(r); err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderSettings(w, r, settingsData{})
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, d settingsData) {
	d.KeysOK = s.app.Keys.Initialized()
	for _, e := range s.app.Keys.List() {
		if e.Kind == "token" {
			d.Tokens = append(d.Tokens, "hive:"+e.Name)
		}
	}
	if ws, err := s.wsOf(r); err == nil {
		d.RulesAuto, d.ListsAuto = s.keyAuto(ws.Cfg.RulesKey.Secret), s.keyAuto(ws.Cfg.ListsKey.Secret)
	}
	s.render(w, r, "settings", "Налаштування", d)
}

func (s *Server) settingsFloor(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if err := s.app.SetFloor(ws, strings.TrimSpace(r.FormValue("floor")), who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/settings", "збережено")
}

func (s *Server) targetDelete(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if err := s.app.DeleteTarget(ws, r.FormValue("id"), who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/settings", "ціль прибрано")
}

func (s *Server) reproduce(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	v := r.FormValue("v")
	res := &reproduceResult{Version: v}
	n, diff, err := s.app.Reproduce(ws, v)
	res.Files, res.Diff = n, diff
	if err != nil {
		res.Err = err.Error()
	}
	s.renderSettings(w, r, settingsData{Reproduce: res})
}

// verify — перевірка будь-якого пакета на диску чи за адресою (як hive verify): ключ простору + офіційний.
func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	path := strings.TrimSpace(r.FormValue("path"))
	o := contract.Options{Keys: append(append([]string{ws.Cfg.RulesKey.Public}, ws.Cfg.RulesKey.Previous...), manifest.OfficialKeys...), NewerThan: r.FormValue("newer")}
	if s.app.Tools.Configured() {
		o.Compiler = s.app.Tools
	}
	d := settingsData{Path: path}
	rep, err := contract.VerifyRules(path, o)
	if err != nil {
		d.VerifyErr = err.Error()
	}
	d.Verify = rep
	s.renderSettings(w, r, d)
}
