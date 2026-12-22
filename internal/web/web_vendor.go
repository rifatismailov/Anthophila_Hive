package web

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func (s *Server) vendorRoutes() map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		"/ws/export": s.wsExport, "/ws/import": s.wsImport,
		"/critical/source": s.criticalSource, "/critical/sync": s.criticalSync,
	}
}

// criticalSource — звідки брати критичні правила (порожній URL — лише ручний імпорт).
func (s *Server) criticalSource(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	var cs *workspace.CriticalSource
	if u := strings.TrimSpace(r.FormValue("url")); u != "" {
		cs = &workspace.CriticalSource{URL: u, Ref: r.FormValue("ref"), Token: r.FormValue("token")}
	}
	if err := s.app.SetCriticalSource(ws, cs, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/rules", "джерело критичних правил збережено; збирання бере їх звідти щоразу")
}

// criticalSync — забрати критичні правила зараз.
func (s *Server) criticalSync(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	changed, n, nt, err := s.app.SyncCritical(ws, who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	msg := fmt.Sprintf("критичні правила: %d файл(ів), %d тестових документів — без змін", n, nt)
	if changed {
		msg = fmt.Sprintf("критичні правила оновлено: %d файл(ів), %d тестових документів", n, nt)
	}
	s.back(w, r, "/rules", msg)
}

// wsExport — архів простору для перенесення на інший Hive (лише адміністратор: у ньому дані організації).
func (s *Server) wsExport(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil || !post(r) {
		s.fail(w, r, fmt.Errorf("POST with a workspace"))
		return
	}
	dir, err := os.MkdirTemp("", "hive-export-")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "ws.tar.gz")
	n, b, err := s.app.ExportWS(ws, out)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.app.DB.Audit(ws.Cfg.Name, who(r), "export", fmt.Sprintf("workspace archive: %d files, %d test files", n, b))
	f, err := os.Open(out)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="hive-%s-%s.tar.gz"`, ws.Cfg.Name, time.Now().UTC().Format("20060102")))
	io.Copy(w, f)
}

// wsImport — архів wsExport у цей простір.
func (s *Server) wsImport(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil || !post(r) {
		s.fail(w, r, fmt.Errorf("POST with a workspace"))
		return
	}
	src, _, err := r.FormFile("archive")
	if err != nil {
		s.fail(w, r, fmt.Errorf("choose the archive file"))
		return
	}
	defer src.Close()
	tmp, err := os.CreateTemp("", "hive-import-*.tar.gz")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		s.fail(w, r, err)
		return
	}
	tmp.Close()
	n, b, skipped, err := s.app.ImportWS(ws, tmp.Name(), who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	msg := fmt.Sprintf("імпортовано: %d файлів простору, %d тестових файлів. Далі: «Завантажити джерела», ключі й цілі.", n, b)
	if len(skipped) > 0 {
		msg += " Не перенесено (Hive цього більше не має): " + strings.Join(skipped, "; ")
	}
	s.back(w, r, "/rules", msg)
}
