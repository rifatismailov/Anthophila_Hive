package web

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/feeds"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

type vendorData struct {
	Cfg       *vendor.Config
	Files     int
	Report    string
	Update    *hive.VendorUpdate
	Changes   map[string]int
	Tree      *workspace.Source // джерело-дерево (git) — ще не перенесене в простір
	Base      []string          // файли бази DocScan у просторі
	Forge     []feeds.ForgeRelease
	ForgePin  string
	NoSources bool
	Critical  *workspace.CriticalSource
	CritFiles []string
	Keys      []string
}

func (s *Server) vendorRoutes() map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		"/vendor": s.vendorPage, "/vendor/import": s.vendorImport, "/vendor/update": s.vendorUpdate,
		"/vendor/pin": s.vendorPin, "/vendor/regenerate": s.vendorRegenerate, "/vendor/history": s.vendorHistory,
		"/vendor/fetch": s.vendorFetch, "/vendor/base": s.vendorBase, "/ws/export": s.wsExport, "/ws/import": s.wsImport,
		"/critical/source": s.criticalSource, "/critical/sync": s.criticalSync,
	}
}

func (s *Server) vendorPage(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := vendorData{}
	var sel []vendor.Selection
	if d.Cfg, sel, err = ws.Vendor(); err != nil {
		s.fail(w, r, err)
		return
	}
	d.Files = len(sel)
	srcs, _ := ws.Sources()
	d.NoSources = len(srcs) == 0
	for i := range srcs {
		if srcs[i].Role == "rules-tree" && !hive.IsBase(srcs[i]) {
			d.Tree = &srcs[i]
		}
	}
	d.Base = hive.BaseFiles(ws)
	d.Critical, d.CritFiles = ws.Cfg.CriticalSource, ws.OwnFiles("critical")
	for _, e := range s.app.Keys.List() {
		d.Keys = append(d.Keys, "hive:"+e.Name)
	}
	d.Forge, _ = s.app.ForgeMirror().Releases()
	if d.Cfg != nil {
		for _, x := range d.Cfg.Sources {
			if x.Name == "yara-forge" {
				d.ForgePin = strings.TrimPrefix(x.Pin, "release:")
			}
		}
	}
	d.Report, _ = s.app.VendorReport(ws)
	if len(d.Report) > 200000 {
		d.Report = d.Report[:200000] + "\n… (повний звіт — vendor/report.md у git простору)"
	}
	s.render(w, r, "vendor", "Правила джерел", d)
}

// vendorBase — перенести базу DocScan у простір і прибрати джерело-дерево.
func (s *Server) vendorBase(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	moved, err := s.app.MigrateBase(ws, who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", fmt.Sprintf("базу перенесено в простір (%s); джерело прибрано — далі лише вендорні правила", strings.Join(moved, ", ")))
}

func (s *Server) vendorImport(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	rep, err := s.app.ImportVendor(ws, r.FormValue("script"), r.FormValue("selection"), r.FormValue("from"), who(r), nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", fmt.Sprintf("генератор: %d файлів, %d правил", rep.Files, rep.Rules))
}

func (s *Server) vendorUpdate(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	u, err := s.app.VendorUpdatePreview(ws, r.FormValue("source"), r.FormValue("ref"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := vendorData{Update: u, Changes: map[string]int{}}
	d.Cfg, _, _ = ws.Vendor()
	for _, c := range u.Changes {
		d.Changes[c.Status]++
	}
	s.render(w, r, "vendor", "Вендорні правила", d)
}

func (s *Server) vendorPin(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	rep, err := s.app.VendorPin(ws, r.FormValue("source"), r.FormValue("commit"), who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", fmt.Sprintf("закріплено; згенеровано %d правил", rep.Rules))
}

func (s *Server) vendorRegenerate(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	rep, err := s.app.VendorRegenerate(ws, "manual", who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", fmt.Sprintf("згенеровано: %d файлів, %d правил", rep.Files, rep.Rules))
}

func (s *Server) vendorHistory(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	n, err := s.app.ImportVendorHistory(ws, r.FormValue("repo"), r.FormValue("path"), who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", fmt.Sprintf("імпортовано версій звіту: %d", n))
}

func (s *Server) vendorFetch(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if err := s.app.FetchVendor(ws, r.FormValue("from"), nil); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", "джерела завантажено")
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
	s.back(w, r, "/vendor", "джерело критичних правил збережено; збирання бере їх звідти щоразу")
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
	s.back(w, r, "/vendor", msg)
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
	n, b, err := s.app.ImportWS(ws, tmp.Name(), who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/vendor", fmt.Sprintf("імпортовано: %d файлів простору, %d тестових файлів. Далі: «Завантажити джерела», ключі й цілі.", n, b))
}
