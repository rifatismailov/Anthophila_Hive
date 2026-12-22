package controllers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
)

// ---------------------------------------------------------------- Джерела

func (c *Controller) sources(w http.ResponseWriter, r *http.Request) {
	d, err := c.svc.Sources.Page(c.wsName(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "sources", "Джерела", d)
}

func (c *Controller) sourcesAdd(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.SourceAddFrom(r)
	n, err := c.svc.Sources.Add(ws, req, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/sources", fmt.Sprintf("джерело %s додано: %d файлів; правила з нього — після наступного циклу", req.Name, n))
}

func (c *Controller) sourcesRemove(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.ConfirmedNameFrom(r)
	if err := req.Validate("source name"); err != nil {
		c.Fail(w, r, err)
		return
	}
	if err := c.svc.Sources.Remove(ws, req.Name, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/sources", "джерело "+req.Name+" прибрано")
}

// report — vendor-report.md: що взято, що відкинуто автоматично і чому, схожі правила на перегляд.
func (c *Controller) report(w http.ResponseWriter, r *http.Request) {
	ws := c.wsName(r)
	if _, err := c.svc.Workspaces.View(ws); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "vendorreport", "Звіт генератора", c.svc.Sources.Report(ws))
}

// forgeCheck — перевірити останній реліз YARA-Forge зараз (не чекаючи розкладу).
func (c *Controller) forgeCheck(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		c.Fail(w, r, fmt.Errorf("POST"))
		return
	}
	tag, isNew, err := c.svc.Sources.ForgeCheck(who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	msg := "YARA-Forge " + tag + ": уже в дзеркалі"
	if isNew {
		msg = "YARA-Forge " + tag + ": новий реліз забрано в дзеркало"
	}
	c.back(w, r, "/sources", msg)
}

// forgeFile — файл релізу YARA-Forge з дзеркала Hive (вхід для збирання правил).
func (c *Controller) forgeFile(w http.ResponseWriter, r *http.Request) {
	p, err := c.svc.Sources.ForgeFile(dto.ForgeFileFrom(r))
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
