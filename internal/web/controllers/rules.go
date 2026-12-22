package controllers

import (
	"fmt"
	"net/http"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
)

// ---------------------------------------------------------------- Правила

func (c *Controller) rules(w http.ResponseWriter, r *http.Request) {
	d, err := c.svc.Rules.Page(c.wsName(r), dto.RulesQueryFrom(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "rules", "Правила", d)
}

func (c *Controller) rulesCheck(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	d, err := c.svc.Rules.Check(ws, dto.RuleFrom(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "rules", "Правила", d)
}

func (c *Controller) rulesSave(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.RuleFrom(r)
	d, saved, err := c.svc.Rules.Save(ws, req, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	if !saved {
		w.WriteHeader(http.StatusBadRequest)
		c.render(w, r, "rules", "Правила", d)
		return
	}
	c.back(w, r, "/rules", "збережено "+req.Name+": перевірку пройдено; у пакет — наступним циклом", "kind", req.Kind, "name", req.Name)
}

func (c *Controller) rulesDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.RuleDeleteFrom(r)
	if err := req.Validate(); err != nil {
		c.Fail(w, r, err)
		return
	}
	if err := c.svc.Rules.Delete(ws, req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/rules", "прибрано "+req.Name)
}

func (c *Controller) testAdd(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	f, h, err := r.FormFile("file")
	if err != nil {
		c.Fail(w, r, fmt.Errorf("choose a document: %v", err))
		return
	}
	defer f.Close()
	if err := c.svc.Rules.AddTest(ws, dto.TestAddFrom(r, h.Filename), f, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/rules", "тестовий документ додано", "kind", "critical")
}

func (c *Controller) testRemove(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if err := c.svc.Rules.RemoveTest(ws, dto.IDFrom(r, "blob").ID, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/rules", "тестовий документ прибрано", "kind", "critical")
}

// criticalSource — звідки брати критичні правила (порожній URL — лише ручний імпорт).
func (c *Controller) criticalSource(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if err := c.svc.Rules.SetCriticalSource(ws, dto.CriticalSourceFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/rules", "джерело критичних правил збережено; збирання бере їх звідти щоразу")
}

// criticalSync — забрати критичні правила зараз.
func (c *Controller) criticalSync(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	changed, n, nt, err := c.svc.Rules.SyncCritical(ws, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	msg := fmt.Sprintf("критичні правила: %d файл(ів), %d тестових документів — без змін", n, nt)
	if changed {
		msg = fmt.Sprintf("критичні правила оновлено: %d файл(ів), %d тестових документів", n, nt)
	}
	c.back(w, r, "/rules", msg)
}

func (c *Controller) importCritical(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	nr, nt, err := c.svc.Rules.ImportCritical(ws, dto.ImportCriticalFrom(r), who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/rules", fmt.Sprintf("критичні правила: %d файлів, тестових документів: %d", nr, nt))
}
