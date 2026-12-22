package controllers

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
)

// ---------------------------------------------------------------- Винятки

func (c *Controller) listsPage(w http.ResponseWriter, r *http.Request, confirmTarget string) {
	d, err := c.svc.Lists.Page(c.wsName(r), dto.ListsQueryFrom(r), confirmTarget)
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "lists", "Винятки", d)
}

func (c *Controller) lists(w http.ResponseWriter, r *http.Request) { c.listsPage(w, r, "") }

func (c *Controller) listsAdd(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	var doc io.Reader
	name := ""
	if f, h, err := r.FormFile("file"); err == nil {
		defer f.Close()
		doc, name = f, h.Filename
	}
	if err := c.svc.Lists.Add(ws, dto.ListAddFrom(r, name), doc, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/lists", "виняток додано")
}

func (c *Controller) listsRemove(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if err := c.svc.Lists.Remove(ws, dto.ListRemoveFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/lists", "виняток прибрано")
}

// listsPublish — сторінка підтвердження (поки не надруковано yes), потім підпис і публікація.
func (c *Controller) listsPublish(w http.ResponseWriter, r *http.Request) {
	req := dto.ListsPublishFrom(r)
	if !post(r) || !req.Confirmed {
		c.listsPage(w, r, req.Target)
		return
	}
	loc, err := c.svc.Lists.Publish(c.wsName(r), req, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/lists", "винятки підписано й опубліковано: "+loc)
}

func (c *Controller) importList(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	defer f.Close()
	n, ignored, err := c.svc.Lists.Import(ws, f, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	msg := fmt.Sprintf("імпортовано %d записів", n)
	if len(ignored) > 0 {
		msg += fmt.Sprintf("; %d старих записів path / lnk_target не перенесено (виняток — лише за sha256): %s", len(ignored), strings.Join(ignored, "; "))
	}
	c.back(w, r, "/lists", msg)
}
