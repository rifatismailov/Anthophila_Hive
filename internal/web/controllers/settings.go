package controllers

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
)

// ---------------------------------------------------------------- Налаштування

func (c *Controller) settingsPage(w http.ResponseWriter, r *http.Request, fill func(*dto.SettingsView)) {
	d, err := c.svc.Settings.Page(c.wsName(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	if fill != nil {
		fill(d)
	}
	c.render(w, r, "settings", "Налаштування", d)
}

func (c *Controller) settings(w http.ResponseWriter, r *http.Request) { c.settingsPage(w, r, nil) }

func (c *Controller) settingsAuto(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if err := c.svc.Settings.SetAuto(ws, dto.AutoSettingsFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/settings", "автоматику збережено")
}

func (c *Controller) targetAutoAck(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.AutoAckFrom(r)
	if err := req.Validate(); err != nil {
		c.Fail(w, r, err)
		return
	}
	if err := c.svc.Settings.SetAutoAck(ws, req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/settings", map[bool]string{true: "ціль " + req.ID + ": цикл публікує без людини", false: "ціль " + req.ID + ": публікує людина"}[req.On])
}

func (c *Controller) settingsFloor(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if err := c.svc.Settings.SetFloor(ws, dto.FloorFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/settings", "збережено")
}

func (c *Controller) targetAdd(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.TargetFrom(r)
	if err := c.svc.Settings.SaveTarget(ws, req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/settings", "ціль "+req.ID+" збережено")
}

func (c *Controller) targetDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if err := c.svc.Settings.DeleteTarget(ws, dto.IDFrom(r, "id").ID, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/settings", "ціль прибрано")
}

// targetToken — змінити токен запису наявної цілі (вибір з токенів сховища або інше посилання на секрет).
func (c *Controller) targetToken(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.TargetTokenFrom(r)
	if err := req.Validate(); err != nil {
		c.Fail(w, r, err)
		return
	}
	if err := c.svc.Settings.SetTargetToken(ws, req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	msg := "ціль " + req.ID + ": токен " + req.Token
	if req.Token == "" {
		msg = "ціль " + req.ID + ": без токена"
	}
	c.back(w, r, "/settings", msg)
}

func (c *Controller) keyNew(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	d, err := c.svc.Settings.NewKey(ws, dto.KeyNewFrom(r), who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "key", "Новий ключ", d)
}

func (c *Controller) wsCreate(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		c.render(w, r, "welcome", "Новий простір", nil)
		return
	}
	name, err := c.svc.Workspaces.Create(dto.WorkspaceCreateFrom(r), who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/?ws="+url.QueryEscape(name)+"&flash="+url.QueryEscape("простір створено"), http.StatusSeeOther)
}

// wsExport — архів простору для перенесення на інший Hive (лише адміністратор: у ньому дані організації).
func (c *Controller) wsExport(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	p, cleanup, err := c.svc.Workspaces.Export(ws, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	defer cleanup()
	f, err := os.Open(p)
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="hive-%s-%s.tar.gz"`, ws, time.Now().UTC().Format("20060102")))
	io.Copy(w, f)
}

// wsImport — архів wsExport у цей простір.
func (c *Controller) wsImport(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	src, _, err := r.FormFile("archive")
	if err != nil {
		c.Fail(w, r, fmt.Errorf("choose the archive file"))
		return
	}
	defer src.Close()
	n, b, skipped, err := c.svc.Workspaces.Import(ws, src, who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	msg := fmt.Sprintf("імпортовано: %d файлів простору, %d тестових файлів. Далі: «Завантажити джерела», ключі й цілі.", n, b)
	if len(skipped) > 0 {
		msg += " Не перенесено (Hive цього більше не має): " + strings.Join(skipped, "; ")
	}
	c.back(w, r, "/rules", msg)
}

func (c *Controller) reproduce(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	res := c.svc.Settings.Reproduce(ws, dto.ReproduceFrom(r))
	c.settingsPage(w, r, func(d *dto.SettingsView) { d.Reproduce = res })
}

// verify — перевірка будь-якого пакета на диску чи за адресою (як hive verify): ключ простору + офіційний.
func (c *Controller) verify(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.VerifyFrom(r)
	rep, err := c.svc.Settings.Verify(ws, req)
	c.settingsPage(w, r, func(d *dto.SettingsView) {
		d.Path, d.Verify = req.Path, rep
		if err != nil {
			d.VerifyErr = err.Error()
		}
	})
}
