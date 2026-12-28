package controllers

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
)

// ---------------------------------------------------------------- Стан і цикл

func (c *Controller) home(w http.ResponseWriter, r *http.Request) {
	d, err := c.svc.Cycles.State(c.wsName(r))
	if err != nil {
		c.render(w, r, "welcome", "Anthophila_Hive", nil)
		return
	}
	c.render(w, r, "home", "Стан", d)
}

func cycleMsg(cv *dto.CycleView) string {
	if cv == nil {
		return ""
	}
	m := "цикл: " + cv.Outcome
	if cv.Reason != "" {
		m += " — " + cv.Reason
	}
	return m
}

// cycleRun — цикл зараз. Без пароля з форми цикл іде у фоні (довший за таймаут запиту), сторінка «Стан» оновлюється
// сама, поки він іде. З паролем сховища / KeePassXC (ключ не дозволено розкладу) — у цьому запиті: пароль діє лише тут.
func (c *Controller) cycleRun(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	if r.FormValue("keystore_password") == "" && r.FormValue("kdbx_password") == "" {
		if c.svc.Cycles.Start(ws, who(r)) {
			c.back(w, r, "/", "цикл запущено: сторінка оновлюється сама, результат з'явиться нижче")
		} else if c.svc.Cycles.Running(ws) {
			c.back(w, r, "/", "цикл уже йде")
		} else {
			c.Fail(w, r, fmt.Errorf("no workspace %q", ws))
		}
		return
	}
	cv, err := c.svc.Cycles.Run(ws, who(r))
	switch {
	case errors.Is(err, services.ErrBusy):
		c.back(w, r, "/", "цикл уже йде")
	case err != nil:
		c.Fail(w, r, err)
	default:
		c.back(w, r, "/", cycleMsg(cv))
	}
}

func (c *Controller) cycleAccept(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.CycleAcceptFrom(r)
	if err := req.Validate(); err != nil {
		c.Fail(w, r, err)
		return
	}
	cv, err := c.svc.Cycles.Accept(ws, req, who(r))
	switch {
	case errors.Is(err, services.ErrBusy):
		c.back(w, r, "/", "цикл уже йде")
	case err != nil:
		c.Fail(w, r, err)
	default:
		c.back(w, r, "/", cycleMsg(cv))
	}
}

// build — лише зібрати й перевірити (без публікації): для «чотирьох очей» і ручної публікації зі сторінки релізу.
func (c *Controller) build(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	v, err := c.svc.Releases.Build(ws, dto.BuildFrom(r), who(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/release", "зібрано "+v, "v", v)
}

// ---------------------------------------------------------------- реліз

func (c *Controller) release(w http.ResponseWriter, r *http.Request) {
	d, err := c.svc.Releases.Page(c.wsName(r), dto.ReleaseQueryFrom(r).Version)
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	c.render(w, r, "release", d.Rel.Version, d)
}

// publish — сторінка підтвердження (людина вводить версію, для публічної цілі — окремо погоджується), потім публікація.
func (c *Controller) publish(w http.ResponseWriter, r *http.Request) {
	ws, req := c.wsName(r), dto.PublishFrom(r)
	d, err := c.svc.Releases.PublishCheck(ws, req)
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	if d.Err != "" { // план редакцій не склався
		w.WriteHeader(http.StatusBadRequest)
		c.render(w, r, "release", req.Version, d)
		return
	}
	if !post(r) || !req.Accepted(d) {
		c.render(w, r, "release", req.Version, d)
		return
	}
	d, err = c.svc.Releases.Publish(ws, req, who(r))
	if err != nil {
		if d == nil {
			c.Fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		c.render(w, r, "release", req.Version, d)
		return
	}
	c.back(w, r, "/release", "опубліковано "+req.Version+" → "+req.Target, "v", req.Version)
}

func (c *Controller) approve(w http.ResponseWriter, r *http.Request) {
	ws, ok := c.postWS(w, r)
	if !ok {
		return
	}
	req := dto.ApproveFrom(r)
	if err := c.svc.Releases.Approve(ws, req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/release", "реліз схвалено", "v", req.Version)
}

// releaseDownload — завантажити зібраний пакет на свій ПК: file=mirror — zip з трьома файлами для теки-дзеркала
// (розпакувати в теку, на яку вказує mirror.url), або один файл (напр. DocScan-rules-bundle.zip для -InstallRules).
// Лише publisher і вище (пакет поза Hive = ручна публікація), лише PASS.
func (c *Controller) releaseDownload(w http.ResponseWriter, r *http.Request) {
	ss := Sess(r)
	if ss == nil || ss.Role < auth.Publisher {
		c.Forbidden(w, r, fmt.Errorf("downloading a package needs the role %s", auth.Publisher))
		return
	}
	ws := c.wsName(r)
	d, err := c.svc.Releases.Download(ws, dto.DownloadFrom(r))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	if d.Mirror {
		name := fmt.Sprintf("DocScan-rules-%s-%s-mirror.zip", d.Label, d.Version)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		zw := zip.NewWriter(w)
		for _, n := range d.Files {
			in, err := os.Open(filepath.Join(d.Dir, n))
			if err != nil {
				zw.Close()
				return
			}
			fi, _ := in.Stat()
			out, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Store, Modified: fi.ModTime()})
			if err == nil {
				_, err = io.Copy(out, in)
			}
			in.Close()
			if err != nil {
				zw.Close()
				return
			}
		}
		zw.Close()
		c.svc.Releases.RecordDownload(ws, ss.User.Name, d.Version+" "+d.Label+" (mirror folder files)")
		return
	}
	file := d.Files[0]
	in, err := os.Open(filepath.Join(d.Dir, file))
	if err != nil {
		c.Fail(w, r, err)
		return
	}
	defer in.Close()
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	if filepath.Ext(file) == ".zip" {
		w.Header().Set("Content-Type", "application/zip")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	http.ServeContent(w, r, file, time.Time{}, in)
	c.svc.Releases.RecordDownload(ws, ss.User.Name, d.Version+" "+d.Label+" "+file)
}
