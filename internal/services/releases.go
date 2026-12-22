package services

import (
	"encoding/json"
	"fmt"

	"github.com/rifatismailov/Anthophila_Hive/internal/checks"
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/install"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/publish"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// ReleaseFiles — файли релізу, які можна завантажити окремо.
var ReleaseFiles = []string{install.PackageName, install.BundleName, install.SigName, install.ManifestName}

// MirrorFiles — те, що читає DocScanUpdater з теки-дзеркала (rules.mirror.url). Bundle — ті самі три файли в одному
// zip для ручного встановлення (-InstallRules), тож у zip для теки його немає.
var MirrorFiles = []string{install.PackageName, install.SigName, install.ManifestName}

type releasesSvc struct{ *core }

func (s releasesSvc) Build(ws string, req dto.BuildRequest, who string) (string, error) {
	w, err := s.ws(ws)
	if err != nil {
		return "", err
	}
	res, err := s.a.Build(w, req.Bump, req.CheckTargets, who)
	if err != nil {
		return "", err
	}
	return res.Version, nil
}

// rulesTarget — ціль, куди публікується пакет правил (не лише списки).
func rulesTarget(t workspace.Target) bool {
	return t.Kind == "folder" || t.Kind == "mirror-branch" || t.Kind == "release" || hive.IsEditionsTarget(t)
}

// page — звіт релізу, цілі, схвалення, кроки до публікації («чотири ока») і публікації цієї версії.
func (s releasesSvc) page(w *workspace.WS, v string) (*dto.ReleasePageView, *store.Release, error) {
	rel, err := s.a.DB.Release(w.Cfg.Name, v)
	if err != nil {
		return nil, nil, err
	}
	d := &dto.ReleasePageView{Rel: dto.ToReleaseView(*rel)}
	var rep struct {
		Contract *contract.Report  `json:"contract"`
		Critical *checks.SetResult `json:"critical"`
		Notes    []string          `json:"notes"`
		Source   string            `json:"source"`
	}
	if err := json.Unmarshal([]byte(rel.Report), &rep); err == nil {
		d.Report, d.Critical, d.Notes, d.Source = rep.Contract, rep.Critical, rep.Notes, rep.Source
	}
	public := false
	for _, t := range w.Cfg.Targets {
		if rulesTarget(t) {
			d.Targets = append(d.Targets, dto.ToTargetView(t))
			public = public || t.Public
		}
	}
	d.Editions = s.a.ReleaseEditions(rel)
	approvals, _ := s.a.DB.Approvals(w.Cfg.Name, rel.Version, rel.PkgSHA)
	d.Approvals = dto.ToApprovalViews(approvals)
	d.Steps = append(d.Steps, dto.StepView{Title: "Зібрано й перевірено (контракт R01–R13, тести критичних правил)", OK: rel.Result == "PASS",
		Detail: rel.Result, Action: "build"})
	if w.Cfg.FourEyes {
		st := dto.StepView{Title: "«Чотири ока»: публікує не той, хто зібрав (" + rel.BuiltBy + ")", OK: true, Action: "approve"}
		if public {
			st.OK, st.Detail = false, "для публічної цілі потрібне схвалення рецензента"
			for _, ap := range approvals {
				if ap.By != rel.BuiltBy {
					st.OK, st.Detail = true, "схвалив "+ap.By
				}
			}
		}
		d.Steps = append(d.Steps, st)
	}
	d.Ready = true
	for _, st := range d.Steps {
		d.Ready = d.Ready && st.OK
	}
	all, _ := s.a.DB.Publications(w.Cfg.Name)
	var pubs []store.Publication
	for _, p := range all {
		if (p.What == "rules" || p.What == "editions") && p.Version == v {
			pubs = append(pubs, p)
		}
	}
	d.Pubs = dto.ToPublicationViews(pubs)
	return d, rel, nil
}

func (s releasesSvc) Page(ws, version string) (*dto.ReleasePageView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	d, _, err := s.page(w, version)
	return d, err
}

func (s releasesSvc) PublishCheck(ws string, req dto.PublishRequest) (*dto.ReleasePageView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	d, rel, err := s.page(w, req.Version)
	if err != nil {
		return nil, err
	}
	t, err := w.Target(req.Target)
	if err != nil {
		return nil, err
	}
	if hive.IsEditionsTarget(*t) {
		plan, err := s.a.PlanEditions(w, rel, t.ID)
		if err != nil {
			d.Err = err.Error()
			return d, nil
		}
		d.Plan = plan
	}
	d.Confirm = dto.ToTargetViewPtr(t)
	return d, nil
}

func (s releasesSvc) Publish(ws string, req dto.PublishRequest, who string) (*dto.ReleasePageView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	t, err := w.Target(req.Target)
	if err != nil {
		return nil, err
	}
	var res *publish.Result
	var perr error
	if hive.IsEditionsTarget(*t) {
		res, perr = s.a.PublishEditions(w, req.Version, t.ID, who, req.AckPublic, nil)
	} else {
		res, perr = s.a.Publish(w, req.Version, t.ID, who, nil)
	}
	d, _, err := s.page(w, req.Version)
	if err != nil {
		return nil, err
	}
	d.Result = res
	if perr != nil {
		d.Err = perr.Error()
	}
	return d, perr
}

func (s releasesSvc) Approve(ws string, req dto.ApproveRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.Approve(w, req.Version, who, req.Note)
}

// Download — пакет релізу (або редакції), лише PASS; file=mirror — три файли теки-дзеркала.
func (s releasesSvc) Download(ws string, req dto.DownloadRequest) (*dto.DownloadView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	rel, err := s.a.DB.Release(w.Cfg.Name, req.Version)
	if err != nil {
		return nil, err
	}
	if rel.Result != "PASS" {
		return nil, fmt.Errorf("%s did not pass the checks (%s) - it cannot be downloaded", rel.Version, rel.Result)
	}
	// редакція (пакет правил редакції; списки підписуються лише під час публікації)
	d := &dto.DownloadView{Dir: rel.Dir, Label: w.Cfg.Name, Version: rel.Version}
	if req.Edition != "" {
		d.Dir = ""
		for _, e := range s.a.ReleaseEditions(rel) {
			if e.ID == req.Edition && e.Rules && e.Result == "PASS" {
				d.Dir, d.Label = e.Dir, w.Cfg.Name+"-"+e.ID
			}
		}
		if d.Dir == "" {
			return nil, fmt.Errorf("%s has no rules package of edition %q", rel.Version, req.Edition)
		}
	}
	if req.File == "mirror" {
		d.Mirror, d.Files = true, MirrorFiles
		return d, nil
	}
	for _, n := range ReleaseFiles {
		if n == req.File {
			d.Files = []string{n}
			return d, nil
		}
	}
	return nil, fmt.Errorf("unknown file %q", req.File)
}

func (s releasesSvc) RecordDownload(ws, who, detail string) {
	s.a.DB.Audit(ws, who, "download", detail)
}
