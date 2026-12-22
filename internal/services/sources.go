package services

import (
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
)

type sourcesSvc struct{ *core }

func (s sourcesSvc) Page(ws string) (*dto.SourcesView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	d := &dto.SourcesView{Base: hive.BaseFiles(w)}
	if cfg, _, _ := w.Vendor(); cfg != nil {
		d.Vendor = &dto.VendorSummaryView{Drop: len(cfg.Drop), Info: len(cfg.Info), OldYear: cfg.OldYear}
	}
	srcs, err := s.a.VendorSources(w)
	if err != nil {
		return nil, err
	}
	d.Sources = dto.ToSourceViews(srcs)
	for _, x := range srcs {
		if x.Name == "yara-forge" {
			d.ForgePin = strings.TrimPrefix(x.Pin, "release:")
		}
	}
	d.Forge, _ = s.a.ForgeMirror().Releases()
	if len(d.Forge) > 5 {
		d.Forge = d.Forge[:5]
	}
	rep, _ := s.a.VendorReport(w)
	d.Report = rep != ""
	return d, nil
}

func (s sourcesSvc) Add(ws string, req dto.SourceAddRequest, who string) (int, error) {
	w, err := s.ws(ws)
	if err != nil {
		return 0, err
	}
	return s.a.AddVendorSource(w, req.ToModel(), req.Out, req.What, req.License, who)
}

func (s sourcesSvc) Remove(ws, name, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.RemoveVendorSource(w, name, who)
}

// Report — vendor-report.md ("" — генератора ще не було).
func (s sourcesSvc) Report(ws string) string {
	w, err := s.ws(ws)
	if err != nil {
		return ""
	}
	rep, _ := s.a.VendorReport(w)
	return rep
}

func (s sourcesSvc) ForgeCheck(who string) (string, bool, error) {
	rel, isNew, err := s.a.ForgeCheck(who)
	if err != nil {
		return "", false, err
	}
	return rel.Tag, isNew, nil
}

func (s sourcesSvc) ForgeFile(req dto.ForgeFileRequest) (string, error) {
	return s.a.ForgeMirror().File(req.Tag, req.Name)
}
