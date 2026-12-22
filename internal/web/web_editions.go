package web

import (
	"net/http"

	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

type editionsData struct {
	Editions []workspace.Edition
	Default  bool                // набір за замовчуванням (не збережений у hive.yaml)
	Targets  []workspace.Target  // цілі редакцій
	Used     map[string][]string // id редакції -> цілі, що її публікують
	Building bool                // збирання збирає редакції (є ціль редакцій)
}

func (s *Server) editionsPage(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := editionsData{Editions: ws.Cfg.EditionList(), Default: true, Used: map[string][]string{},
		Building: hive.HasEditionsTarget(ws.Cfg)}
	for _, t := range ws.Cfg.Targets {
		if !hive.IsEditionsTarget(t) {
			continue
		}
		d.Targets = append(d.Targets, t)
		es, _ := ws.Cfg.TargetEditions(t)
		for _, e := range es {
			d.Used[e.ID] = append(d.Used[e.ID], t.ID)
		}
	}
	s.render(w, r, "editions", "Редакції", d)
}
