package services

import (
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
)

type cyclesSvc struct{ *core }

func (s cyclesSvc) Running(ws string) bool {
	_, ok := s.cycles.Load(ws)
	return ok
}

// State — сторінка «Стан»: останній цикл, що заважає автоматиці, релізи, публікації, журнал.
func (s cyclesSvc) State(ws string) (*dto.StateView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	c := w.Cfg
	d := &dto.StateView{Cycle: dto.ToCycleView(s.a.LastCycle(c.Name)), Auto: dto.ToAutoView(c.Auto), Own: map[string]int{},
		Running: s.Running(c.Name)}
	for _, k := range contract.Kinds {
		d.Own[string(k)] = len(w.OwnFiles(string(k)))
	}
	if cfg, _, err := w.Vendor(); err == nil && cfg != nil {
		d.Sources = len(cfg.Sources)
	}
	d.RulesAuto, d.ListsAuto = s.keyAuto(c.RulesKey.Secret), s.keyAuto(c.ListsKey.Secret)
	if !s.a.Tools.Configured() {
		d.Warn = append(d.Warn, "немає DocScan yara / yarac: цикл нічого не публікує")
	}
	if c.RulesKey.Public == "" {
		d.Warn = append(d.Warn, "немає ключа підпису правил (Налаштування → Ключі)")
	} else if c.Auto.Enabled && !d.RulesAuto {
		d.Warn = append(d.Warn, "щоденний цикл увімкнено, але ключ правил "+c.RulesKey.Secret+" не дозволено розкладу: цикл зупиниться на підписі (Налаштування → Ключі → «дозволити розкладу»)")
	}
	if c.Auto.Enabled && c.Auto.CleanSet == "" {
		d.Warn = append(d.Warn, "немає чистого набору (Налаштування → Автоматика): цикл щоразу чекатиме людину")
	}
	if len(c.Targets) == 0 {
		d.Warn = append(d.Warn, "немає цілей публікації (Налаштування → Цілі)")
	}
	rels, _ := s.a.DB.Releases(c.Name)
	if len(rels) > 5 {
		rels = rels[:5]
	}
	d.Releases = dto.ToReleaseViews(rels)
	pubs, _ := s.a.DB.Publications(c.Name)
	if len(pubs) > 8 {
		pubs = pubs[:8]
	}
	d.Pubs = dto.ToPublicationViews(pubs)
	audit, _ := s.a.DB.AuditLog(c.Name, 12)
	d.Audit = dto.ToAuditViews(audit)
	return d, nil
}

func (s cyclesSvc) Run(ws, who string) (*dto.CycleView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	if _, busy := s.cycles.LoadOrStore(w.Cfg.Name, true); busy {
		return nil, ErrBusy
	}
	defer s.cycles.Delete(w.Cfg.Name)
	return dto.ToCycleView(s.a.RunCycle(w, who)), nil
}

func (s cyclesSvc) Accept(ws string, req dto.CycleAcceptRequest, who string) (*dto.CycleView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	if _, busy := s.cycles.LoadOrStore(w.Cfg.Name, true); busy {
		return nil, ErrBusy
	}
	defer s.cycles.Delete(w.Cfg.Name)
	c, err := s.a.Accept(w, req.Version, who)
	if err != nil {
		return nil, err
	}
	return dto.ToCycleView(c), nil
}

func (s cyclesSvc) Start(ws, who string) bool {
	w, err := s.ws(ws)
	if err != nil {
		return false
	}
	if _, busy := s.cycles.LoadOrStore(w.Cfg.Name, true); busy {
		return false
	}
	go func() {
		defer s.cycles.Delete(w.Cfg.Name)
		s.a.RunCycle(w, who)
	}()
	return true
}

func (s cyclesSvc) Schedules() []dto.ScheduleView {
	var out []dto.ScheduleView
	for _, name := range s.a.Workspaces() {
		w, err := s.ws(name)
		if err != nil {
			continue
		}
		v := dto.ScheduleView{WS: name, Enabled: w.Cfg.Auto.Enabled, At: w.Cfg.Auto.At()}
		if c := s.a.LastCycle(name); c != nil {
			v.LastStarted = c.Started
		}
		out = append(out, v)
	}
	return out
}
