package services

import (
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
)

type settingsSvc struct{ *core }

func (s settingsSvc) Page(ws string) (*dto.SettingsView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	return &dto.SettingsView{KeysOK: s.a.Keys.Initialized(), Tokens: s.tokens(),
		RulesAuto: s.keyAuto(w.Cfg.RulesKey.Secret), ListsAuto: s.keyAuto(w.Cfg.ListsKey.Secret)}, nil
}

func (s settingsSvc) SetAuto(ws string, req dto.AutoSettingsRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.SetAuto(w, req.ToModel(), who)
}

func (s settingsSvc) SetAutoAck(ws string, req dto.AutoAckRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.SetAutoAck(w, req.ID, req.On, who)
}

func (s settingsSvc) SetFloor(ws string, req dto.FloorRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.SetFloor(w, req.Floor, who)
}

func (s settingsSvc) SaveTarget(ws string, req dto.TargetRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.SaveTarget(w, req.ToModel(), who)
}

// SetTargetToken — інший токен запису наявної цілі (решта цілі — без змін).
func (s settingsSvc) SetTargetToken(ws string, req dto.TargetTokenRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	t, err := w.Target(req.ID)
	if err != nil {
		return err
	}
	nt := *t
	nt.Token = req.Token
	return s.a.SaveTarget(w, nt, who)
}

func (s settingsSvc) DeleteTarget(ws, id, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.DeleteTarget(w, id, who)
}

func (s settingsSvc) NewKey(ws string, req dto.KeyNewRequest, who string) (*dto.KeyCreatedView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	pub, seed, err := s.a.NewKey(w, req.Kind, req.Ref, who)
	if err != nil {
		return nil, err
	}
	return &dto.KeyCreatedView{Kind: req.Kind, Ref: req.Ref, Pub: pub, SeedOnce: seed}, nil
}

func (s settingsSvc) Reproduce(ws string, req dto.ReproduceRequest) *dto.ReproduceView {
	res := &dto.ReproduceView{Version: req.Version}
	w, err := s.ws(ws)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.Files, res.Diff, err = s.a.Reproduce(w, req.Version)
	if err != nil {
		res.Err = err.Error()
	}
	return res
}

// Verify — перевірка пакета на диску чи за адресою (як hive verify): ключі простору + офіційний.
func (s settingsSvc) Verify(ws string, req dto.VerifyRequest) (*contract.Report, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	o := contract.Options{Keys: append(append([]string{w.Cfg.RulesKey.Public}, w.Cfg.RulesKey.Previous...), manifest.OfficialKeys...), NewerThan: req.Newer}
	if s.a.Tools.Configured() {
		o.Compiler = s.a.Tools
	}
	return contract.VerifyRules(req.Path, o)
}
