package hive

import (
	"fmt"
	"path/filepath"

	"github.com/rifatismailov/Anthophila_Hive/internal/forge"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// ---------------------------------------------------------------- YARA-Forge

// ForgeMirror — дзеркало релізів YARA-Forge у Hive (вхід для збирання правил, не для ПК).
func (a *App) ForgeMirror() *forge.Mirror {
	ep := a.ForgeEndpoint
	if ep == "" {
		ep = forge.DefaultEndpoint
	}
	return &forge.Mirror{Dir: filepath.Join(a.Data, "mirror", "yara-forge"), Endpoint: ep, Client: a.HTTP, UserAgent: "Anthophila_Hive/" + Version}
}

// ForgeCheck — перевірити останній реліз YARA-Forge і забрати новий у дзеркало.
func (a *App) ForgeCheck(who string) (*forge.Release, bool, error) {
	rel, isNew, err := a.ForgeMirror().Check()
	switch {
	case err != nil:
		a.DB.Audit("*", who, "yara-forge", "check: "+err.Error())
	case isNew:
		a.DB.Audit("*", who, "yara-forge", fmt.Sprintf("new release %s mirrored (%d file(s))", rel.Tag, len(rel.Assets)))
	}
	return rel, isNew, err
}

// get — секрет (hive:…, дозволений розкладу, — без пароля сховища).
func (a *App) get(ref string) ([]byte, error) { return secrets.Get(ref, a.Unlock) }

// SetTargetToken — токен запису наявної цілі.
func (a *App) SetTargetToken(w *workspace.WS, id, ref, who string) error {
	t, err := w.Target(id)
	if err != nil {
		return err
	}
	nt := *t
	nt.Token = ref
	return a.SaveTarget(w, nt, who)
}
