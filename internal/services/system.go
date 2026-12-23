package services

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
)

// ---------------------------------------------------------------- System

type systemSvc struct{ *core }

func (s systemSvc) Version() string           { return hive.Version }
func (s systemSvc) ToolsConfigured() bool     { return s.a.Tools.Configured() }
func (s systemSvc) KeystoreInitialized() bool { return s.a.Keys.Initialized() }

func (s systemSvc) KeystoreNeeded(ws string) bool {
	w, err := s.ws(ws)
	if err != nil {
		return true
	}
	for _, ref := range []string{w.Cfg.RulesKey.Secret, w.Cfg.ListsKey.Secret} {
		if strings.HasPrefix(ref, "hive:") && !s.keyAuto(ref) {
			return true
		}
	}
	return false
}

func (s systemSvc) KeePassNeeded(ws string) bool {
	w, err := s.ws(ws)
	if err != nil {
		return false
	}
	for _, ref := range []string{w.Cfg.RulesKey.Secret, w.Cfg.ListsKey.Secret} {
		if strings.HasPrefix(ref, "keepassxc:") {
			return true
		}
	}
	return false
}

func (s systemSvc) WithPassphrases(hivePass, kdbxPass string) func() {
	s.a.Unlock = func(what string) ([]byte, error) {
		pw := kdbxPass
		if what == "hive" {
			pw = hivePass
		}
		if pw == "" {
			return nil, fmt.Errorf("enter the keystore passphrase in the form")
		}
		return []byte(pw), nil
	}
	return func() { s.a.Unlock = nil }
}

// ---------------------------------------------------------------- Workspaces

type workspacesSvc struct{ *core }

func (s workspacesSvc) Names() []string { return s.a.Workspaces() }

func (s workspacesSvc) View(ws string) (*dto.WorkspaceView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	return dto.ToWorkspaceView(w), nil
}

func (s workspacesSvc) Create(req dto.WorkspaceCreateRequest, who string) (string, error) {
	w, err := s.a.CreateWS(req.ToModel(), who)
	if err != nil {
		return "", err
	}
	if _, err := s.a.SeedDefault(w, who); err != nil { // база DocScan, вендори, вибір, рішення
		return "", err
	}
	return w.Cfg.Name, nil
}

func (s workspacesSvc) Export(ws, who string) (string, func(), error) {
	w, err := s.ws(ws)
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "hive-export-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	out := filepath.Join(dir, "ws.tar.gz")
	n, b, err := s.a.ExportWS(w, out)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	s.a.DB.Audit(w.Cfg.Name, who, "export", fmt.Sprintf("workspace archive: %d files, %d test files", n, b))
	return out, cleanup, nil
}

func (s workspacesSvc) Import(ws string, archive io.Reader, who string) (int, int, []string, error) {
	w, err := s.ws(ws)
	if err != nil {
		return 0, 0, nil, err
	}
	tmp, err := os.CreateTemp("", "hive-import-*.tar.gz")
	if err != nil {
		return 0, 0, nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, archive); err != nil {
		tmp.Close()
		return 0, 0, nil, err
	}
	tmp.Close()
	return s.a.ImportWS(w, tmp.Name(), who)
}
