package hive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

func keyServer(t *testing.T, dir, ws, pass string) (*App, *workspace.WS) {
	t.Helper()
	a, err := Open(dir, yaraexec.FromEnv())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Keys.Init([]byte(pass)); err != nil {
		t.Fatal(err)
	}
	a.Unlock = func(string) ([]byte, error) { return []byte(pass), nil }
	w, err := a.CreateWS(workspace.Config{Name: ws, Visibility: "private"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"rules", "lists"} {
		if _, _, err := a.NewKey(w, k, "hive:"+ws+"-"+k, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	return a, w
}

func TestKeyTransfer(t *testing.T) {
	d := t.TempDir()
	// старий сервер: ключі в сховищі (правила дозволені розкладу), токен Pollen, ціль-тека і git-ціль
	old, ow := keyServer(t, filepath.Join(d, "old"), "org-example", "old keystore passphrase")
	if err := old.AllowSecret("org-example-rules", []byte("old keystore passphrase"), "admin"); err != nil {
		t.Fatal(err)
	}
	if err := old.Keys.Put("git_token", "token", "", []byte("ghp_secretvalue0123456789abcdefghij"), []byte("old keystore passphrase"), "admin", false); err != nil {
		t.Fatal(err)
	}
	old.Keys.Allow("git_token", []byte("old keystore passphrase"))
	ow.Cfg.Targets = []workspace.Target{
		{ID: "share", Kind: "folder", Path: "/Users/someone/share"},
		{ID: "pollen", Kind: "editions-branch", Repo: "https://example.invalid/pollen.git", Token: "hive:git_token", Public: true, AutoAck: "admin 2026-12-22"},
	}
	ow.SaveConfig()
	data, pub, err := old.ExportKeys(ow, []byte("transfer file password"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"ghp_secretvalue", "/Users/someone"} {
		if strings.Contains(string(data), leak) {
			t.Fatalf("the transfer file is not encrypted: has %q", leak)
		}
	}
	if pub.Rules.Seed != "" || pub.Tokens[0].Value != "" || len(pub.Targets) != 1 || pub.Targets[0].ID != "pollen" {
		t.Fatalf("summary: %+v", pub)
	}
	if _, _, err := old.ExportKeys(ow, []byte("short"), "admin"); err == nil {
		t.Fatal("a short file password was accepted")
	}

	// новий сервер: свої ключі вже є (install.sh), правила дозволені розкладу
	nw, w := keyServer(t, filepath.Join(d, "new"), "anthophila", "new keystore passphrase")
	nw.AllowSecret("anthophila-rules", []byte("new keystore passphrase"), "admin")
	ownRules := w.Cfg.RulesKey.Public
	if _, err := nw.ImportKeys(w, data, []byte("wrong password"), "admin"); err == nil || !strings.Contains(err.Error(), "wrong file password") {
		t.Fatalf("wrong file password: %v", err)
	}
	report, err := nw.ImportKeys(w, data, []byte("transfer file password"), "admin")
	if err != nil {
		t.Fatal(err, report)
	}
	if w.Cfg.RulesKey.Public != ow.Cfg.RulesKey.Public || w.Cfg.ListsKey.Public != ow.Cfg.ListsKey.Public {
		t.Fatalf("keys not current: %+v", w.Cfg.RulesKey)
	}
	if !contains(w.Cfg.RulesKey.Previous, ownRules) {
		t.Fatalf("the key of the new server is not in the previous keys: %v", w.Cfg.RulesKey.Previous)
	}
	// новий сервер підписує старим ключем: секрет у його сховищі відповідає публічному ключу
	seed, err := secrets.Get(w.Cfg.RulesKey.Secret, nw.Unlock)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := seedPublic(string(seed)); p != ow.Cfg.RulesKey.Public {
		t.Fatal("the imported seed does not match")
	}
	auto := map[string]bool{}
	for _, e := range nw.Keys.List() {
		auto[e.Name] = e.Auto
	}
	rulesName := strings.TrimPrefix(w.Cfg.RulesKey.Secret, "hive:")
	if !auto[rulesName] || !auto["git_token"] {
		t.Fatalf("not allowed for the schedule: %v", auto)
	}
	if tg, err := w.Target("pollen"); err != nil || tg.Token != "hive:git_token" || tg.AutoAck == "" {
		t.Fatalf("target: %+v %v", tg, err)
	}
	if _, err := w.Target("share"); err == nil {
		t.Fatal("a folder target of the old server was imported")
	}
	// повторний імпорт нічого не ламає
	report, err = nw.ImportKeys(w, data, []byte("transfer file password"), "admin")
	if err != nil || !strings.Contains(strings.Join(report, "\n"), "already") {
		t.Fatalf("second import: %v %v", err, report)
	}
	if b, _ := os.ReadFile(filepath.Join(w.Dir, "hive.yaml")); strings.Contains(string(b), "ghp_") {
		t.Fatal("token in hive.yaml")
	}
}
