package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateOpenDecisions(t *testing.T) {
	d := filepath.Join(t.TempDir(), "org-example")
	w, err := Create(d, Config{Name: "org-example", Visibility: "private", VersionFloor: "v1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(d, Config{Name: "org-example", Visibility: "private"}); err == nil {
		t.Fatal("second create accepted")
	}
	if err := w.SetDecision(Decision{Source: "s", File: "general/a.yar", Rule: "A", Status: "drop"}); err == nil {
		t.Fatal("drop without a reason accepted")
	}
	if err := w.SetDecision(Decision{Source: "s", File: "general/a.yar", Rule: "A", Status: "drop", Reason: "FP", By: "me"}); err != nil {
		t.Fatal(err)
	}
	w.SetDecision(Decision{Source: "s", File: "general/a.yar", Rule: "B", Status: "drop", Reason: "slow"})
	w.SetDecision(Decision{Source: "s", File: "general/a.yar", Rule: "A"}) // прибрати
	ds, _ := w.Decisions()
	if len(ds) != 1 || ds[0].Rule != "B" {
		t.Fatalf("decisions %+v", ds)
	}
	if _, err := w.Commit("decisions", "tester"); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(d)
	if err != nil || w2.Cfg.VersionFloor != "v1.0.0" {
		t.Fatalf("%+v %v", w2, err)
	}
	log, _ := w.Repo.Line("log", "-1", "--format=%an %s")
	if log != "tester decisions" {
		t.Fatalf("log %q", log)
	}
}

func TestRefusesBinaries(t *testing.T) {
	d := filepath.Join(t.TempDir(), "ws")
	w, err := Create(d, Config{Name: "ws", Visibility: "public"})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "critical", "sample.yar"), []byte("MZ\x90\x00 not a rule"), 0o644)
	if _, err := w.Commit("oops", ""); err == nil || !strings.Contains(err.Error(), "sample.yar") {
		t.Fatalf("binary committed: %v", err)
	}
	os.Remove(filepath.Join(d, "critical", "sample.yar"))
	os.WriteFile(filepath.Join(d, "critical", "zsu.yar"), []byte("rule crit { strings: $a = \"службов\" condition: $a }\r\n"), 0o644)
	if _, err := w.Commit("rule", ""); err != nil {
		t.Fatal(err)
	}
	if got := w.CriticalFiles(); len(got) != 1 || got[0] != "zsu.yar" {
		t.Fatalf("critical files %v", got)
	}
}

// hive.yaml старого Hive (лабораторія, стрічки, чорний список у редакціях) відкривається; старе відкидається і
// зникає з файлу при наступному збереженні.
func TestOpenLegacyConfig(t *testing.T) {
	d := filepath.Join(t.TempDir(), "org")
	if _, err := Create(d, Config{Name: "org", Visibility: "private"}); err != nil {
		t.Fatal(err)
	}
	old := `name: org
visibility: private
rules_key: {}
lists_key: {}
lab:
  sets:
    - clean
  mode: fast
  slower_yellow: 30
  slower_red: 100
feeds:
  enabled: true
  auth_key: hive:abuse_ch
  schedule: "03:00"
  known_good: true
  sources:
    - name: threatfox
      "off": true
  exceptions:
    abababababababababababababababababababababababababababababababab: FP
targets:
  - id: pcs
    kind: editions-folder
    path: /srv/x
    editions: [full-black, nocrit-black, gone]
editions:
  - id: full
    title: Повна
    rules: true
    own: true
    critical: true
    white: true
    black: true
  - id: full-black
    title: Повна без винятків
    rules: true
    critical: true
  - id: nocrit-black
    title: Без критичних
    rules: true
    black: true
  - id: lists
    title: Списки
    white: true
    black: true
  - id: black-only
    title: Лише чорний
    black: true
`
	if err := os.WriteFile(filepath.Join(d, "hive.yaml"), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(d, "rules", "org"), 0o755)
	os.WriteFile(filepath.Join(d, "rules", "org", "inc.yar"), []byte("rule ORG_X { condition: false }\n"), 0o644)
	w, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	ws := strings.Join(w.Warnings, "\n")
	for _, x := range []string{"editions[0].own", "rules/org: 1", "той самий склад, що й full", "редакції gone більше немає", "black-only: нічого публікувати"} {
		if !strings.Contains(ws, x) {
			t.Errorf("no warning about %s:\n%s", x, ws)
		}
	}
	// full без винятків (вони лише в редакції без правил), full-black — той самий склад: прибрано, ціль бере full
	if len(w.Cfg.Editions) != 3 || w.Cfg.Editions[0].White || w.Cfg.Editions[1].ID != "nocrit-black" || w.Cfg.Editions[2].ID != "lists" {
		t.Fatalf("editions %+v", w.Cfg.Editions)
	}
	if got := strings.Join(w.Cfg.Targets[0].Editions, ","); got != "full,nocrit-black" {
		t.Fatalf("target editions %s\n%s", got, strings.Join(w.Warnings, "\n"))
	}
	if err := w.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(d, "hive.yaml"))
	for _, x := range []string{"lab:", "feeds:", "black:", "own:", "abuse_ch", "black-only"} {
		if strings.Contains(string(b), x) {
			t.Fatalf("%q left in hive.yaml:\n%s", x, b)
		}
	}
	if _, err := Open(d); err != nil {
		t.Fatal(err)
	}
}
