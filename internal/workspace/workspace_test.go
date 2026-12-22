package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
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
	os.WriteFile(filepath.Join(d, "critical", "classified.yar"), []byte("rule crit { strings: $a = \"службов\" condition: $a }\r\n"), 0o644)
	if _, err := w.Commit("rule", ""); err != nil {
		t.Fatal(err)
	}
	if got := w.CriticalFiles(); len(got) != 1 || got[0] != "classified.yar" {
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
	w, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	ws := strings.Join(w.Warnings, "\n")
	for _, x := range []string{"hive.yaml: editions —", "редакції full-black більше немає — публікується full", "редакції gone більше немає"} {
		if !strings.Contains(ws, x) {
			t.Errorf("no warning about %s:\n%s", x, ws)
		}
	}
	// редакції фіксовані: full-black -> full, nocrit-black -> nocrit, gone — не публікується
	if got := strings.Join(w.Cfg.Targets[0].Editions, ","); got != "full,nocrit" {
		t.Fatalf("target editions %s\n%s", got, strings.Join(w.Warnings, "\n"))
	}
	if len(w.Cfg.EditionList()) != 4 {
		t.Fatalf("editions %+v", w.Cfg.EditionList())
	}
	if err := w.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(d, "hive.yaml"))
	for _, x := range []string{"lab:", "feeds:", "black:", "own:", "abuse_ch", "black-only", "\neditions:"} {
		if strings.Contains(string(b), x) {
			t.Fatalf("%q left in hive.yaml:\n%s", x, b)
		}
	}
	if _, err := Open(d); err != nil {
		t.Fatal(err)
	}
}

func TestSelectionEditsKeepComments(t *testing.T) {
	d := filepath.Join(t.TempDir(), "org-example")
	w, err := Create(d, Config{Name: "org-example", Visibility: "private"})
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(d, "vendor"), 0o755)
	p := filepath.Join(d, "vendor", "selection.txt")
	os.WriteFile(p, []byte("# curated: office macros only\ngeneral  a  x/one.yar\n# b is noisy\nmaldoc  b  y/two.yar  # keep\n"), 0o644)
	if err := w.AddSelection([]vendor.Selection{{OutDir: "general", Source: "c", Path: "z/three.yar"}}); err != nil {
		t.Fatal(err)
	}
	n, err := w.RemoveSelectionSource("b")
	if err != nil || n != 1 {
		t.Fatalf("removed %d, %v", n, err)
	}
	b, _ := os.ReadFile(p)
	want := "# curated: office macros only\ngeneral  a  x/one.yar\n# b is noisy\ngeneral  c  z/three.yar\n"
	if string(b) != want {
		t.Fatalf("selection.txt:\n%s", b)
	}
}
