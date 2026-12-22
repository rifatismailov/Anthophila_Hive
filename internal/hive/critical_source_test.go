package hive

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// Критичні правила з репозиторію: повна заміна (прибране в репозиторії — прибирається), тести — у сховище без
// повторів, повторна синхронізація без змін — без коміту.
func TestSyncCritical(t *testing.T) {
	d := t.TempDir()
	repo, _ := gitx.Init(filepath.Join(d, "docscan-critical"))
	put(t, repo.Dir, map[string]string{
		"critical/classified.yar": "rule ORG_CLASS_A { meta: description = \"x\" strings: $a = \"для службового користування\" condition: $a }\n",
		"critical/bank.yar":       "rule crit_b { strings: $a = \"IBAN\" condition: $a }\n",
		"tests/match/doc1.txt":    "для службового користування",
		"tests/no-match/doc2.txt": "звичайний лист",
	})
	repo.CommitAll("v1", "")
	a, err := Open(filepath.Join(d, "data"), yaraexec.Tools{})
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.CreateWS(workspace.Config{Name: "org", Visibility: "private"}, "tester")
	if err := a.SetCriticalSource(w, &workspace.CriticalSource{URL: "https://user:pass@forgejo.example/x.git"}, "tester"); err == nil {
		t.Fatal("credentials in the URL accepted")
	}
	if err := a.SetCriticalSource(w, &workspace.CriticalSource{URL: repo.Dir, Token: "forgejo_read"}, "tester"); err != nil {
		t.Fatal(err)
	}
	if w.Cfg.CriticalSource.Token != "hive:forgejo_read" || w.Cfg.CriticalSource.Ref != "main" {
		t.Fatalf("source %+v", w.Cfg.CriticalSource)
	}
	w.Cfg.CriticalSource.Token = "" // локальний репозиторій — без токена
	changed, n, nt, err := a.SyncCritical(w, "tester")
	if err != nil || !changed || n != 2 || nt != 2 {
		t.Fatalf("sync: %v %v %d %d", err, changed, n, nt)
	}
	if got := w.CriticalFiles(); len(got) != 2 {
		t.Fatalf("critical files %v", got)
	}
	if changed, _, _, err := a.SyncCritical(w, "tester"); err != nil || changed {
		t.Fatalf("second sync changed: %v %v", changed, err)
	}
	os.Remove(filepath.Join(repo.Dir, "critical", "bank.yar"))
	repo.CommitAll("v2", "")
	if changed, n, _, err := a.SyncCritical(w, "tester"); err != nil || !changed || n != 1 {
		t.Fatalf("removal: %v %v %d", err, changed, n)
	}
	if got := w.CriticalFiles(); len(got) != 1 || got[0] != "classified.yar" {
		t.Fatalf("after removal %v", got)
	}
	tests, _ := w.Tests()
	if len(tests) != 2 {
		t.Fatalf("tests duplicated: %d", len(tests))
	}
}
