package hive

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/build"
	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

const miniGenerator = `
import re
SOURCES = {"upstream": ("%s", "%s")}
FORGE_SOURCES = {}
SOURCE_INFO = {}
RENAME = {}
DROP = {"Old_FP": "FP: clean documents"}
OLD_YEAR = 2016
INFO = {"Indicator_X"}
INFO_TAG = "docscan_info"
DOC_TAG = "docscan_doc"
`

func TestVendorGeneratorFlow(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		if _, err := os.Stat("/opt/homebrew/bin/python3"); err != nil {
			t.Skip("no python3 (needed only to import the generator settings)")
		}
	}
	d := t.TempDir()
	up, _ := gitx.Init(filepath.Join(d, "upstream"))
	put(t, up.Dir, map[string]string{
		"yara/apt.yar":   "rule APT_A { strings: $a = \"apt-a\" condition: uint16(0) == 0x5A4D and $a }\nrule Old_FP { condition: false }\nrule Lnx_Thing { condition: uint32(0) == 0x464c457f }\n",
		"yara/ind.yar":   "rule Indicator_X { strings: $a = \"x\" condition: $a }\n",
		"yara/other.yar": "rule Not_Selected { condition: false }\n",
		"LICENSE":        "MIT\r\n",
	})
	c1, _ := up.CommitAll("v1", "")
	src, _ := gitx.Init(filepath.Join(d, "rules"))
	put(t, src.Dir, map[string]string{
		"docscan-index.yar":        "include \"docscan-policy.yar\"\ninclude \"file-index.yar\"\n",
		"docscan-policy.yar":       "import \"docscan\"\nrule DS_P { meta: severity = \"HIGH\" condition: false }\n",
		"file-index.yar":           "// stale, regenerated\n",
		"general/stale.yar":        "rule Stale { condition: false }\n",
		"maldoc/vba_plaintext.yar": "rule VBA_Plain { strings: $a = \"Sub AutoOpen\" condition: $a }\n",
	})
	src.CommitAll("tree", "")
	script := filepath.Join(d, "build_vendor_rules.py")
	os.WriteFile(script, []byte(strings.Replace(strings.Replace(miniGenerator, "%s", up.Dir, 1), "%s", c1, 1)), 0o644)
	selFile := filepath.Join(d, "vendor-selection.txt")
	os.WriteFile(selFile, []byte("# out src path\ngeneral upstream yara/apt.yar\ngeneral upstream yara/ind.yar\n"), 0o644)

	a, err := Open(filepath.Join(d, "data"), yaraexec.FromEnv())
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.CreateWS(workspace.Config{Name: "pub", Visibility: "public"}, "t")
	_, seed, _ := a.NewKey(w, "rules", "env:HIVE_VENDOR_TEST_KEY", "t")
	t.Setenv("HIVE_VENDOR_TEST_KEY", seed)
	if err := a.AddSource(w, workspace.Source{ID: "rules", URL: src.Dir, Ref: "main"}, "t"); err != nil {
		t.Fatal(err)
	}
	rep, err := a.ImportVendor(w, script, selFile, "", "t", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rules != 2 || len(rep.Dropped) != 2 || len(rep.Info) != 1 {
		t.Fatalf("report %+v", rep)
	}
	r, _ := os.ReadFile(filepath.Join(w.Dir, "vendor", "report.md"))
	if !strings.Contains(string(r), "Old_FP — FP: clean documents") || !strings.Contains(string(r), "Lnx_Thing — ELF only") {
		t.Fatalf("report.md:\n%s", r)
	}
	// бібліотека: згенерований набір + відкинуті генератором з причиною
	got, _, _ := a.DB.FindRules(store.RuleQuery{WS: "pub", Origin: "rules", Text: "APT_A"})
	if len(got) != 1 || got[0].File != "general/apt.yar" {
		t.Fatalf("library %+v", got)
	}
	if st, _, _ := a.DB.FindRules(store.RuleQuery{WS: "pub", Text: "Stale"}); len(st) != 0 {
		t.Fatal("stale source file still in the library")
	}
	dr, _, _ := a.DB.FindRules(store.RuleQuery{WS: "pub", Origin: "vendor"})
	if len(dr) != 2 || dr[0].Meta["hive_dropped"] == "" {
		t.Fatalf("dropped %+v", dr)
	}

	if a.Tools.Configured() {
		b, err := a.Build(w, "patch", false, "t")
		if err != nil || !b.OK() {
			t.Fatalf("build: %v", err)
		}
		zipFiles := b.FileSHA
		if _, ok := zipFiles["general/stale.yar"]; ok {
			t.Fatal("stale generated file shipped")
		}
		for _, p := range []string{"general/apt.yar", "general/ind.yar", "file-index.yar", "docscan-index.yar", "docscan-policy.yar", "vendor-report.md"} {
			if _, ok := zipFiles[p]; !ok {
				t.Errorf("no %s in the package", p)
			}
		}
		for _, p := range []string{"maldoc/vba_plaintext.yar", "docscan.yar"} {
			if _, ok := zipFiles[p]; ok {
				t.Errorf("%s in the package (the old DocScan rules are not shipped)", p)
			}
		}
	}

	// оновлення джерела: перегляд різниці, потім закріплення
	put(t, up.Dir, map[string]string{
		"yara/apt.yar": "rule APT_A { strings: $a = \"apt-a2\" condition: uint16(0) == 0x5A4D and $a }\nrule APT_B { strings: $b = \"b\" condition: uint16(0) == 0x5A4D and $b }\nrule Old_FP { condition: false }\n",
		"yara/new.yar": "rule Brand_New { condition: false }\n",
	})
	c2, _ := up.CommitAll("v2", "")
	u, err := a.VendorUpdatePreview(w, "upstream", "main")
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]string{}
	for _, c := range u.Changes {
		st[c.Rule] = c.Status
	}
	if u.To != c2 || st["APT_A"] != "changed" || st["APT_B"] != "added" || st["Lnx_Thing"] != "removed" || len(u.NewFiles) != 2 {
		t.Fatalf("preview %+v", u)
	}
	if len(u.Added) != 1 || !strings.HasSuffix(u.Added[0], "APT_B") || u.KeptBefore >= u.KeptAfter {
		t.Fatalf("generated diff %+v", u)
	}
	if cfg, _, _ := w.Vendor(); cfg.Sources[0].Pin != c1 {
		t.Fatal("preview changed the pin")
	}
	if _, err := a.VendorPin(w, "upstream", c2, "t"); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := a.DB.FindRules(store.RuleQuery{WS: "pub", Text: "APT_B"}); len(got) != 1 {
		t.Fatal("APT_B not in the library after pinning")
	}

	// база в просторі: джерело-дерево прибрано, пакет — той самий байт у байт, рішення лишаються
	if err := a.Decide(w, workspace.Decision{Source: "rules", File: "general/apt.yar", Rule: "APT_B", Status: "drop", Reason: "FP: test"}, "t"); err != nil {
		t.Fatal(err)
	}
	before := packageFiles(t, a, w)
	if _, ok := before["general/apt.yar"]; !ok || strings.Contains(string(before["general/apt.yar"]), "APT_B") {
		t.Fatal("decision not applied before the move")
	}
	// звіт: кожне розібране правило — у наборі або з причиною; рішення — окремим розділом і в підсумку
	vrep := string(before["vendor-report.md"])
	m := regexp.MustCompile(`Rules parsed from the sources: (\d+) = kept (\d+) \+ dropped (\d+) \+ duplicates (\d+) \+ decisions (\d+)`).FindStringSubmatch(vrep)
	if m == nil || !strings.Contains(vrep, "## Decisions (1)") || !strings.Contains(vrep, "general/apt.yar: APT_B — drop — FP: test (t, ") {
		t.Fatalf("report without decisions:\n%s", vrep)
	}
	var n [5]int
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	if n[0] != n[1]+n[2]+n[3]+n[4] || n[4] != 1 {
		t.Fatalf("accounting %v", n)
	}
	// у пакеті справді n[1] правил вендорних файлів
	kept := 0
	for p, b := range before {
		if strings.HasPrefix(p, "general/") || strings.HasPrefix(p, "maldoc/") {
			kept += len(regexp.MustCompile(`(?m)^\s*(private\s+|global\s+)*rule\s+\w+`).FindAllString(string(b), -1))
		}
	}
	if kept != n[1] {
		t.Fatalf("package has %d vendor rules, the report says kept %d", kept, n[1])
	}
	moved, err := a.MigrateBase(w, "t")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(moved, ",") != "docscan-policy.yar" {
		t.Fatalf("moved %v", moved)
	}
	after := packageFiles(t, a, w)
	if len(after) != len(before) {
		t.Fatalf("files %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if string(after[p]) != string(b) {
			t.Fatalf("%s differs after the move", p)
		}
	}
	srcs, _ := w.Sources()
	if len(srcs) != 1 || srcs[0].ID != BaseID || !IsBase(srcs[0]) {
		t.Fatalf("sources %+v", srcs)
	}
	if dec, _ := w.Decisions(); len(dec) != 1 || dec[0].Source != BaseID {
		t.Fatalf("decisions %+v", dec)
	}
	if got, _, _ := a.DB.FindRules(store.RuleQuery{WS: "pub", Origin: "rules"}); len(got) != 0 {
		t.Fatalf("old source still indexed: %d", len(got))
	}
	if got, _, _ := a.DB.FindRules(store.RuleQuery{WS: "pub", Origin: BaseID, Text: "APT_A"}); len(got) != 1 {
		t.Fatal("vendor rule not in the library after the move")
	}
	if err := a.Pin(w, BaseID, "HEAD", "t"); err == nil {
		t.Fatal("pinned the base")
	}
	if _, err := a.MigrateBase(w, "t"); err == nil {
		t.Fatal("moved twice")
	}
	// policy — редагується як власні правила (base/docscan-policy.yar), іде в пакет, не видаляється
	pol := "import \"docscan\"\nrule DS_P { meta: severity = \"HIGH\" condition: false }\nrule DS_Q { meta: severity = \"MEDIUM\" condition: false }\n"
	if _, saved, err := a.SaveOwnRule(w, "policy", "other.yar", pol, "t"); err == nil || saved {
		t.Fatal("policy saved under another name")
	}
	if fs, saved, err := a.SaveOwnRule(w, "policy", PolicyFile, pol, "t"); err != nil || !saved {
		t.Fatalf("policy not saved: %v %+v", err, fs)
	}
	if got := packageFiles(t, a, w); !strings.Contains(string(got["docscan-policy.yar"]), "DS_Q") {
		t.Fatal("edited policy not in the package")
	}
	if err := a.DeleteOwnRule(w, "policy", PolicyFile, "t"); err == nil {
		t.Fatal("policy deleted")
	}
	if a.Tools.Configured() {
		if b, err := a.Build(w, "patch", false, "t"); err != nil || !b.OK() {
			t.Fatalf("build after the move: %v", err)
		}
	}
}

// packageFiles — файли пакета з поточного стану простору (без підпису).
func packageFiles(t *testing.T, a *App, w *workspace.WS) map[string][]byte {
	t.Helper()
	head, err := w.Head()
	if err != nil {
		t.Fatal(err)
	}
	in, err := a.input(w, head, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if in.VendorTree, _, err = a.vendorTree(in.WSTree, in.SourceTree); err != nil {
		t.Fatal(err)
	}
	files, _, err := build.Files(in)
	if err != nil {
		t.Fatal(err)
	}
	return files
}
