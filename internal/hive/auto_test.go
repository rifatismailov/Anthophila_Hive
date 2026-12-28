package hive

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// autoWS — простір з деревом правил у git (policy з шаблону + одне вендорне правило), ключами, ціллю-текою і
// чистим набором: exe з рядком clean-hit-marker і чистий pdf.
func autoWS(t *testing.T, tools yaraexec.Tools) (*App, *workspace.WS, string) {
	t.Helper()
	d := t.TempDir()
	policy, err := os.ReadFile("template/default/base/docscan-policy.yar")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := gitx.Init(filepath.Join(d, "rules-src"))
	put(t, src.Dir, map[string]string{
		"docscan-index.yar":  "include \"docscan-policy.yar\"\ninclude \"file-index.yar\"\n",
		"docscan-policy.yar": string(policy),
		"file-index.yar":     "include \"general/a.yar\"\n",
		"general/a.yar":      "rule Vendor_A { strings: $a = \"vendor-a-marker\" condition: $a }\n",
	})
	src.CommitAll("rules", "")
	clean := filepath.Join(d, "clean")
	put(t, clean, map[string]string{
		"tool.exe":  "MZ.... clean-hit-marker ....",
		"plain.exe": "MZ nothing",
		"skip.txt":  "clean-hit-marker",
	})
	a, err := Open(filepath.Join(d, "data"), tools)
	if err != nil {
		t.Fatal(err)
	}
	w, err := a.CreateWS(workspace.Config{Name: "org", Visibility: "private", VersionFloor: "v1.0.0"}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	_, seed, _ := a.NewKey(w, "rules", "env:HIVE_TEST_AUTO_RULES", "tester")
	t.Setenv("HIVE_TEST_AUTO_RULES", seed)
	_, lseed, _ := a.NewKey(w, "lists", "env:HIVE_TEST_AUTO_LISTS", "tester")
	t.Setenv("HIVE_TEST_AUTO_LISTS", lseed)
	if err := a.AddSource(w, workspace.Source{ID: "rules", URL: src.Dir, Ref: "main"}, "tester"); err != nil {
		t.Fatal(err)
	}
	w.Cfg.Targets = []workspace.Target{{ID: "share", Kind: "folder", Path: filepath.Join(d, "share")}}
	w.Cfg.Auto = workspace.AutoConfig{Enabled: true, CleanSet: clean}
	w.SaveConfig()
	w.Commit("targets, auto", "tester")
	return a, w, d
}

func ownFile(t *testing.T, a *App, w *workspace.WS, name, text string) {
	t.Helper()
	put(t, w.Dir, map[string]string{"rules/org/" + name: text})
	if err := a.commit(w, "own "+name, "tester"); err != nil {
		t.Fatal(err)
	}
}

func TestCycle(t *testing.T) {
	tools := yaraexec.FromEnv()
	if !tools.Configured() {
		t.Skip("HIVE_YARA / HIVE_YARAC are not set")
	}
	a, w, d := autoWS(t, tools)
	// 1. перший цикл: усе зелене -> опубліковано
	c := a.RunCycle(w, "schedule")
	if c.Outcome != "published" || c.Version != "v1.0.1" || len(c.Published) != 1 {
		t.Fatalf("first cycle: %+v", c)
	}
	if _, err := os.Stat(filepath.Join(d, "share", "DocScan-rules.zip")); err != nil {
		t.Fatal("not published to the folder")
	}
	if c.Clean["INFO"] != 2 {
		t.Fatalf("clean counts %v", c.Clean)
	}
	// 2. нічого не змінилось -> не публікується
	if c := a.RunCycle(w, "schedule"); c.Outcome != "unchanged" {
		t.Fatalf("second cycle: %+v", c)
	}
	// 3. правило, що дає HIGH на чистому exe -> стоп, чекає людину; прийняти -> опубліковано
	ownFile(t, a, w, "hit.yar", "rule ORG_Hit { strings: $a = \"clean-hit-marker\" condition: $a }\n")
	c = a.RunCycle(w, "schedule")
	if c.Outcome != "stopped" || !c.Pending || len(c.Regressions) != 1 || c.Regressions[0].Path != "tool.exe" || c.Regressions[0].Reasons[0] != "rule:ORG_Hit" {
		t.Fatalf("regression cycle: %+v", c)
	}
	if got := a.LastCycle("org"); got == nil || !got.Pending {
		t.Fatal("state not saved")
	}
	if _, err := a.Accept(w, "v1.0.9", "admin"); err == nil {
		t.Fatal("accepted a version that is not waiting")
	}
	if c, err := a.Accept(w, c.Version, "admin"); err != nil || c.Outcome != "published" || c.Accepted != "admin" {
		t.Fatalf("accept: %+v %v", c, err)
	}
	// тепер це опубліковано: той самий збіг уже не новий
	os.Remove(filepath.Join(w.Dir, "rules", "org", "hit.yar"))
	ownFile(t, a, w, "hit.yar", "rule ORG_Hit { strings: $a = \"clean-hit-marker\" condition: $a }\nrule ORG_Other { strings: $a = \"other-marker-x\" condition: $a }\n")
	if c := a.RunCycle(w, "schedule"); c.Outcome != "published" || c.Added != 1 {
		t.Fatalf("after accept: %+v", c)
	}
	// 4. обсяг зміни понад межу -> стоп
	w.Cfg.Auto.MaxRuleChange = 1
	w.SaveConfig()
	ownFile(t, a, w, "many.yar", "rule ORG_M1 { strings: $a = \"many-one-x\" condition: $a }\nrule ORG_M2 { strings: $a = \"many-two-x\" condition: $a }\n")
	if c := a.RunCycle(w, "schedule"); c.Outcome != "stopped" || !c.Pending || c.Added != 2 || !strings.Contains(c.Reason, "limit 1") {
		t.Fatalf("change limit: %+v", c)
	}
	// 5. контракт: правило з severity у виявленні — збирання не йде, публікації немає
	w.Cfg.Auto.MaxRuleChange = 0
	w.SaveConfig()
	ownFile(t, a, w, "sev.yar", "rule ORG_Sev { meta: severity = \"HIGH\" condition: false }\n")
	if c := a.RunCycle(w, "schedule"); c.Outcome != "failed" || !strings.Contains(c.Reason, "DocScan contract") {
		t.Fatalf("contract: %+v", c)
	}
	os.Remove(filepath.Join(w.Dir, "rules", "org", "sev.yar"))
	a.commit(w, "rm sev", "tester")
	// 6. без чистого набору — крок пропускається, реліз публікується
	w.Cfg.Auto.CleanSet = ""
	w.SaveConfig()
	if c := a.RunCycle(w, "schedule"); c.Outcome != "published" || !strings.Contains(fmt.Sprint(c.Steps), "clean set is not configured") {
		t.Fatalf("no clean set: %+v", c)
	}
}

func TestCycleWithoutYara(t *testing.T) {
	a, err := Open(t.TempDir(), yaraexec.Tools{})
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.CreateWS(workspace.Config{Name: "org", Visibility: "private"}, "tester")
	if c := a.RunCycle(w, "schedule"); c.Outcome != "failed" || !strings.Contains(c.Reason, "DocScan yara") {
		t.Fatalf("%+v", c)
	}
}

// Власне правило зберігається лише після перевірки: контракт, компіляція, чистий набір.
func TestSaveOwnRule(t *testing.T) {
	tools := yaraexec.FromEnv()
	if !tools.Configured() {
		t.Skip("HIVE_YARA / HIVE_YARAC are not set")
	}
	a, w, _ := autoWS(t, tools)
	cases := []struct{ kind, name, text, want string }{
		{"detection", "sev.yar", "rule ORG_S { meta: severity = \"HIGH\" condition: false }\n", "contract"},
		{"detection", "dup.yar", "rule Vendor_A { strings: $a = \"zzz-dup\" condition: $a }\n", "уже є"},
		{"detection", "bad.yar", "rule ORG_Bad { strings: $a = \"x\" condition: $b }\n", "compile"},
		{"detection", "slow.yar", "rule ORG_Slow { strings: $a = /a.*b/ condition: $a }\n", "slow"},
		{"detection", "hit.yar", "rule ORG_Hit { strings: $a = \"clean-hit-marker\" condition: $a }\n", "clean file"},
		{"policy", "p.yar", "import \"docscan\"\nrule ORG_P { meta: severity = \"HIGH\" condition: true }\n", "contract"},
	}
	for _, c := range cases {
		rc, err := a.SaveOwnRule(w, c.kind, c.name, c.text, "tester")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if rc.OK() || !strings.Contains(strings.ToLower(strings.Join(rc.Problems, " ")), c.want) {
			t.Errorf("%s: want %q, problems %v findings %v", c.name, c.want, rc.Problems, rc.Findings)
		}
		if _, err := os.Stat(w.OwnPath(c.kind, c.name)); err == nil {
			t.Errorf("%s saved", c.name)
		}
	}
	// docscan_info: індикатор — на чистому файлі не підвищує вердикт, зберігається
	rc, err := a.SaveOwnRule(w, "detection", "info.yar", "rule ORG_Info : docscan_info { strings: $a = \"clean-hit-marker\" condition: $a }\n", "tester")
	if err != nil || !rc.OK() || rc.Scanned != 2 {
		t.Fatalf("info rule: %+v %v", rc, err)
	}
	if _, err := os.Stat(w.OwnPath("detection", "info.yar")); err != nil {
		t.Fatal("info rule not saved")
	}
	// політика ORG_ з severity INFO на чистому файлі — гаразд
	rc, err = a.SaveOwnRule(w, "policy", "p.yar", "import \"docscan\"\nrule ORG_P { meta: severity = \"INFO\" finding = \"ORG_P\" text = \"x\" condition: true }\n", "tester")
	if err != nil || !rc.OK() {
		t.Fatalf("policy: %+v %v", rc, err)
	}
	// критичне правило і тести
	crit := "rule ORG_CLASS_MARK {\n meta:\n  description = \"x\"\n  category = \"class\"\n strings:\n  $a = \"гриф-тест\"\n condition:\n  $a\n}\n"
	if err := a.AddTest(w, "match", "a.txt", strings.NewReader("документ гриф-тест тут"), "tester"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddTest(w, "no-match", "b.txt", strings.NewReader("звичайний лист"), "tester"); err != nil {
		t.Fatal(err)
	}
	if rc, err := a.SaveOwnRule(w, "critical", "class.yar", crit, "tester"); err != nil || !rc.OK() || rc.Critical == nil || rc.Critical.Match != 1 {
		t.Fatalf("critical: %+v %v", rc, err)
	}
	miss := strings.Replace(crit, "гриф-тест", "інше-слово", 1)
	if rc, _ := a.SaveOwnRule(w, "critical", "class.yar", miss, "tester"); rc.OK() {
		t.Fatal("critical rule that misses its match document saved")
	}
	if err := a.DeleteOwnRule(w, "detection", "info.yar", "tester"); err != nil {
		t.Fatal(err)
	}
	// без чистого набору правило зберігається (як у циклі: перевірка пропускається, примітка)
	w.Cfg.Auto.CleanSet = ""
	w.SaveConfig()
	rc, err = a.SaveOwnRule(w, "detection", "noclean.yar", "rule ORG_NoClean { strings: $a = \"clean-hit-marker\" condition: $a }\n", "tester")
	if err != nil || !rc.OK() || !strings.Contains(strings.Join(rc.Notes, " "), "clean set is not configured") {
		t.Fatalf("no clean set: %+v %v", rc, err)
	}
	if _, err := os.Stat(w.OwnPath("detection", "noclean.yar")); err != nil {
		t.Fatal("rule not saved without a clean set")
	}
}
