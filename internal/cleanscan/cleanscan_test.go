package cleanscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

func TestVerdictLikeWatcher(t *testing.T) {
	d := docscanJSON{Verdict: "INFO", YaraFileMatches: []string{"A"}}
	if v, r := verdict("general", d, false); v != "HIGH" || len(r) != 1 || r[0] != "rule:A" {
		t.Fatalf("general: %s %v", v, r)
	}
	if v, _ := verdict("document", d, false); v != "MEDIUM" {
		t.Fatalf("document: %s", v)
	}
	// docscan_doc і частини документа — лише для документів
	d = docscanJSON{Verdict: "INFO", YaraDocMatches: []string{"D"}, YaraMatches: []string{"V"}}
	if v, _ := verdict("general", d, false); v != "INFO" {
		t.Fatalf("doc rule on exe: %s", v)
	}
	if v, r := verdict("document", d, false); v != "MEDIUM" || len(r) != 2 {
		t.Fatalf("doc rule on document: %s %v", v, r)
	}
	if v, _ := verdict("document", docscanJSON{Verdict: "HIGH", Findings: []string{"DDE_AUTO"}}, false); v != "HIGH" {
		t.Fatalf("policy HIGH: %s", v)
	}
}

func TestCompare(t *testing.T) {
	old := &Result{Files: []File{{Path: "a.exe", SHA256: "1", Verdict: "HIGH", Reasons: []string{"rule:Old"}}, {Path: "b.docx", SHA256: "2", Verdict: "INFO"}}}
	cur := &Result{Files: []File{
		{Path: "a.exe", SHA256: "1", Verdict: "HIGH", Reasons: []string{"rule:Old"}},                  // те саме — не нове
		{Path: "b.docx", SHA256: "2", Verdict: "MEDIUM", Reasons: []string{"finding:MACRO_AUTOEXEC"}}, // нове
		{Path: "c.pdf", SHA256: "3", Verdict: "INFO"},
	}}
	rs := Compare(old, cur)
	if len(rs) != 1 || rs[0].Path != "b.docx" || rs[0].Was != "INFO" {
		t.Fatalf("%+v", rs)
	}
	cur.Files[0].Reasons = append(cur.Files[0].Reasons, "rule:New")
	if rs := Compare(old, cur); len(rs) != 2 || rs[0].Reasons[0] != "rule:New" {
		t.Fatalf("new rule on a HIGH file: %+v", rs)
	}
	if rs := Compare(nil, cur); len(rs) != 2 {
		t.Fatalf("no published package: %+v", rs)
	}
}

// Справжня DocScan yara: правило виявлення на exe — HIGH, з тегом docscan_info — ні; файли без категорії пропускаються.
func TestScanDocScanYara(t *testing.T) {
	tools := yaraexec.FromEnv()
	if !tools.Configured() {
		t.Skip("HIVE_YARA / HIVE_YARAC not set")
	}
	pkg, set := t.TempDir(), t.TempDir()
	policy, err := os.ReadFile("../hive/template/default/base/docscan-policy.yar")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(pkg, "docscan-policy.yar"), policy, 0o644)
	os.WriteFile(filepath.Join(pkg, "docscan-index.yar"), []byte("include \"docscan-policy.yar\"\ninclude \"file-index.yar\"\n"), 0o644)
	os.WriteFile(filepath.Join(pkg, "file-index.yar"), []byte("include \"org/a.yar\"\n"), 0o644)
	os.MkdirAll(filepath.Join(pkg, "org"), 0o755)
	write := func(rule string) {
		os.WriteFile(filepath.Join(pkg, "org", "a.yar"), []byte(rule), 0o644)
	}
	write("rule ORG_Marker { strings: $a = \"clean-set-marker-1234\" condition: $a }\n")
	os.WriteFile(filepath.Join(set, "tool.exe"), []byte("MZ....clean-set-marker-1234...."), 0o644)
	os.WriteFile(filepath.Join(set, "note.txt"), []byte("clean-set-marker-1234"), 0o644)
	os.WriteFile(filepath.Join(set, "plain.exe"), []byte("MZ nothing here"), 0o644)
	r, err := Scan(tools, pkg, set)
	if err != nil {
		t.Fatal(err)
	}
	if r.Skipped != 1 || len(r.Files) != 2 {
		t.Fatalf("files %+v skipped %d", r.Files, r.Skipped)
	}
	got := map[string]File{}
	for _, f := range r.Files {
		got[f.Path] = f
	}
	if f := got["tool.exe"]; f.Verdict != "HIGH" || len(f.Reasons) != 1 || f.Reasons[0] != "rule:ORG_Marker" {
		t.Fatalf("tool.exe %+v", f)
	}
	if f := got["plain.exe"]; f.Verdict != "INFO" {
		t.Fatalf("plain.exe %+v", f)
	}
	write("rule ORG_Marker : docscan_info { strings: $a = \"clean-set-marker-1234\" condition: $a }\n")
	r2, err := Scan(tools, pkg, set)
	if err != nil {
		t.Fatal(err)
	}
	if rs := Compare(nil, r2); len(rs) != 0 {
		t.Fatalf("docscan_info raised the verdict: %+v", rs)
	}
	if rs := Compare(r2, r); len(rs) != 1 || rs[0].Path != "tool.exe" {
		t.Fatalf("regression not found: %+v", rs)
	}
}
