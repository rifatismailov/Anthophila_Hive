package vendor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// L1 (те саме тіло, інша назва, той самий ефект) — лишається перше, решта у звіті з причиною; той самий текст
// з іншим ефектом (індикатор) — лишається; L3 (варіант) — у звіті, правило лишається.
func TestGeneratorDuplicates(t *testing.T) {
	src, out := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(src, "a.yar"), []byte(`rule First_A { strings: $a = "dup-one" $b = "dup-two" condition: any of them }
rule Info_A { strings: $a = "dup-one" $b = "dup-two" condition: any of them }
rule Base_V { strings: $a = "var-one" $b = "var-two" $c = "var-three" condition: $a and $b }
`), 0o644)
	os.WriteFile(filepath.Join(src, "b.yar"), []byte(`rule Second_A { strings: $x = "dup-two" $y = "dup-one" condition: any of them }
rule More_V { strings: $a = "var-one" $b = "var-two" $c = "var-three" condition: $a and $b and $c }
`), 0o644)
	c := &Config{Sources: []Source{{Name: "s", URL: "https://example.org/s", Pin: "0123456789"}}, InfoTag: "docscan_info", DocTag: "docscan_doc",
		Info: []InfoRule{{Rule: "Info_A", Reason: "noisy"}}}
	sel := []Selection{{OutDir: "general", Source: "s", Path: "a.yar"}, {OutDir: "general", Source: "s", Path: "b.yar"}}
	rep, err := Build(c, sel, Inputs{Sources: map[string]string{"s": src}}, out, yaraexec.Tools{})
	if err != nil {
		t.Fatal(err)
	}
	d := strings.Join(rep.Duplicates, "\n")
	if len(rep.Duplicates) != 1 || !strings.Contains(d, "Second_A — L1: same strings and condition as First_A") {
		t.Fatalf("duplicates:\n%s", d)
	}
	b, _ := os.ReadFile(filepath.Join(out, "general", "a.yar"))
	if !strings.Contains(string(b), "rule Info_A : docscan_info") {
		t.Fatalf("indicator with the same body dropped:\n%s", b)
	}
	if s := strings.Join(rep.Similar, "\n"); !strings.Contains(s, "L3") || !strings.Contains(s, "Base_V") || !strings.Contains(s, "More_V") {
		t.Fatalf("similar: %v", rep.Similar)
	}
	r, _ := os.ReadFile(filepath.Join(out, ReportName))
	if !strings.Contains(string(r), "## Similar rules (L2 / L3)") || !strings.Contains(string(r), "Info_A (noisy)") {
		t.Fatalf("report:\n%s", r)
	}
}
