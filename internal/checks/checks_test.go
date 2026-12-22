package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

func texts(fs []Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.Level+" "+f.Text)
	}
	return strings.Join(s, "\n")
}

func TestLintTraps(t *testing.T) {
	src := `rule crit_bad
{
    meta:
        description = "x"
        category = "classified"
        owner = "sb"
    strings:
        $a = /[дd]ск/
        $b = /службов[^ ]{0,4} користуванн/
        $c = /\bтаємн/
        $d = "Для Службового"
        $e = /пароль.*:/
        $f = "два  пробіли"
        $g = "Upper" nocase
        $h = /\d{10}/
    condition:
        any of them
}
rule crit_nometa { strings: $a = "x" condition: $a }
`
	fs := LintCritical(src)
	s := texts(fs)
	for _, want := range []string{
		"error /[дd]ск/: кирилиця всередині",
		"{0,4} рахує БАЙТИ",
		`\b не працює з кирилицею`,
		`"Для Службового": великі літери`,
		"необмежений квантор",
		"рівно один пробіл",
		"crit_nometa: немає meta description",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in:\n%s", want, s)
		}
	}
	for _, not := range []string{`"Upper"`, `\d{10}`} {
		if strings.Contains(s, not) {
			t.Errorf("false alarm on %s:\n%s", not, s)
		}
	}
	if !HasErrors(fs) {
		t.Fatal("no errors")
	}
	if fs[0].Line != 1 && fs[0].Line != 8 {
		t.Logf("first finding on line %d", fs[0].Line)
	}
	for _, f := range fs {
		if strings.Contains(f.Text, "[дd]ск") && f.Line != 8 {
			t.Errorf("line %d, want 8", f.Line)
		}
	}
}

func TestLintImport(t *testing.T) {
	if !HasErrors(LintCritical("import \"pe\"\nrule a { condition: true }")) {
		t.Fatal("import accepted")
	}
}

// Правила, написані за CRITICAL-RULES.md, не мають давати помилок лінтера.
func TestLintExampleRules(t *testing.T) {
	for _, p := range []string{"testdata/critical-example.yar"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		fs := LintCritical(string(b))
		if HasErrors(fs) {
			t.Errorf("%s:\n%s", p, texts(fs))
		}
		t.Logf("%s: %d warnings\n%s", filepath.Base(p), len(fs), texts(fs))
	}
}

func real(t *testing.T) yaraexec.Tools {
	tl := yaraexec.FromEnv()
	if !tl.Configured() {
		t.Skip("HIVE_YARA / HIVE_YARAC are not set")
	}
	return tl
}
