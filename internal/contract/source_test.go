package contract

import (
	"os"
	"strings"
	"testing"
)

// has — серед помилок (want error) / зауважень є текст з sub.
func has(fs []Finding, level, sub string) bool {
	for _, f := range fs {
		if f.Level == level && strings.Contains(f.Text, sub) {
			return true
		}
	}
	return false
}

const goodDetection = `import "pe"
rule ORG_Tool_Dropper : docscan_doc {
    meta:
        description = "dropper of the organisation's incident"
    strings:
        $a = "evil-marker"
    condition:
        uint16(0) == 0x5a4d and $a and filename != ""
}
`

const goodPolicy = `import "docscan"
rule ORG_MACRO_SHELL {
    meta:
        severity = "HIGH"
        finding = "ORG_MACRO_SHELL"
        text = "macro runs a shell"
        disarm = "macro"
        mitre = "T1059"
    condition:
        docscan.has_macros
}
`

const goodCritical = `rule ORG_BANK_CARD {
    meta:
        description = "card number"
        category = "bank"
        owner = "security"
        author = "admin"
        date = "2026-12-22"
    strings:
        $c = /(картк[^ ]{0,8}|card) [0-9]{16}/
        $t = "номер картки"
    condition:
        any of them
}
`

func TestCheckFileGood(t *testing.T) {
	for k, src := range map[Kind]string{Detection: goodDetection, Policy: goodPolicy, Critical: goodCritical} {
		if fs := CheckFile(k, "x.yar", []byte(src)); len(fs) != 0 {
			t.Errorf("%s: %v", k, fs)
		}
	}
}

func TestCheckFileDetection(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"severity", `rule A { meta: severity = "HIGH" condition: true }`, "meta.severity"},
		{"docscan import", "import \"docscan\"\nrule A { condition: true }", `import "docscan"`},
		{"elf import", "import \"elf\"\nrule A { condition: true }", "не для Windows"},
		{"other import", "import \"cuckoo\"\nrule A { condition: true }", "може імпортувати лише"},
		{"elf magic", `rule A { condition: uint32(0) == 0x464c457f }`, "ELF only"},
		{"linux name", `rule Linux_Miner { strings: $a = "x" condition: $a }`, "Windows"},
		{"webshell", `rule Shell_A { strings: $a = "<?php eval(" condition: $a }`, "webshell"},
		{"DS prefix", `rule DS_X { condition: true }`, "DS_"},
		{"include", "include \"a.yar\"\nrule A { condition: true }", "include"},
		{"empty", "// nothing", "немає правил"},
	}
	for _, c := range cases {
		if fs := CheckFile(Detection, "x.yar", []byte(c.src)); !has(fs, "error", c.want) {
			t.Errorf("%s: want error %q, got %v", c.name, c.want, fs)
		}
	}
	if fs := CheckFile(Detection, "кирилиця.yar", []byte(goodDetection)); !has(fs, "error", "ім'я файлу") {
		t.Errorf("file name: %v", fs)
	}
}

func TestCheckFilePolicy(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"no import", strings.Replace(goodPolicy, `import "docscan"`, "", 1), `потрібен import "docscan"`},
		{"other import", strings.Replace(goodPolicy, `import "docscan"`, "import \"docscan\"\nimport \"pe\"", 1), "лише docscan"},
		{"no severity", strings.Replace(goodPolicy, `severity = "HIGH"`, "", 1), "немає meta.severity"},
		{"bad severity", strings.Replace(goodPolicy, `"HIGH"`, `"LOW"`, 1), "лише HIGH, MEDIUM або INFO"},
		{"no finding", strings.Replace(goodPolicy, `finding = "ORG_MACRO_SHELL"`, "", 1), "meta.finding"},
		{"no text", strings.Replace(goodPolicy, `text = "macro runs a shell"`, "", 1), "meta.text"},
		{"disarm", strings.Replace(goodPolicy, `"macro"`, `"delete_all"`, 1), "meta.disarm"},
		{"private", strings.Replace(goodPolicy, "rule ORG_", "private rule ORG_", 1), "private"},
		{"DS prefix", strings.Replace(goodPolicy, "rule ORG_MACRO_SHELL", "rule DS_MACRO_SHELL", 1), "префіксом ORG_"},
	}
	for _, c := range cases {
		if fs := CheckFile(Policy, "x.yar", []byte(c.src)); !has(fs, "error", c.want) {
			t.Errorf("%s: want error %q, got %v", c.name, c.want, fs)
		}
	}
}

func TestCheckFileCritical(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"import", "import \"pe\"\n" + goodCritical, "без import"},
		{"include", "include \"b.yar\"\n" + goodCritical, "include"},
		{"external", strings.Replace(goodCritical, "any of them", "any of them and filename != \"\"", 1), "зовнішня змінна filename"},
		{"no category", strings.Replace(strings.Replace(goodCritical, `category = "bank"`, "", 1), "ORG_BANK_CARD", "card_rule", 1), "meta.category"},
		{"no description", strings.Replace(goodCritical, `description = "card number"`, "", 1), "meta.description"},
		{"cyrillic class", strings.Replace(goodCritical, `[^ ]{0,8}`, `[аб]{0,8}`, 1), "кирилиця всередині [...]"},
		{"unbounded", strings.Replace(goodCritical, `[^ ]{0,8}`, `[^ ]+`, 1), "необмежений квантор"},
		{"upper case", strings.Replace(goodCritical, `"номер картки"`, `"Номер картки"`, 1), "великі літери"},
		{"two spaces", strings.Replace(goodCritical, `"номер картки"`, `"номер  картки"`, 1), "один пробіл"},
		{"apostrophe", strings.Replace(goodCritical, `"номер картки"`, `"об’єкт"`, 1), "апострофи"},
		{"empty match", strings.Replace(goodCritical, `/(картк[^ ]{0,8}|card) [0-9]{16}/`, `/(картк)?/`, 1), "порожнім рядком"},
		{"b cyrillic", strings.Replace(goodCritical, `/(картк[^ ]{0,8}|card) [0-9]{16}/`, `/\bкартка\b/`, 1), `\b не працює`},
	}
	for _, c := range cases {
		if fs := CheckFile(Critical, "x.yar", []byte(c.src)); !has(fs, "error", c.want) {
			t.Errorf("%s: want error %q, got %v", c.name, c.want, fs)
		}
	}
	noOwner := strings.Replace(goodCritical, `owner = "security"`, "", 1)
	if fs := CheckFile(Critical, "x.yar", []byte(noOwner)); len(Errors(fs)) != 0 || !has(fs, "warn", "owner") {
		t.Errorf("owner: %v", fs)
	}
}

func TestCheckSet(t *testing.T) {
	two := strings.Replace(goodCritical, "ORG_BANK_CARD", "ORG_BANK_CARD2", 1)
	in := SetInput{
		Vendor:     map[string]string{"Vendor_Rule": "general/a.yar"},
		BasePolicy: map[string]string{"DS_MACRO": "docscan-policy.yar"},
		Own: map[Kind]map[string][]byte{
			Detection: {"a.yar": []byte(`rule Vendor_Rule { strings: $a = "x" condition: $a }`)},
			Policy:    {"p.yar": []byte(goodPolicy), "q.yar": []byte(goodPolicy)},
			Critical:  {"c1.yar": []byte(goodCritical), "c2.yar": []byte(goodCritical), "c3.yar": []byte(two)},
		},
		FileIndex: []byte("include \"general/a.yar\"\ninclude \"maldoc\\\\b.yar\"\ninclude \"/etc/x.yar\"\ninclude \"../x.yar\"\n// include \"C:\\\\x\"\n"),
	}
	fs := CheckSet(in)
	for _, want := range []string{
		"правило Vendor_Rule уже є в general/a.yar",
		"правило ORG_MACRO_SHELL уже є в policy/p.yar",
		"правило ORG_BANK_CARD уже є в critical/c1.yar",
		`"\"`, "абсолютний шлях", "виходить за пакет",
	} {
		if !has(fs, "error", want) {
			t.Errorf("want %q in %v", want, fs)
		}
	}
	if has(fs, "error", "ORG_BANK_CARD2 уже") {
		t.Errorf("distinct critical names flagged: %v", fs)
	}
	if n := len(CheckFileIndex([]byte("include \"general/a.yar\"\ninclude \"org/b.yar\"\n"))); n != 0 {
		t.Errorf("good file-index: %d findings", n)
	}
}

// Приклад критичних правил з testdata проходить контракт (лише зауваження про owner / author / date).
func TestCriticalExampleContract(t *testing.T) {
	b, err := os.ReadFile("../checks/testdata/critical-example.yar")
	if err != nil {
		t.Fatal(err)
	}
	if errs := Errors(CheckFile(Critical, "critical-example.yar", b)); len(errs) != 0 {
		t.Fatalf("%v", errs)
	}
}
