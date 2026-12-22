package vendor

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDecodeReplaceLikePython(t *testing.T) {
	// python3: b.decode("utf-8", errors="replace")
	for in, want := range map[string]string{
		"ok":                 "ok",
		"a\xffb":             "a\ufffdb",
		"a\xe2\x82b":         "a\ufffdb",       // усічена 3-байтова — один символ заміни
		"a\xe2\x82\xe2\x82b": "a\ufffd\ufffdb", // дві усічені
		"\xc0\x80":           "\ufffd\ufffd",   // C0 — недопустимий початок
		"\xed\xa0\x80":       "\ufffd\ufffd\ufffd",
		"\xf0\x9f\x98":       "\ufffd",
		"\xf0\x9f\x98\x80":   "\U0001F600",
	} {
		if got := decodeReplace([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSplitRulesAndTags(t *testing.T) {
	src := "import \"pe\"\n// c\nrule A : x {\n condition: true\n}\n/* about B */\nprivate rule B { strings: $a = \"condition: no\" condition: $a }\n"
	pre, rules, tail := splitRules(src)
	if pre != "import \"pe\"\n// c\n" || len(rules) != 2 || tail != "\n" {
		t.Fatalf("pre %q rules %d tail %q", pre, len(rules), tail)
	}
	if !rules[1].private || !strings.HasPrefix(rules[1].text, "\n/* about B */") || strings.TrimSpace(rules[1].cond) != "$a }" && !strings.Contains(rules[1].cond, "$a") {
		t.Fatalf("%+v", rules[1])
	}
	if got := addTag(rules[0].text, rules[0].hoff, "docscan_info"); !strings.HasPrefix(got, "rule A : x docscan_info {") {
		t.Fatalf("add tag to tagged: %q", got)
	}
	r := "rule C\n{\n condition: true\n}"
	if got := addTag(r, 0, "docscan_doc"); !strings.HasPrefix(got, "rule C : docscan_doc {") {
		t.Fatalf("add tag: %q", got)
	}
}

func TestParseReport(t *testing.T) {
	text := "# Vendor rules — build report\n\nFiles: 3, rules kept: 10, dropped: 2, duplicates skipped: 1, renamed: 1, info: 1, doc: 1\n\n" +
		"## Dropped (cannot fire on a Windows workstation / DROP list) (2)\n\n- sb/yara/a.yar: A — old: last change 2015\n- sb/yara/a.yar: B — ELF only\n\n" +
		"## Duplicates skipped (identical rule already taken from another file) (1)\n\n- c/x.yar: D — same as sb/yara/d.yar\n\n" +
		"## Files with no rule left (1)\n\n- sb/yara/e.yar — no rule left\n\n" +
		"## Renamed (identifier clashes) (1)\n\n- c/y.yar: R -> R_2\n\n" +
		"## Tagged `docscan_info` (indicators, do not raise the verdict) (1)\n\n- bb/i.yar: I (source: informational)\n\n" +
		"## Tagged `docscan_doc` (document rules: indicators only on non-documents) (1)\n\n- sb/m.yar: M\n"
	pr := ParseReport(text)
	if pr.Counts["rules kept"] != 10 || pr.Counts["doc"] != 1 || len(pr.Entries) != 6 {
		t.Fatalf("%+v", pr)
	}
	want := []ReportEntry{{"dropped", "sb/yara/a.yar", "A", "old: last change 2015"}, {"dropped", "sb/yara/a.yar", "B", "ELF only"},
		{"duplicate", "c/x.yar", "D", "same as sb/yara/d.yar"}, {"renamed", "c/y.yar", "R", "R_2"}, {"info", "bb/i.yar", "I", "source: informational"}, {"doc", "sb/m.yar", "M", ""}}
	for i, w := range want {
		if pr.Entries[i] != w {
			t.Errorf("%d: %+v, want %+v", i, pr.Entries[i], w)
		}
	}
}

func TestShowPin(t *testing.T) {
	if got := ShowPin("94a1c48d7ab499879287ff611dfe7f9c56376030"); got != "94a1c48d7ab4" {
		t.Fatal(got)
	}
	if got := ShowPin("release:20261108"); got != "release:20261108" {
		t.Fatal(got)
	}
}

func TestInfoRuleForms(t *testing.T) {
	var c struct {
		Info []InfoRule `yaml:"info"`
	}
	if err := yaml.Unmarshal([]byte("info:\n  - A\n  - rule: B\n    reason: why\n"), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Info) != 2 || c.Info[0] != (InfoRule{Rule: "A"}) || c.Info[1] != (InfoRule{Rule: "B", Reason: "why"}) {
		t.Fatalf("yaml: %+v", c.Info)
	}
	out, _ := yaml.Marshal(c)
	if !strings.Contains(string(out), "- A\n") || !strings.Contains(string(out), "reason: why") {
		t.Fatalf("marshal: %s", out)
	}
	var j []InfoRule
	if err := json.Unmarshal([]byte(`["A",{"rule":"B","reason":"why"}]`), &j); err != nil || len(j) != 2 || j[1].Reason != "why" {
		t.Fatalf("json: %+v %v", j, err)
	}
}
