package vendor

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ReportEntry — рядок звіту генератора про одне правило.
type ReportEntry struct {
	Status string // dropped | duplicate | renamed | info | doc
	File   string // <джерело>/<шлях>
	Rule   string
	Detail string // причина / «same as …» / нова назва
}

// ParsedReport — vendor-report.md: лічильники і правила з особливим статусом (решта — взяті без змін).
type ParsedReport struct {
	Counts  map[string]int // files, rules kept, dropped, duplicates skipped, renamed, info, doc
	Entries []ReportEntry
}

var countRe = regexp.MustCompile(`([a-z ]+): (\d+)`)

// ParseReport — розбір vendor-report.md будь-якої версії генератора.
func ParseReport(text string) ParsedReport {
	pr := ParsedReport{Counts: map[string]int{}}
	section := ""
	for _, l := range strings.Split(universal(text), "\n") {
		switch {
		case strings.HasPrefix(l, "Files:"):
			for _, m := range countRe.FindAllStringSubmatch(strings.ToLower(l), -1) {
				n, _ := strconv.Atoi(m[2])
				pr.Counts[strings.TrimSpace(m[1])] = n
			}
		case strings.HasPrefix(l, "## "):
			t := strings.ToLower(l)
			switch {
			case strings.HasPrefix(t, "## dropped"):
				section = "dropped"
			case strings.HasPrefix(t, "## duplicates"):
				section = "duplicate"
			case strings.HasPrefix(t, "## renamed"):
				section = "renamed"
			case strings.Contains(t, "docscan_info"):
				section = "info"
			case strings.Contains(t, "docscan_doc"):
				section = "doc"
			default:
				section = ""
			}
		case strings.HasPrefix(l, "- ") && section != "":
			body := l[2:]
			file, rest, ok := strings.Cut(body, ": ")
			if !ok {
				continue
			}
			e := ReportEntry{Status: section, File: file}
			switch section {
			case "dropped", "duplicate":
				e.Rule, e.Detail, _ = strings.Cut(rest, " — ")
			case "renamed":
				e.Rule, e.Detail, _ = strings.Cut(rest, " -> ")
			default:
				e.Rule, e.Detail, _ = strings.Cut(rest, " (")
				if e.Detail != "" {
					e.Detail = strings.TrimSuffix(e.Detail, ")")
				}
			}
			pr.Entries = append(pr.Entries, e)
		}
	}
	return pr
}

// DecisionLine — рішення організації (decisions.yaml), застосоване під час збирання.
type DecisionLine struct{ File, Rule, Status, Reason, By, At string }

var (
	parsedLineRe = regexp.MustCompile(`(?m)^Rules parsed from the sources: (\d+) = kept (\d+) \+ dropped (\d+) \+ duplicates (\d+)$`)
	filesLineRe  = regexp.MustCompile(`(?m)^(Files: \d+, rules kept: )(\d+)(,.*)$`)
)

// AppendDecisions — розділ «Decisions (N)» у vendor-report.md і підсумок: розібрані = kept + dropped + duplicates +
// decisions. Рішення по файлах, яких генератор не створює (напр. docscan-policy.yar), — окремо, поза підсумком.
func AppendDecisions(report []byte, decs []DecisionLine, generated func(string) bool) ([]byte, error) {
	if len(decs) == 0 {
		return report, nil
	}
	text := string(report)
	m := parsedLineRe.FindStringSubmatch(text)
	if m == nil {
		return nil, fmt.Errorf("vendor-report.md has no accounting line - regenerate the vendor rules")
	}
	var parsed, kept, dropped, dupes int
	fmt.Sscan(m[1], &parsed)
	fmt.Sscan(m[2], &kept)
	fmt.Sscan(m[3], &dropped)
	fmt.Sscan(m[4], &dupes)
	var vend, other []DecisionLine
	for _, d := range decs {
		if generated(d.File) {
			vend = append(vend, d)
		} else {
			other = append(other, d)
		}
	}
	kept -= len(vend)
	if kept < 0 || parsed != kept+dropped+dupes+len(vend) {
		return nil, fmt.Errorf("rule accounting: parsed %d != kept %d + dropped %d + duplicates %d + decisions %d", parsed, kept, dropped, dupes, len(vend))
	}
	text = parsedLineRe.ReplaceAllString(text, fmt.Sprintf("Rules parsed from the sources: %d = kept %d + dropped %d + duplicates %d + decisions %d",
		parsed, kept, dropped, dupes, len(vend)))
	text = filesLineRe.ReplaceAllString(text, fmt.Sprintf("${1}%d${3}", kept))
	var b strings.Builder
	b.WriteString(strings.TrimRight(text, "\n"))
	b.WriteString(fmt.Sprintf("\n\n## Decisions (%d)\n\n", len(vend)))
	line := func(d DecisionLine) {
		fmt.Fprintf(&b, "- %s: %s — %s — %s (%s, %s)\n", d.File, d.Rule, d.Status, d.Reason, d.By, d.At)
	}
	for _, d := range vend {
		line(d)
	}
	if len(other) > 0 {
		fmt.Fprintf(&b, "\n## Decisions outside the vendor rules (%d)\n\n", len(other))
		for _, d := range other {
			line(d)
		}
	}
	return []byte(b.String()), nil
}
