package vendor

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// Кандидати в набір (порт yara-docscan-rules/tools/make_candidates.py): кожен yara/*.yar signature-base, якого немає у
// vendor/selection.txt, і кожен файл Elastic Windows_* / Multi_*; правила відфільтровано за платформою, як у
// генераторі (правило, на яке посилається взяте, лишається); кожен файл компілюється окремо з зовнішніми змінними
// THOR. Результат: <out>/cand/<ns>.yar, cand.list (ns, джерело, шлях, правил), bad.list і cand.yarc (кожен файл — свій
// namespace) для tools/fp_scan.ps1 на чистій Windows.

// Candidates — що знайдено.
type Candidates struct {
	Looked, Good, Rules, Bad int
	Yarc                     string // cand.yarc ("" — не скомпільовано)
}

// FindCandidates — кандидати з дерев джерел trees (назва -> тека на закріпленому коміті).
func FindCandidates(sel []Selection, trees map[string]string, out string, tools yaraexec.Tools) (*Candidates, error) {
	if !tools.Configured() {
		return nil, fmt.Errorf("DocScan yarac is needed (HIVE_YARAC)")
	}
	cdir := filepath.Join(out, "cand")
	if err := os.MkdirAll(cdir, 0o755); err != nil {
		return nil, err
	}
	in := map[[2]string]bool{}
	for _, s := range sel {
		in[[2]string{s.Source, s.Path}] = true
	}
	var cands [][2]string
	if d := trees["signature-base"]; d != "" {
		ps, _ := filepath.Glob(filepath.Join(d, "yara", "*.yar"))
		sort.Strings(ps)
		for _, p := range ps {
			rel := "yara/" + filepath.Base(p)
			if !in[[2]string{"signature-base", rel}] {
				cands = append(cands, [2]string{"signature-base", rel})
			}
		}
	}
	if d := trees["protections-artifacts"]; d != "" {
		ps, _ := filepath.Glob(filepath.Join(d, "yara", "rules", "*.yar"))
		sort.Strings(ps)
		for _, p := range ps {
			n := filepath.Base(p)
			if strings.HasPrefix(n, "Windows_") || strings.HasPrefix(n, "Multi_") {
				cands = append(cands, [2]string{"protections-artifacts", "yara/rules/" + n})
			}
		}
	}
	args := []string{"-w"}
	for _, e := range yaraexec.Externals {
		args = append(args, "-d", e+"=")
	}
	res := &Candidates{Looked: len(cands)}
	var good, bad, all []string
	for i, c := range cands {
		text, err := readText(filepath.Join(trees[c[0]], filepath.FromSlash(c[1])))
		if err != nil {
			return nil, err
		}
		pre, rules, tail := splitRules(text)
		var keptConds []string
		for _, r := range rules {
			if r.private || platformReason(c[1], r) == "" {
				keptConds = append(keptConds, r.cond)
			}
		}
		kc := strings.Join(keptConds, " ")
		var keep strings.Builder
		nk := 0
		for _, r := range rules {
			why := ""
			if !r.private {
				why = platformReason(c[1], r)
			}
			if why != "" && regexp.MustCompile(`\b`+regexp.QuoteMeta(r.name)+`\b`).MatchString(kc) {
				why = ""
			}
			if why != "" {
				continue
			}
			keep.WriteString(r.text)
			if !r.private {
				nk++
			}
		}
		if nk == 0 {
			continue
		}
		ns := fmt.Sprintf("c%04d", i)
		p := filepath.Join(cdir, ns+".yar")
		if err := os.WriteFile(p, []byte(pre+keep.String()+tail), 0o644); err != nil {
			return nil, err
		}
		r, err := tools.RunYarac(cdir, append(append([]string{}, args...), p, os.DevNull)...)
		if err != nil {
			return nil, err
		}
		if r.ExitCode != 0 {
			msg := strings.TrimSpace(r.Output)
			if i := strings.IndexByte(msg, '\n'); i > 0 {
				msg = msg[:i]
			}
			if len(msg) > 200 {
				msg = msg[:200]
			}
			bad = append(bad, c[0]+"\t"+c[1]+"\t"+msg)
			os.Remove(p)
			continue
		}
		good = append(good, fmt.Sprintf("%s\t%s\t%s\t%d", ns, c[0], c[1], nk))
		all = append(all, ns+":"+p)
		res.Rules += nk
	}
	res.Good, res.Bad = len(good), len(bad)
	if err := os.WriteFile(filepath.Join(out, "cand.list"), []byte(strings.Join(good, "\n")+"\n"), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(out, "bad.list"), []byte(strings.Join(bad, "\n")+"\n"), 0o644); err != nil {
		return nil, err
	}
	if len(all) > 0 {
		yarc := filepath.Join(out, "cand.yarc")
		r, err := tools.RunYarac(out, append(append(args, all...), yarc)...)
		if err != nil {
			return nil, err
		}
		if r.ExitCode != 0 {
			return res, fmt.Errorf("cand.yarc: %s", strings.TrimSpace(r.Output))
		}
		res.Yarc = yarc
	}
	return res, nil
}
