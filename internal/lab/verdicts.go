package lab

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Вердикти DocScan (G8): тестовий полігон DocScan (docscan-project/test-range/gen_test_range.py — безпечні документи,
// по одному на вектор виявлення) і docscan-project/ci/check_verdicts.py проти ci/expected-verdicts.tsv — той самий
// прогін, що в CI DocScan. Знешкодження (--docscan-disarm) скрипт робить лише на робочих копіях; оригінали не
// змінюються (скрипт це перевіряє).

// Verdicts — де взяти полігон і перевірку.
type Verdicts struct {
	Project string // чекаут docscan-project (тека з test-range/ і ci/)
	Python  string // python3
	Cache   string // тека Hive для згенерованих зразків
}

var resultRe = regexp.MustCompile(`RESULT:\s*(PASS|FAIL)\s*\((\d+) problem`)

// Gate — G8 для пакета в теці rules (docscan-index.yar у корені).
func (v Verdicts) Gate(yara, rules, work string) Gate {
	g := Gate{ID: "G8", Title: "вердикти DocScan (test-range проти expected-verdicts.tsv)", Status: Green}
	out, err := v.run(yara, rules, work)
	if err != nil {
		g.Status, g.Detail = Red, err.Error()
		return g
	}
	m := resultRe.FindStringSubmatch(out)
	if m == nil {
		g.Status, g.Detail = Red, "check_verdicts.py gave no RESULT line: "+tail(out, 400)
		return g
	}
	ok, total := 0, 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(line, "file ") || strings.HasPrefix(line, "verdicts:") || strings.HasPrefix(line, "after disarm:") {
			continue
		}
		switch {
		case strings.HasSuffix(line, " ok"):
			ok++
			total++
		case strings.Contains(line, "FAIL (expected") || strings.Contains(line, "missing sample"):
			total++
			g.add(Item{Set: "test-range", File: f[0], Detail: strings.TrimSpace(strings.TrimPrefix(line, f[0]))})
		}
	}
	if strings.Contains(out, "ORIGINALS CHANGED") {
		g.add(Item{Set: "test-range", Detail: "originals changed by the scan"})
	}
	g.Detail = fmt.Sprintf("%d/%d як очікується", ok, total)
	if m[1] != "PASS" {
		g.Status = Red
		g.Detail += fmt.Sprintf("; проблем: %s", m[2])
	}
	return g
}

func (v Verdicts) run(yara, rules, work string) (string, error) {
	py := v.Python
	if py == "" {
		py = "python3"
	}
	gen := filepath.Join(v.Project, "test-range", "gen_test_range.py")
	check := filepath.Join(v.Project, "ci", "check_verdicts.py")
	expected := filepath.Join(v.Project, "ci", "expected-verdicts.tsv")
	for _, p := range []string{gen, check, expected} {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("DocScan test range: no %s (lab.verdicts — the docscan-project folder)", p)
		}
	}
	// зразки — один раз на версію генератора
	b, err := os.ReadFile(gen)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	samples := filepath.Join(v.Cache, "test-range-"+hex.EncodeToString(h[:])[:12])
	done := samples + ".done" // позначка поза текою зразків (інакше check_verdicts.py сканує її як зразок)
	if _, err := os.Stat(done); err != nil {
		os.RemoveAll(samples)
		if err := os.MkdirAll(samples, 0o700); err != nil {
			return "", err
		}
		cmd := exec.Command(py, "-I", gen, samples)
		cmd.Env = secrets.ChildEnv()
		cmd.Dir = v.Cache
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("gen_test_range.py: %v %s", err, tail(string(out), 400))
		}
		os.WriteFile(done, nil, 0o600)
	}
	wd := filepath.Join(work, "verdicts")
	os.MkdirAll(wd, 0o700)
	cmd := exec.Command(py, "-I", check, "--yara", yara, "--rules", filepath.Join(rules, "docscan-index.yar"),
		"--samples", samples, "--expected", expected, "--workdir", wd)
	cmd.Dir = work
	cmd.Env = secrets.ChildEnv()
	out, err := cmd.CombinedOutput()
	if err != nil && !resultRe.Match(out) {
		return string(out), fmt.Errorf("check_verdicts.py: %v %s", err, tail(string(out), 400))
	}
	return string(out), nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// Finish — загальний результат за пунктами.
func (r *Report) Finish() {
	r.Result = Green
	for _, g := range r.Gates {
		if g.Status == Red {
			r.Result = Red
			return
		}
		if g.Status == Yellow {
			r.Result = Yellow
		}
	}
}
