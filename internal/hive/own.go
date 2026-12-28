package hive

// Власні правила організації: виявлення (rules/org), політики (rules/policy), критичні (critical/). Правило
// зберігається лише після тієї самої перевірки, що й автопублікація: контракт DocScan (contract.CheckFile і весь
// набір), компіляція пакета з цим правилом DocScan yarac / yara, скан чистого набору (виявлення й політика: жодного
// HIGH / MEDIUM від цього правила на чистому файлі), для критичних — тести-документи (tests/match, tests/no-match).

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/build"
	"github.com/rifatismailov/Anthophila_Hive/internal/checks"
	"github.com/rifatismailov/Anthophila_Hive/internal/cleanscan"
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraparse"
)

// RuleCheck — результат перевірки власного правила.
type RuleCheck struct {
	Kind     contract.Kind
	Name     string
	Findings []contract.Finding // контракт (файл і набір)
	Compile  string             // помилка компіляції ("" — скомпілювалось)
	Clean    []cleanscan.File   // чисті файли, на яких це правило дає HIGH / MEDIUM
	Scanned  int                // скільки файлів чистого набору проскановано
	Critical *checks.SetResult  // тести критичних правил
	Problems []string           // що заважає зберегти (людською мовою)
	Notes    []string
}

// OK — правило можна зберегти.
func (c *RuleCheck) OK() bool { return len(c.Problems) == 0 }

func parseKind(kind string) (contract.Kind, error) {
	for _, k := range contract.Kinds {
		if string(k) == kind {
			return k, nil
		}
	}
	return "", fmt.Errorf("rule kind %q: detection, policy or critical", kind)
}

// OwnRule — текст власного правила.
func (a *App) OwnRule(w *workspace.WS, kind, name string) (string, error) {
	if _, err := parseKind(kind); err != nil {
		return "", err
	}
	if !contract.ValidFileName(name) {
		return "", fmt.Errorf("file name %q", name)
	}
	b, err := os.ReadFile(w.OwnPath(kind, name))
	return string(b), err
}

// CheckOwnRule — перевірити правило (нічого не змінює).
func (a *App) CheckOwnRule(w *workspace.WS, kind, name, text string) (*RuleCheck, error) {
	k, err := parseKind(kind)
	if err != nil {
		return nil, err
	}
	rc := &RuleCheck{Kind: k, Name: name}
	rc.Findings = contract.CheckFile(k, name, []byte(text))
	if k == contract.Critical && w.Cfg.CriticalSource != nil {
		rc.Problems = append(rc.Problems, "critical rules come from the repository "+w.Cfg.CriticalSource.URL+" (each build syncs it): change them there")
	}
	if errs := contract.Errors(rc.Findings); len(errs) > 0 {
		rc.Problems = append(rc.Problems, fmt.Sprintf("%d contract error(s)", len(errs)))
		return rc, nil
	}
	if !a.Tools.Configured() {
		rc.Problems = append(rc.Problems, "no DocScan yara / yarac (HIVE_YARA, HIVE_YARAC): the rule cannot be checked, so it is not saved")
		return rc, nil
	}
	tmp, err := os.MkdirTemp("", "hive-own-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	// пакет простору з цим правилом (повна редакція: усе разом — так, як його отримають ПК)
	wsTree, srcTree, src, err := a.snapshot(w, tmp)
	if err != nil {
		return nil, err
	}
	dst := filepath.Join(wsTree, filepath.FromSlash(workspace.OwnDirs[kind]), name)
	os.MkdirAll(filepath.Dir(dst), 0o755)
	if err := os.WriteFile(dst, []byte(text), 0o644); err != nil {
		return nil, err
	}
	snap, err := workspace.Open(wsTree)
	if err != nil {
		return nil, err
	}
	dec, _ := snap.Decisions()
	head, _ := w.Head()
	in := build.Input{SourceTree: srcTree, SourceID: src.ID, SourceCommit: src.Commit, WSTree: wsTree, WSCommit: head, Decisions: dec}
	if in.VendorTree, _, err = a.vendorTree(wsTree, srcTree); err != nil {
		return nil, fmt.Errorf("vendor generator: %w", err)
	}
	files, _, err := build.Files(in)
	if err != nil {
		rc.Problems = append(rc.Problems, err.Error())
		return rc, nil
	}
	pkg := filepath.Join(tmp, "pkg")
	for n, b := range files {
		p := filepath.Join(pkg, filepath.FromSlash(n))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return nil, err
		}
	}
	if err := a.Tools.CompileIndex(pkg); err != nil {
		rc.Compile = err.Error()
	} else if err := a.Tools.CompileCritical(filepath.Join(pkg, "critical")); err != nil {
		rc.Compile = err.Error()
	}
	if rc.Compile != "" {
		rc.Problems = append(rc.Problems, "does not compile with DocScan yara: "+rc.Compile)
		return rc, nil
	}
	if k == contract.Critical {
		var tests []build.CriticalTest
		ts, _ := w.Tests()
		td := filepath.Join(tmp, "tests")
		for i, t := range ts {
			if t.Scope != "critical" {
				continue
			}
			d := filepath.Join(td, fmt.Sprint(i))
			os.MkdirAll(d, 0o700)
			p, err := a.Blobs.Materialize(t.Blob, d, t.Name)
			if err != nil {
				return nil, err
			}
			tests = append(tests, build.CriticalTest{Path: p, Expect: t.Expect})
		}
		if len(tests) == 0 {
			rc.Notes = append(rc.Notes, "no test documents for the critical rules yet (tests/match, tests/no-match): add them below")
			return rc, nil
		}
		md, nd := filepath.Join(tmp, "match"), filepath.Join(tmp, "no-match")
		for i, t := range tests {
			d := md
			if t.Expect == "no-match" {
				d = nd
			}
			os.MkdirAll(d, 0o700)
			b, err := os.ReadFile(t.Path)
			if err != nil {
				return nil, err
			}
			os.WriteFile(filepath.Join(d, fmt.Sprintf("%04d_%s", i, filepath.Base(t.Path))), b, 0o600)
		}
		if rc.Critical, err = checks.CheckCriticalSet(a.Tools, filepath.Join(pkg, "critical"), filepath.Join(pkg, "docscan-index.yar"), dirOf(md), dirOf(nd)); err != nil {
			return nil, err
		}
		if len(rc.Critical.Missed) > 0 || len(rc.Critical.Unwanted) > 0 {
			rc.Problems = append(rc.Problems, fmt.Sprintf("critical tests: %d match document(s) missed, %d no-match document(s) matched", len(rc.Critical.Missed), len(rc.Critical.Unwanted)))
		}
		return rc, nil
	}
	// чистий набір: правила цього файлу не дають HIGH / MEDIUM на чистому файлі
	// (не налаштований — як у циклі: крок пропускається, правило зберігається з приміткою)
	dir, err := a.cleanSet(w)
	if err == errNoCleanSet {
		rc.Notes = append(rc.Notes, "the clean set is not configured (settings): no false-positive check for this rule")
		return rc, nil
	}
	if err != nil {
		rc.Problems = append(rc.Problems, err.Error())
		return rc, nil
	}
	res, err := cleanscan.Scan(a.Tools, pkg, dir)
	if err != nil {
		rc.Problems = append(rc.Problems, "clean set: "+err.Error())
		return rc, nil
	}
	rc.Scanned = len(res.Files)
	mine := map[string]bool{}
	for _, r := range yaraparse.Parse(text).Rules {
		mine["rule:"+r.Name] = true
		if k == contract.Policy && (r.MetaValue("severity") == "HIGH" || r.MetaValue("severity") == "MEDIUM") {
			mine["finding:"+r.MetaValue("finding")] = true
		}
	}
	for _, f := range res.Files {
		if f.Verdict != "HIGH" && f.Verdict != "MEDIUM" {
			continue
		}
		for _, r := range f.Reasons {
			if mine[r] {
				rc.Clean = append(rc.Clean, f)
				break
			}
		}
	}
	if len(rc.Clean) > 0 {
		rc.Problems = append(rc.Problems, fmt.Sprintf("%d clean file(s) get HIGH / MEDIUM from this rule", len(rc.Clean)))
	}
	return rc, nil
}

func dirOf(d string) string {
	if _, err := os.Stat(d); err != nil {
		return ""
	}
	return d
}

// SaveOwnRule — перевірити і, якщо все зелене, зберегти (коміт простору).
func (a *App) SaveOwnRule(w *workspace.WS, kind, name, text, who string) (*RuleCheck, error) {
	rc, err := a.CheckOwnRule(w, kind, name, text)
	if err != nil || !rc.OK() {
		return rc, err
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	p := w.OwnPath(kind, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		return rc, err
	}
	a.DB.Audit(w.Cfg.Name, who, "rule", fmt.Sprintf("save %s %s", kind, name))
	if err := a.commit(w, fmt.Sprintf("%s rules: %s", kind, name), who); err != nil {
		return rc, err
	}
	if kind == "critical" {
		return rc, a.ReindexCritical(w)
	}
	return rc, nil
}

// DeleteOwnRule — прибрати файл власних правил.
func (a *App) DeleteOwnRule(w *workspace.WS, kind, name, who string) error {
	if _, err := parseKind(kind); err != nil {
		return err
	}
	if !contract.ValidFileName(name) {
		return fmt.Errorf("file name %q", name)
	}
	if kind == "critical" && w.Cfg.CriticalSource != nil {
		return fmt.Errorf("critical rules come from the repository %s: change them there", w.Cfg.CriticalSource.URL)
	}
	if err := os.Remove(w.OwnPath(kind, name)); err != nil {
		return err
	}
	a.DB.Audit(w.Cfg.Name, who, "rule", fmt.Sprintf("delete %s %s", kind, name))
	if err := a.commit(w, fmt.Sprintf("%s rules: remove %s", kind, name), who); err != nil {
		return err
	}
	if kind == "critical" {
		return a.ReindexCritical(w)
	}
	return nil
}

// AddTest — документ тесту критичних правил (у сховище; у git — лише sha256).
func (a *App) AddTest(w *workspace.WS, expect, name string, r io.Reader, who string) error {
	if expect != "match" && expect != "no-match" {
		return fmt.Errorf("expect %q: match or no-match", expect)
	}
	sha, _, err := a.Blobs.Put(r)
	if err != nil {
		return err
	}
	tc := workspace.TestCase{Scope: "critical", Expect: expect, Blob: sha, Kind: "document", By: who,
		Added: time.Now().UTC().Format("2006-01-02"), Name: filepath.Base(strings.ReplaceAll(name, `\`, "/"))}
	tests, _ := w.Tests()
	if err := w.SaveTests(append(tests, tc)); err != nil {
		return err
	}
	a.DB.Audit(w.Cfg.Name, who, "test", fmt.Sprintf("critical %s %s (%s)", expect, tc.Name, sha[:12]))
	return a.commit(w, fmt.Sprintf("critical test %s: %s", expect, tc.Name), who)
}

// RemoveTest — прибрати документ тесту.
func (a *App) RemoveTest(w *workspace.WS, blob, who string) error {
	tests, _ := w.Tests()
	var out []workspace.TestCase
	for _, t := range tests {
		if !(t.Scope == "critical" && t.Blob == blob) {
			out = append(out, t)
		}
	}
	if len(out) == len(tests) {
		return fmt.Errorf("no such test")
	}
	if err := w.SaveTests(out); err != nil {
		return err
	}
	return a.commit(w, "remove critical test "+first(blob, 12), who)
}
