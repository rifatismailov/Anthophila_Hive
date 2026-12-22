// Package build — збирання пакета правил DocScan точно у форматі cirun rules-release (cirun/deploy/rules.go):
//
//	DocScan-rules.zip         дерево джерела (без tools/, README.md, прихованих) з рішеннями простору (відкинуті
//	                          правила вирізано) + org/*.yar (власні, підключені в file-index.yar) + critical/*.yar +
//	                          VERSION.txt
//	rules-manifest.json/.sig  маніфест (продукт docscan-rules), підпис ключем простору
//	DocScan-rules-bundle.zip  ці три файли — для ручного встановлення
//
// Відмінності від cirun, свідомі: ключ — простору (не лише OfficialKeys); zip детермінований (сортування, час
// файлів = час релізу), тож відтворення дає ті самі sha256 файлів; після збирання — контракт (internal/contract) і
// прогін tests/match / tests/no-match критичних правил.
package build

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/checks"
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/install"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/source"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraparse"
)

// Input — з чого збирати.
type Input struct {
	SourceTree   string // дерево джерела (rules-tree) на закріпленому коміті
	SourceID     string
	SourceCommit string
	WSTree       string // дерево простору на коміті WSCommit (git archive)
	WSCommit     string
	Decisions    []workspace.Decision
	Critical     []CriticalTest // тести набору критичних правил (scope critical), уже на диску
	// VendorTree — вихід генератора вендорних правил (internal/vendor); "" — дерево джерела як є. Якщо задано,
	// general/, maldoc/<джерело>/, file-index.yar і LICENSE-* беруться з генератора.
	VendorTree string
	// редакція пакета (workspace.Edition): без власних правил виявлення / без правил критичної інформації
	NoCritical bool
	// NoPolicy — без docscan-policy.yar (редакція «лише вендорні»): docscan-index.yar підключає лише file-index.yar
	NoPolicy bool
}

// CriticalTest — документ тесту набору критичних правил.
type CriticalTest struct{ Path, Expect string }

// Options — як збирати.
type Options struct {
	Version   string
	Created   time.Time
	Seed      string // seed ed25519 (base64); після збирання викликач затирає
	PublicKey string // ключ простору (ПК: extra_public_keys)
	Tools     yaraexec.Tools
	NewerThan string // версія на цілі / остання опублікована
	OutDir    string
}

// Result — що зібрано і як перевірено.
type Result struct {
	Version  string
	Dir      string
	Assets   map[string]string // ім'я -> шлях
	PkgSHA   string
	KeyID    string
	Files    int
	FileSHA  map[string]string // шлях у пакеті -> sha256 (те саме, що в маніфесті)
	Contract *contract.Report
	Critical *checks.SetResult
	Notes    []string
}

// OK — контракт зелений і критичні тести пройдено.
func (r *Result) OK() bool {
	if r.Contract == nil || r.Contract.Result() != "PASS" {
		return false
	}
	return r.Critical == nil || (len(r.Critical.Missed) == 0 && len(r.Critical.Unwanted) == 0)
}

// Files — вміст пакета (шлях з "/" -> байти) без VERSION.txt.
func Files(in Input) (map[string][]byte, []string, error) {
	files := map[string][]byte{}
	var notes []string
	err := filepath.Walk(in.SourceTree, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(in.SourceTree, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if source.Skip(rel) {
			if fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if fi.IsDir() || rel == "VERSION.txt" || !fi.Mode().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		files[rel] = b
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	if _, ok := files["docscan-index.yar"]; !ok && in.VendorTree == "" {
		return nil, nil, fmt.Errorf("source %s has no docscan-index.yar - not a DocScan rules tree", in.SourceID)
	}
	if in.VendorTree != "" {
		for p := range files {
			gen := p == "file-index.yar" || strings.HasPrefix(p, "LICENSE-")
			for _, d := range vendor.GeneratedDirs {
				if strings.HasPrefix(p, d+"/") {
					gen = true
				}
			}
			if gen {
				delete(files, p)
			}
		}
		n := 0
		err := filepath.Walk(in.VendorTree, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(in.VendorTree, p)
			rel = filepath.ToSlash(rel)
			if source.Skip(rel) {
				return nil
			}
			b, err := os.ReadFile(p)
			files[rel] = b
			n++
			return err
		})
		if err != nil {
			return nil, nil, err
		}
		notes = append(notes, fmt.Sprintf("vendor rules: %d files from the generator", n))
		delete(files, "docscan.yar") // старі власні правила DocScan — у пакетах Hive їх немає
	}
	// точка входу — генерується (генератор вендорних правил або редакція без policy)
	if in.VendorTree != "" || in.NoPolicy {
		if in.NoPolicy {
			delete(files, "docscan-policy.yar")
		}
		idx := "// GENERATED by Hive — the DocScan entry point (updater: docscan-index.yar at the package root).\n//\n" +
			"//   yara64.exe --docscan-json [--docscan-disarm] docscan-index.yar <file>\n//\n"
		if _, ok := files["docscan-policy.yar"]; ok {
			idx += "// docscan-policy.yar: the docscan module facts -> findings, verdict, disarm (meta.severity).\n" +
				"// file-index.yar: vendor rules (no meta.severity) and the organisation's rules.\n" + `include "docscan-policy.yar"` + "\n"
		} else {
			idx += "// Vendor rules only (no docscan-policy.yar): file-index.yar.\n"
		}
		files["docscan-index.yar"] = []byte(idx + `include "file-index.yar"` + "\n")
	}

	// рішення: вирізати відкинуті правила
	byFile := map[string]map[string]bool{}
	dropped := map[string]string{}
	for _, d := range in.Decisions {
		if d.Source != in.SourceID || d.Status != "drop" {
			continue
		}
		if byFile[d.File] == nil {
			byFile[d.File] = map[string]bool{}
		}
		byFile[d.File][d.Rule] = true
		dropped[d.Rule] = d.File
	}
	// рішення — за назвою правила (назви в пакеті унікальні, contract.CheckSet): правило, що переїхало в інший файл
	// джерела, відкидається там; правила, якого в джерелі більше немає, — лише примітка (рішення вже нічого не робить)
	var gone []string
	var where map[string]string // назва -> файл; будується лише тоді, коли щось переїхало
	for _, f := range sortedKeys(byFile) {
		names := byFile[f]
		var missing []string
		if b, ok := files[f]; ok {
			var out string
			out, missing = yaraparse.Remove(string(b), names)
			files[f] = []byte(out)
		} else {
			for n := range names {
				missing = append(missing, n)
			}
		}
		if n := len(names) - len(missing); n > 0 {
			notes = append(notes, fmt.Sprintf("%s: %d rule(s) dropped", f, n))
		}
		if len(missing) == 0 {
			continue
		}
		if where == nil {
			where = map[string]string{}
			for p, b := range files {
				if strings.HasSuffix(p, ".yar") || strings.HasSuffix(p, ".yara") {
					for _, rn := range yaraparse.RuleNames(string(b)) {
						where[rn.Name] = p
					}
				}
			}
		}
		moved := map[string]map[string]bool{}
		for _, n := range missing {
			if p, ok := where[n]; ok && p != f {
				if moved[p] == nil {
					moved[p] = map[string]bool{}
				}
				moved[p][n] = true
			} else {
				gone = append(gone, n)
			}
		}
		for _, p := range sortedKeys(moved) {
			out, _ := yaraparse.Remove(string(files[p]), moved[p])
			files[p] = []byte(out)
			notes = append(notes, fmt.Sprintf("%s: %d rule(s) dropped (decided for %s, the rule moved)", p, len(moved[p]), f))
		}
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		notes = append(notes, fmt.Sprintf("%d drop decision(s) no longer apply - the rule is not in source %s at %s any more: %s",
			len(gone), in.SourceID, short(in.SourceCommit), strings.Join(firstNames(gone, 20), ", ")))
	}
	// звіт генератора: рішення організації — окремим розділом і в підсумку (жодне правило не зникає мовчки)
	if rep, ok := files[vendor.ReportName]; ok && in.VendorTree != "" {
		var decs []vendor.DecisionLine
		for _, d := range in.Decisions {
			if d.Source == in.SourceID && d.Status == "drop" {
				decs = append(decs, vendor.DecisionLine{File: d.File, Rule: d.Rule, Status: d.Status, Reason: d.Reason, By: d.By, At: d.At})
			}
		}
		sort.Slice(decs, func(i, j int) bool {
			if decs[i].File != decs[j].File {
				return decs[i].File < decs[j].File
			}
			return decs[i].Rule < decs[j].Rule
		})
		out, err := vendor.AppendDecisions(rep, decs, func(p string) bool {
			if p == "file-index.yar" {
				return true
			}
			for _, d := range vendor.GeneratedDirs {
				if strings.HasPrefix(p, d+"/") {
					return true
				}
			}
			return false
		})
		if err != nil {
			return nil, nil, err
		}
		files[vendor.ReportName] = out
	}

	// власні правила виявлення: org/<ім'я>.yar, підключені в кінці file-index.yar
	names := map[string]string{} // назва правила -> файл (усі правила виявлення компілюються разом)
	for p, b := range files {
		if source.IsRulesFile(p) && !strings.HasPrefix(p, "critical/") {
			for _, r := range yaraparse.Parse(string(b)).Rules {
				names[r.Name] = p
			}
		}
	}
	if len(dropped) > 0 {
		used := map[string]string{}
		for p, b := range files {
			if source.IsRulesFile(p) && !strings.HasPrefix(p, "critical/") {
				for _, r := range yaraparse.Parse(string(b)).Rules {
					for _, w := range yaraparse.ConditionWords(r) {
						used[w] = p + ": " + r.Name
					}
				}
			}
		}
		for n, f := range dropped {
			if by, ok := used[n]; ok {
				return nil, nil, fmt.Errorf("rule %s (%s) is dropped, but %s uses it - keep it or drop that rule too", n, f, by)
			}
		}
	}
	// власні правила організації (не в редакції «лише вендорні»): політика — в кінці docscan-policy.yar, виявлення —
	// org/<ім'я>.yar через file-index.yar; увесь набір — за контрактом DocScan (contract.CheckSet)
	set := contract.SetInput{Vendor: map[string]string{}, BasePolicy: map[string]string{}, Own: map[contract.Kind]map[string][]byte{}}
	for p, b := range files {
		if !source.IsRulesFile(p) || strings.HasPrefix(p, "critical/") {
			continue
		}
		for _, r := range yaraparse.RuleNames(string(b)) {
			if p == "docscan-policy.yar" {
				set.BasePolicy[r.Name] = p
			} else {
				set.Vendor[r.Name] = p
			}
		}
	}
	for _, k := range contract.Kinds {
		set.Own[k] = map[string][]byte{}
		for _, n := range workspace.OwnFilesIn(in.WSTree, string(k)) {
			b, err := os.ReadFile(filepath.Join(in.WSTree, filepath.FromSlash(workspace.OwnDirs[string(k)]), n))
			if err != nil {
				return nil, nil, err
			}
			set.Own[k][n] = b
		}
	}
	if !in.NoPolicy {
		if pol := set.Own[contract.Policy]; len(pol) > 0 {
			base, ok := files["docscan-policy.yar"]
			if !ok {
				return nil, nil, fmt.Errorf("no docscan-policy.yar in source %s to add the organisation's policy rules to", in.SourceID)
			}
			var b strings.Builder
			b.Write(base)
			if !bytes.HasSuffix(base, []byte("\n")) {
				b.WriteByte('\n')
			}
			for _, n := range sortedNames(pol) {
				fmt.Fprintf(&b, "\n// ======== Organisation policy rules: rules/policy/%s (Anthophila_Hive)\n", n)
				b.WriteString(importDocscanRe.ReplaceAllString(string(pol[n]), ""))
				if !bytes.HasSuffix(pol[n], []byte("\n")) {
					b.WriteByte('\n')
				}
			}
			files["docscan-policy.yar"] = []byte(b.String())
			notes = append(notes, fmt.Sprintf("%d organisation policy file(s) added to docscan-policy.yar", len(pol)))
		}
		if det := set.Own[contract.Detection]; len(det) > 0 {
			fi, ok := files["file-index.yar"]
			if !ok {
				return nil, nil, fmt.Errorf("source %s has no file-index.yar to include the organisation's detection rules from", in.SourceID)
			}
			var inc strings.Builder
			inc.Write(fi)
			if !bytes.HasSuffix(fi, []byte("\n")) {
				inc.WriteByte('\n')
			}
			inc.WriteString("\n// Organisation detection rules (Anthophila_Hive workspace rules/org/)\n")
			for _, n := range sortedNames(det) {
				pkg := "org/" + n
				if _, ok := files[pkg]; ok {
					return nil, nil, fmt.Errorf("%s is already in source %s", pkg, in.SourceID)
				}
				files[pkg] = det[n]
				fmt.Fprintf(&inc, "include \"%s\"\n", pkg)
			}
			files["file-index.yar"] = []byte(inc.String())
			notes = append(notes, fmt.Sprintf("%d organisation detection file(s) included from file-index.yar", len(det)))
		}
	}
	set.FileIndex = files["file-index.yar"]
	var errs []string
	for _, f := range contract.CheckSet(set) {
		if f.Level == "error" {
			errs = append(errs, f.String())
		} else {
			notes = append(notes, f.String())
		}
	}
	if len(errs) > 0 {
		more := ""
		if len(errs) > 10 {
			more, errs = fmt.Sprintf(" (and %d more)", len(errs)-10), errs[:10]
		}
		return nil, nil, fmt.Errorf("the rules break the DocScan contract%s:\n  %s", more, strings.Join(errs, "\n  "))
	}

	// критичні правила простору
	crit, _ := filepath.Glob(filepath.Join(in.WSTree, "critical", "*.yar"))
	if in.NoCritical {
		crit = nil
		for p := range files {
			if strings.HasPrefix(p, "critical/") {
				delete(files, p)
			}
		}
	}
	if len(crit) > 0 {
		for p := range files {
			if strings.HasPrefix(p, "critical/") {
				return nil, nil, fmt.Errorf("source %s has its own critical/ - the critical rules come only from the workspace", in.SourceID)
			}
		}
	}
	sort.Strings(crit)
	for _, p := range crit {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		files["critical/"+filepath.Base(p)] = b
	}
	return files, notes, nil
}

// VersionLine — перший рядок VERSION.txt (формат cirun; версію з нього читає ПК).
func VersionLine(version, srcCommit, wsCommit string, nCritical int, created time.Time) string {
	crit := ""
	if nCritical > 0 {
		crit = fmt.Sprintf(", critical %s: %d files", short(wsCommit), nCritical)
	}
	return fmt.Sprintf("DocScan rules %s (commit %s%s, %s)\r\n", version, short(srcCommit), crit, created.UTC().Format("2006-01-02"))
}

// Zip — детермінований zip: імена відсортовані, VERSION.txt останнім, час кожного файлу = created.
func Zip(files map[string][]byte, created time.Time) ([]byte, error) {
	var names []string
	for n := range files {
		if n != "VERSION.txt" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if _, ok := files["VERSION.txt"]; ok {
		names = append(names, "VERSION.txt")
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range names {
		if !manifest.SafePath(n) {
			return nil, fmt.Errorf("unsafe path in the package: %q", n)
		}
		o, err := w.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: created.UTC()})
		if err != nil {
			return nil, err
		}
		if _, err := o.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Build — пакет, маніфест, підпис, bundle у o.OutDir, потім контракт і критичні тести.
func Build(in Input, o Options) (*Result, error) {
	if !manifest.ValidVersion(o.Version) {
		return nil, fmt.Errorf("version %q is not vX.Y.Z", o.Version)
	}
	pub, err := manifest.PublicKeyOf(o.Seed)
	if err != nil {
		return nil, err
	}
	if pub != o.PublicKey {
		return nil, fmt.Errorf("the signing key is %s, the workspace key is %s - PCs trust only the workspace key", pub, o.PublicKey)
	}
	files, notes, err := Files(in)
	if err != nil {
		return nil, err
	}
	nCrit := 0
	for p := range files {
		if strings.HasPrefix(p, "critical/") {
			nCrit++
		}
	}
	files["VERSION.txt"] = []byte(VersionLine(o.Version, in.SourceCommit, in.WSCommit, nCrit, o.Created))
	pkg, err := Zip(files, o.Created)
	if err != nil {
		return nil, err
	}
	r := &Result{Version: o.Version, Dir: o.OutDir, PkgSHA: sum(pkg), Files: len(files), FileSHA: map[string]string{}, Notes: notes,
		Assets: map[string]string{}}
	for n, b := range files {
		r.FileSHA[n] = sum(b)
	}
	m := manifest.Manifest{Schema: manifest.Schema, Product: manifest.ProductRules, Version: o.Version,
		Build: short(in.WSCommit), Commit: in.WSCommit, Created: o.Created.UTC().Format(time.RFC3339),
		Package: manifest.File{Name: install.PackageName, Size: int64(len(pkg)), SHA256: r.PkgSHA}, Files: r.FileSHA}
	if err := m.Check(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	sig, err := manifest.Sign(data, o.Seed)
	if err != nil {
		return nil, err
	}
	if _, r.KeyID, err = manifest.VerifyProduct(data, sig, []string{o.PublicKey}, manifest.ProductRules); err != nil {
		return nil, fmt.Errorf("manifest self-check: %w", err)
	}
	var bundle bytes.Buffer
	bw := zip.NewWriter(&bundle)
	for _, f := range []struct {
		n string
		b []byte
	}{{install.ManifestName, data}, {install.SigName, []byte(sig)}, {install.PackageName, pkg}} {
		w, err := bw.CreateHeader(&zip.FileHeader{Name: f.n, Method: zip.Deflate, Modified: o.Created.UTC()})
		if err != nil {
			return nil, err
		}
		w.Write(f.b)
	}
	if err := bw.Close(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.OutDir, 0o755); err != nil {
		return nil, err
	}
	for n, b := range map[string][]byte{install.PackageName: pkg, install.ManifestName: data, install.SigName: []byte(sig), install.BundleName: bundle.Bytes()} {
		p := filepath.Join(o.OutDir, n)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return nil, err
		}
		r.Assets[n] = p
	}

	// контракт — тим самим кодом, що на ПК
	co := contract.Options{Keys: []string{o.PublicKey}, NewerThan: o.NewerThan}
	if o.Tools.Configured() {
		co.Compiler = o.Tools
	}
	if r.Contract, err = contract.VerifyRules(r.Assets[install.BundleName], co); err != nil {
		return nil, err
	}

	// критичні тести (як cirun: усі tests/match у черзі, жоден tests/no-match) з основними правилами пакета
	if len(in.Critical) > 0 && nCrit > 0 && o.Tools.Configured() {
		tmp, err := os.MkdirTemp("", "hive-build-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		tree := filepath.Join(tmp, "rules")
		for n, b := range files {
			p := filepath.Join(tree, filepath.FromSlash(n))
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, b, 0o644); err != nil {
				return nil, err
			}
		}
		md, nd := filepath.Join(tmp, "match"), filepath.Join(tmp, "no-match")
		for i, t := range in.Critical {
			d := md
			if t.Expect == "no-match" {
				d = nd
			}
			os.MkdirAll(d, 0o755)
			b, err := os.ReadFile(t.Path)
			if err != nil {
				return nil, err
			}
			// ім'я — як у наборі (розширення важливе для розбору документа); номер — щоб не було збігів імен
			if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("%04d_%s", i, filepath.Base(t.Path))), b, 0o600); err != nil {
				return nil, err
			}
		}
		r.Critical, err = checks.CheckCriticalSet(o.Tools, filepath.Join(tree, "critical"), filepath.Join(tree, "docscan-index.yar"), dirIf(md), dirIf(nd))
		if err != nil {
			return nil, err
		}
	} else if len(in.Critical) > 0 && nCrit > 0 {
		r.Notes = append(r.Notes, "critical tests not run: no DocScan yara")
	}
	return r, nil
}

var importDocscanRe = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+"docscan"[ \t]*\r?\n?`)

func sortedNames(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dirIf(d string) string {
	if _, err := os.Stat(d); err != nil {
		return ""
	}
	return d
}

func short(c string) string {
	if len(c) > 8 {
		return c[:8]
	}
	return c
}

var testNameRe = regexp.MustCompile(`^\d{4}_`)

// TestName — ім'я документа тесту без службового номера (для звіту).
func TestName(p string) string { return testNameRe.ReplaceAllString(filepath.Base(p), "") }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firstNames(s []string, n int) []string {
	if len(s) > n {
		return append(append([]string{}, s[:n]...), fmt.Sprintf("… (%d more)", len(s)-n))
	}
	return s
}
