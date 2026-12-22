package hive

// Джерела правил виявлення (vendor/config.yaml + vendor/selection.txt): людина лише додає джерело (git-репозиторій
// або zip-реліз) і каже, що з нього брати; закріплення і оновлення — щоденний цикл (updateSources).

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraparse"
)

// SourceInfo — джерело для сторінки «Джерела».
type SourceInfo struct {
	vendor.Source
	Files   int      // скільки файлів береться
	OutDirs []string // куди (general / maldoc)
}

// VendorSources — джерела генератора з кількістю файлів, які з них беруться.
func (a *App) VendorSources(w *workspace.WS) ([]SourceInfo, error) {
	cfg, sel, err := w.Vendor()
	if err != nil || cfg == nil {
		return nil, err
	}
	var out []SourceInfo
	for _, s := range cfg.Sources {
		si := SourceInfo{Source: s}
		dirs := map[string]bool{}
		for _, x := range sel {
			if x.Source == s.Name {
				si.Files++
				dirs[x.OutDir] = true
			}
		}
		for d := range dirs {
			si.OutDirs = append(si.OutDirs, d)
		}
		sort.Strings(si.OutDirs)
		out = append(out, si)
	}
	return out, nil
}

var outDirRe = regexp.MustCompile(`^(general|maldoc)(/[a-z0-9._-]+)?$`)

// AddVendorSource — нове джерело: git (pin — останній коміт гілки за замовчуванням) або zip-реліз
// (release:<тег>, URL файлу). what — що брати: шляхи .yar у джерелі або шаблони (* ?), по одному в рядку;
// outDir — general (exe / dll / скрипти) або maldoc (документи: тег docscan_doc); license — файл ліцензії в джерелі
// (іде в пакет як LICENSE-<джерело>; порожньо — без нього).
func (a *App) AddVendorSource(w *workspace.WS, s vendor.Source, outDir string, what []string, license, who string) (int, error) {
	cfg, sel, err := w.Vendor()
	if err != nil {
		return 0, err
	}
	if cfg == nil {
		return 0, fmt.Errorf("the workspace has no vendor generator (create it from the template)")
	}
	for _, x := range cfg.Sources {
		if x.Name == s.Name {
			return 0, fmt.Errorf("source %s already exists", s.Name)
		}
	}
	if !outDirRe.MatchString(outDir) {
		return 0, fmt.Errorf("folder %q: general or maldoc (general/… / maldoc/…)", outDir)
	}
	if err := gitx.CheckURL(s.URL); err != nil && !strings.HasPrefix(s.URL, "https://") {
		return 0, err
	}
	vc := a.vendorCache()
	if !s.IsRelease() {
		// останній коміт гілки за замовчуванням
		head, err := vc.Head(s)
		if err != nil {
			return 0, err
		}
		s.Pin = head
	}
	root, err := vc.Fetch(s, "")
	if err != nil {
		return 0, err
	}
	if s.IsRelease() && s.SHA256 == "" {
		s.SHA256 = root // Fetch повертає sha256 архіву
	}
	trees, err := vc.Trees(&vendor.Config{Sources: []vendor.Source{s}}, filepath.Join(a.Data, "cache", "tmp-"+s.Name))
	defer os.RemoveAll(filepath.Join(a.Data, "cache", "tmp-"+s.Name))
	if err != nil {
		return 0, err
	}
	tree := trees[s.Name]
	var files []string
	filepath.Walk(tree, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && yaraparse.IsRulesFile(p) {
			rel, _ := filepath.Rel(tree, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(files)
	var add []vendor.Selection
	for _, pat := range what {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		n := 0
		for _, f := range files {
			if ok, _ := path.Match(pat, f); ok || f == pat {
				add = append(add, vendor.Selection{OutDir: outDir, Source: s.Name, Path: f})
				n++
			}
		}
		if n == 0 {
			return 0, fmt.Errorf("%s: nothing matches %q (%d rule files in the source)", s.Name, pat, len(files))
		}
	}
	if len(add) == 0 {
		return 0, fmt.Errorf("say what to take: rule files or patterns (one per line), e.g. yara/*.yar")
	}
	if license = strings.TrimSpace(license); license != "" {
		if _, err := os.Stat(filepath.Join(tree, filepath.FromSlash(license))); err != nil || strings.Contains(license, "..") {
			return 0, fmt.Errorf("%s: no license file %q in the source", s.Name, license)
		}
		cfg.Licenses = append(cfg.Licenses, [2]string{s.Name, license})
	}
	cfg.Sources = append(cfg.Sources, s)
	if err := w.SaveVendorConfig(cfg); err != nil {
		return 0, err
	}
	have := map[string]bool{}
	for _, x := range sel {
		have[x.Source+"|"+x.Path] = true
	}
	var nw []vendor.Selection
	for _, x := range dedupSel(add) {
		if !have[x.Source+"|"+x.Path] {
			nw = append(nw, x)
		}
	}
	if err := w.AddSelection(nw); err != nil {
		return 0, err
	}
	a.DB.Audit(w.Cfg.Name, who, "source", fmt.Sprintf("add %s %s (%d files -> %s)", s.Name, s.URL, len(add), outDir))
	if err := a.commit(w, fmt.Sprintf("source %s: %d files -> %s", s.Name, len(add), outDir), who); err != nil {
		return 0, err
	}
	return len(add), nil
}

func dedupSel(s []vendor.Selection) []vendor.Selection {
	seen := map[string]bool{}
	var out []vendor.Selection
	for _, x := range s {
		k := x.Source + "|" + x.Path
		if !seen[k] {
			seen[k] = true
			out = append(out, x)
		}
	}
	return out
}

// RemoveVendorSource — прибрати джерело і все, що з нього бралось (рішення DROP / INFO за назвою лишаються).
func (a *App) RemoveVendorSource(w *workspace.WS, name, who string) error {
	cfg, _, err := w.Vendor()
	if err != nil || cfg == nil {
		return fmt.Errorf("the workspace has no vendor generator")
	}
	var srcs []vendor.Source
	for _, x := range cfg.Sources {
		if x.Name != name {
			srcs = append(srcs, x)
		}
	}
	if len(srcs) == len(cfg.Sources) {
		return fmt.Errorf("no source %q", name)
	}
	cfg.Sources = srcs
	var lic [][2]string
	for _, l := range cfg.Licenses {
		if l[0] != name {
			lic = append(lic, l)
		}
	}
	cfg.Licenses = lic
	if err := w.SaveVendorConfig(cfg); err != nil {
		return err
	}
	if _, err := w.RemoveSelectionSource(name); err != nil {
		return err
	}
	a.DB.Audit(w.Cfg.Name, who, "source", "remove "+name)
	return a.commit(w, "source "+name+" removed", who)
}
