package hive

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/source"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// База DocScan у просторі. Вендорні правила (general/, maldoc/, file-index.yar, LICENSE-*, vendor-report.md) і точку
// входу docscan-index.yar Hive генерує сам; від колишнього джерела-дерева (yara-docscan-rules) потрібна лише
// docscan-policy.yar (policy модуля docscan; змінюється разом з модулем). Вона лежить у теці base/
// простору (git простору — історія змін), а джерело — sources/base.yaml з kind: workspace. Старі релізи
// відтворюються зі своїх комітів простору (там джерело ще git).

// BaseDir — тека бази в просторі.
const BaseDir = "base"

// BaseID — id джерела «база в просторі».
const BaseID = "base"

// IsBase — джерело — база в просторі.
func IsBase(s workspace.Source) bool { return s.Kind == "workspace" }

// extractSource — дерево джерела в dst: база — з дерева простору wsTree, git — з кешу.
func (a *App) extractSource(s workspace.Source, wsTree, dst string) error {
	if IsBase(s) {
		return copyTree(filepath.Join(wsTree, BaseDir), dst)
	}
	return a.Cache.Extract(s, dst)
}

func copyTree(src, dst string) error {
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("the workspace has no %s/ folder", BaseDir)
	}
	return filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(dst, rel)
		if fi.IsDir() {
			return os.MkdirAll(t, 0o755)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(t)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

// BaseFiles — файли бази в просторі (шляхи з "/").
func BaseFiles(w *workspace.WS) []string {
	var out []string
	root := filepath.Join(w.Dir, BaseDir)
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// generated — файл, який Hive генерує сам (вендорні правила, точка входу) або якого в пакетах Hive більше немає
// (старі власні правила DocScan: docscan.yar, maldoc/vba_plaintext.yar).
func generated(rel string) bool {
	if rel == "file-index.yar" || rel == "docscan-index.yar" || rel == "docscan.yar" || strings.HasPrefix(rel, "LICENSE-") {
		return true
	}
	for _, d := range vendor.GeneratedDirs {
		if strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// MigrateBase — перенести базу DocScan із джерела-дерева (yara-docscan-rules) у простір і прибрати джерело:
// лишаються вендорні правила (генерує Hive) + база в base/. Пакет після перенесення — той самий.
func (a *App) MigrateBase(w *workspace.WS, who string) ([]string, error) {
	src, err := a.rulesTree(w)
	if err != nil {
		return nil, err
	}
	if IsBase(*src) {
		return nil, fmt.Errorf("the base is already in the workspace")
	}
	if cfg, _, err := w.Vendor(); err != nil || cfg == nil {
		return nil, fmt.Errorf("the vendor rules are not set up in this workspace (Вендорні → імпорт): without the generator the package would lose the vendor rules")
	}
	tmp, err := os.MkdirTemp("", "hive-base-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := a.Cache.Extract(*src, tmp); err != nil {
		return nil, err
	}
	dst := filepath.Join(w.Dir, BaseDir)
	if _, err := os.Stat(dst); err == nil {
		return nil, fmt.Errorf("%s/ already exists in the workspace", BaseDir)
	}
	var moved []string
	err = filepath.Walk(tmp, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(tmp, p)
		rel = filepath.ToSlash(rel)
		if fi.IsDir() {
			if rel != "." && source.Skip(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if source.Skip(rel) || generated(rel) || !fi.Mode().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		t := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(t), 0o755); err != nil {
			return err
		}
		moved = append(moved, rel)
		return os.WriteFile(t, b, 0o644)
	})
	if err != nil {
		os.RemoveAll(dst)
		return nil, err
	}
	if len(moved) == 0 {
		return nil, fmt.Errorf("source %s has no docscan-policy.yar", src.ID)
	}
	// рішення по правилах джерела — тепер по правилах бази / вендорних (той самий файл, та сама назва)
	dec, err := w.Decisions()
	if err != nil {
		return nil, err
	}
	for i := range dec {
		if dec[i].Source == src.ID {
			dec[i].Source = BaseID
		}
	}
	if err := w.SaveDecisions(dec); err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(w.Dir, "sources", src.ID+".yaml")); err != nil {
		return nil, err
	}
	if err := w.SaveSource(workspace.Source{ID: BaseID, Kind: "workspace", Role: "rules-tree"}); err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("rules base moved into the workspace (%s/: %s) - source %s @ %s removed, vendor rules are generated by Hive",
		BaseDir, strings.Join(moved, ", "), src.ID, short(src.Commit))
	if err := a.commit(w, msg, who); err != nil {
		return nil, err
	}
	a.DB.ReplaceRules(w.Cfg.Name, src.ID, nil) // індекс колишнього джерела — більше не потрібен
	a.DB.Audit(w.Cfg.Name, who, "source", msg)
	return moved, a.Reindex(w)
}
