package hive

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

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
