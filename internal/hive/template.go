package hive

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Шаблон нового простору: те, що спільне для всіх організацій і не містить їхніх даних, — база DocScan (policy),
// вендорні джерела (закріплені коміти, ліцензії, DROP / INFO), вибір файлів генератора і рішення щодо вендорних
// правил (дублікати, хибні тривоги). Дані організації (списки, критичні правила, тести) сюди не входять ніколи —
// їх переносить архів простору (hive ws export / import).
//
//go:embed all:template/default
var defaultTemplate embed.FS

// SeedDefault — покласти шаблон у щойно створений простір (наявні файли не перезаписуються).
func (a *App) SeedDefault(w *workspace.WS, who string) (int, error) {
	n := 0
	err := fs.WalkDir(defaultTemplate, "template/default", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel("template/default", p)
		dst := filepath.Join(w.Dir, rel)
		if _, err := os.Stat(dst); err == nil {
			return nil
		}
		b, err := defaultTemplate.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		n++
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil || n == 0 {
		return n, err
	}
	if _, err := w.Commit(fmt.Sprintf("default template: DocScan base, vendor sources, selection, decisions (%d files)", n), who); err != nil {
		return n, err
	}
	a.DB.Audit(w.Cfg.Name, who, "create", fmt.Sprintf("default template (%d files)", n))
	return n, nil
}
