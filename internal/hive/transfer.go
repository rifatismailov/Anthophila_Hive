package hive

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"gopkg.in/yaml.v3"
)

// Перенесення простору на інший сервер Hive (тест -> сервер організації): усе, що вирішили люди, — база DocScan
// (policy), вендори (налаштування генератора, вибір, звіт), рішення, критичні правила, винятки, тести (з
// файлами зі сховища), редакції.
// НЕ переносяться: ключі та секрети (на новому сервері — свої), цілі публікації (шляхи й токени того сервера),
// історія релізів (новий сервер починає з version_floor). Архіви старих версій імпортуються: те, чого Hive більше
// не переносить (стрічки, лабораторія, чорний список, власні правила rules/org), пропускається і записується в журнал.
// Архів містить дані організації (адреси шар у білому списку, критичні правила, тестові документи): передавати
// напряму (scp), не через git.

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// transferFiles — що з теки простору йде в архів.
var transferFiles = []string{"base/", "critical/", "lists/whitelist.json", "vendor/", "sources/", "decisions.yaml", "tests.yaml"}

// transferConfig — частина hive.yaml, що переноситься.
type transferConfig struct {
	From     string              `yaml:"from"`
	At       string              `yaml:"at"`
	Editions []workspace.Edition `yaml:"editions,omitempty"`
}

func transferable(rel string) bool {
	rel = filepath.ToSlash(rel)
	if strings.Contains(rel, "..") || strings.HasPrefix(rel, "/") || path.Base(rel) == ".keep" {
		return false
	}
	for _, p := range transferFiles {
		if rel == p || strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

// ExportWS — архів простору (.tar.gz) у out; повертає кількість файлів простору і файлів сховища.
func (a *App) ExportWS(w *workspace.WS, out string) (files, blobs int, err error) {
	if out == "" {
		return 0, 0, fmt.Errorf("--out: the archive file")
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	add := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	var rels []string
	err = filepath.WalkDir(w.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(w.Dir, p)
		if d.IsDir() {
			if rel == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && transferable(rel) {
			rels = append(rels, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	sort.Strings(rels)
	for _, rel := range rels {
		b, err := os.ReadFile(filepath.Join(w.Dir, filepath.FromSlash(rel)))
		if err != nil {
			return 0, 0, err
		}
		if err := add("ws/"+rel, b); err != nil {
			return 0, 0, err
		}
		files++
	}
	tc := transferConfig{From: w.Cfg.Name, At: time.Now().UTC().Format(time.RFC3339), Editions: w.Cfg.Editions}
	cb, _ := yaml.Marshal(tc)
	if err := add("transfer.yaml", cb); err != nil {
		return 0, 0, err
	}
	tests, err := w.Tests()
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]bool{}
	for _, t := range tests {
		if seen[t.Blob] {
			continue
		}
		seen[t.Blob] = true
		p, err := a.Blobs.Path(t.Blob)
		if err != nil {
			return 0, 0, fmt.Errorf("test file %s (%s) is not in the store: %w", t.Name, t.Blob, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return 0, 0, err
		}
		if err := add("blobs/"+t.Blob, b); err != nil {
			return 0, 0, err
		}
		blobs++
	}
	if err := tw.Close(); err != nil {
		return 0, 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, 0, err
	}
	return files, blobs, f.Close()
}

// ImportWS — архів ExportWS у наявний простір (зазвичай щойно створений): файли простору замінюються, файли
// сховища перевіряються за sha256, редакції / стрічки / пороги лабораторії — з архіву. Один коміт.
func (a *App) ImportWS(w *workspace.WS, from, who string) (files, blobs int, skipped []string, err error) {
	f, err := os.Open(from)
	if err != nil {
		return 0, 0, nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("%s: not a Hive workspace archive: %w", from, err)
	}
	tr := tar.NewReader(gz)
	const maxFile, maxTotal = 256 << 20, 8 << 30
	var total int64
	var tc *transferConfig
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, blobs, skipped, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > maxFile || total+h.Size > maxTotal {
			return files, blobs, skipped, fmt.Errorf("%s: too large", h.Name)
		}
		total += h.Size
		switch {
		case h.Name == "transfer.yaml":
			b, err := io.ReadAll(io.LimitReader(tr, maxFile))
			if err != nil {
				return files, blobs, skipped, err
			}
			tc = &transferConfig{}
			if err := yaml.Unmarshal(b, tc); err != nil {
				return files, blobs, skipped, fmt.Errorf("transfer.yaml: %w", err)
			}
		case strings.HasPrefix(h.Name, "blobs/"):
			want := strings.TrimPrefix(h.Name, "blobs/")
			if len(want) != 64 || strings.Trim(want, "0123456789abcdef") != "" {
				return files, blobs, skipped, fmt.Errorf("%s: not a sha256 name", h.Name)
			}
			got, _, err := a.Blobs.Put(io.LimitReader(tr, maxFile))
			if err != nil {
				return files, blobs, skipped, err
			}
			if got != want {
				return files, blobs, skipped, fmt.Errorf("%s: the content has sha256 %s", h.Name, got)
			}
			blobs++
		case strings.HasPrefix(h.Name, "ws/"):
			rel := strings.TrimPrefix(h.Name, "ws/")
			if path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
				return files, blobs, skipped, fmt.Errorf("%s: a path outside the workspace", h.Name)
			}
			if !transferable(rel) { // старі версії: чого Hive більше не переносить
				skipped = append(skipped, h.Name)
				continue
			}
			dst := filepath.Join(w.Dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return files, blobs, skipped, err
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxFile))
			if err != nil {
				return files, blobs, skipped, err
			}
			if err := os.WriteFile(dst, b, 0o644); err != nil {
				return files, blobs, skipped, err
			}
			files++
		default:
			if strings.Contains(h.Name, "..") || path.IsAbs(h.Name) {
				return files, blobs, skipped, fmt.Errorf("%s: unexpected entry in the archive", h.Name)
			}
			skipped = append(skipped, h.Name) // напр. feeds/ старих версій
		}
	}
	if tc == nil {
		return files, blobs, skipped, fmt.Errorf("%s: no transfer.yaml - not made by hive ws export", from)
	}
	if len(tc.Editions) > 0 { // старі редакції — як під час відкриття старого hive.yaml
		c := workspace.Config{Editions: tc.Editions}
		for _, x := range c.NormalizeEditions() {
			skipped = append(skipped, x)
		}
		if err := workspace.CheckEditions(c.Editions); err != nil {
			return files, blobs, skipped, err
		}
		w.Cfg.Editions = c.Editions
	}
	if err := w.SaveConfig(); err != nil {
		return files, blobs, skipped, err
	}
	if _, err := w.Commit(fmt.Sprintf("import from workspace %s (%d files, %d test files)", tc.From, files, blobs), who); err != nil {
		return files, blobs, skipped, err
	}
	// перевірка: простір відкривається і читається
	if _, err := workspace.Open(w.Dir); err != nil {
		return files, blobs, skipped, fmt.Errorf("after the import: %w", err)
	}
	msg := fmt.Sprintf("workspace %s: %d files, %d test files", tc.From, files, blobs)
	if len(skipped) > 0 {
		msg += "; not imported (Hive no longer has it): " + strings.Join(skipped, ", ")
	}
	a.DB.Audit(w.Cfg.Name, who, "import", msg)
	// критичні правила — одразу в бібліотеку (вендорні — після «Завантажити джерела» / регенерації)
	if err := a.ReindexCritical(w); err != nil {
		return files, blobs, skipped, err
	}
	return files, blobs, skipped, nil
}
