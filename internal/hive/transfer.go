package hive

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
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

	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"gopkg.in/yaml.v3"
)

// Перенесення простору на інший сервер Hive (тест -> сервер організації): усе, що вирішили люди, — база DocScan
// (policy), вендори (налаштування генератора, вибір, звіт), рішення, власні й критичні правила, списки, тести (з
// файлами зі сховища), прийняті спрацювання лабораторії, редакції, налаштування стрічок і лабораторії.
// НЕ переносяться: ключі та секрети (на новому сервері — свої), цілі публікації (шляхи й токени того сервера),
// набори лабораторії (шляхи того сервера), історія релізів (новий сервер починає з version_floor).
// Архів містить дані організації (адреси шар у білому списку, критичні правила, тестові документи): передавати
// напряму (scp), не через git.

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// transferFiles — що з теки простору йде в архів.
var transferFiles = []string{"base/", "critical/", "rules/", "lists/", "vendor/", "sources/", "decisions.yaml", "tests.yaml", "lab/accepted.yaml"}

// transferConfig — частина hive.yaml, що переноситься.
type transferConfig struct {
	From     string              `yaml:"from"`
	At       string              `yaml:"at"`
	Editions []workspace.Edition `yaml:"editions,omitempty"`
	Feeds    *workspace.Feeds    `yaml:"feeds,omitempty"`
	LabMode  string              `yaml:"lab_mode,omitempty"`
	Yellow   int                 `yaml:"lab_slower_yellow,omitempty"`
	Red      int                 `yaml:"lab_slower_red,omitempty"`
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
	tc := transferConfig{From: w.Cfg.Name, At: time.Now().UTC().Format(time.RFC3339), Editions: w.Cfg.Editions, Feeds: w.Cfg.Feeds,
		LabMode: w.Cfg.Lab.Mode, Yellow: w.Cfg.Lab.SlowerYellow, Red: w.Cfg.Lab.SlowerRed}
	cb, _ := yaml.Marshal(tc)
	if err := add("transfer.yaml", cb); err != nil {
		return 0, 0, err
	}
	// стрічки відомого ШПЗ: накопичені хеші (abuse.ch віддає лише свіжі) і кеш перевірки CIRCL — щоб новий сервер
	// одразу мав повний чорний список, а не збирав його днями
	if w.Cfg.Feeds != nil {
		samples, err := a.DB.FeedSamples(time.Time{}, []string{"malwarebazaar", "threatfox", "urlhaus"})
		if err != nil {
			return 0, 0, err
		}
		known, err := a.DB.AllKnownVerdicts()
		if err != nil {
			return 0, 0, err
		}
		for name, v := range map[string]any{"feeds/samples.json": samples, "feeds/known.json": known} {
			b, err := json.Marshal(v)
			if err != nil {
				return 0, 0, err
			}
			if err := add(name, b); err != nil {
				return 0, 0, err
			}
		}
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
func (a *App) ImportWS(w *workspace.WS, from, who string) (files, blobs int, err error) {
	f, err := os.Open(from)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: not a Hive workspace archive: %w", from, err)
	}
	tr := tar.NewReader(gz)
	const maxFile, maxTotal = 256 << 20, 8 << 30
	var total int64
	var tc *transferConfig
	feedHashes := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, blobs, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > maxFile || total+h.Size > maxTotal {
			return files, blobs, fmt.Errorf("%s: too large", h.Name)
		}
		total += h.Size
		switch {
		case h.Name == "transfer.yaml":
			b, err := io.ReadAll(io.LimitReader(tr, maxFile))
			if err != nil {
				return files, blobs, err
			}
			tc = &transferConfig{}
			if err := yaml.Unmarshal(b, tc); err != nil {
				return files, blobs, fmt.Errorf("transfer.yaml: %w", err)
			}
		case h.Name == "feeds/samples.json":
			var xs []store.FeedSample
			if err := json.NewDecoder(io.LimitReader(tr, maxFile)).Decode(&xs); err != nil {
				return files, blobs, fmt.Errorf("%s: %w", h.Name, err)
			}
			for _, x := range xs {
				if !shaRe.MatchString(x.SHA256) {
					return files, blobs, fmt.Errorf("%s: bad sha256 %q", h.Name, x.SHA256)
				}
			}
			if err := a.DB.PutFeedSamples(xs); err != nil {
				return files, blobs, err
			}
			feedHashes = len(xs)
		case h.Name == "feeds/known.json":
			var m map[string]bool
			if err := json.NewDecoder(io.LimitReader(tr, maxFile)).Decode(&m); err != nil {
				return files, blobs, fmt.Errorf("%s: %w", h.Name, err)
			}
			for k := range m {
				if !shaRe.MatchString(k) {
					return files, blobs, fmt.Errorf("%s: bad sha256 %q", h.Name, k)
				}
			}
			if err := a.DB.PutKnownVerdicts(m); err != nil {
				return files, blobs, err
			}
		case strings.HasPrefix(h.Name, "blobs/"):
			want := strings.TrimPrefix(h.Name, "blobs/")
			if len(want) != 64 || strings.Trim(want, "0123456789abcdef") != "" {
				return files, blobs, fmt.Errorf("%s: not a sha256 name", h.Name)
			}
			got, _, err := a.Blobs.Put(io.LimitReader(tr, maxFile))
			if err != nil {
				return files, blobs, err
			}
			if got != want {
				return files, blobs, fmt.Errorf("%s: the content has sha256 %s", h.Name, got)
			}
			blobs++
		case strings.HasPrefix(h.Name, "ws/"):
			rel := strings.TrimPrefix(h.Name, "ws/")
			if !transferable(rel) || path.Clean(rel) != rel {
				return files, blobs, fmt.Errorf("%s: not a workspace file Hive transfers", h.Name)
			}
			dst := filepath.Join(w.Dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return files, blobs, err
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxFile))
			if err != nil {
				return files, blobs, err
			}
			if err := os.WriteFile(dst, b, 0o644); err != nil {
				return files, blobs, err
			}
			files++
		default:
			return files, blobs, fmt.Errorf("%s: unexpected entry in the archive", h.Name)
		}
	}
	if tc == nil {
		return files, blobs, fmt.Errorf("%s: no transfer.yaml - not made by hive ws export", from)
	}
	if len(tc.Editions) > 0 {
		if err := workspace.CheckEditions(tc.Editions); err != nil {
			return files, blobs, err
		}
		w.Cfg.Editions = tc.Editions
	}
	if tc.Feeds != nil {
		w.Cfg.Feeds = tc.Feeds
	}
	if tc.LabMode != "" {
		w.Cfg.Lab.Mode, w.Cfg.Lab.SlowerYellow, w.Cfg.Lab.SlowerRed = tc.LabMode, tc.Yellow, tc.Red
	}
	if err := w.SaveConfig(); err != nil {
		return files, blobs, err
	}
	if _, err := w.Commit(fmt.Sprintf("import from workspace %s (%d files, %d test files, %d feed hashes)", tc.From, files, blobs, feedHashes), who); err != nil {
		return files, blobs, err
	}
	// перевірка: простір відкривається і читається
	if _, err := workspace.Open(w.Dir); err != nil {
		return files, blobs, fmt.Errorf("after the import: %w", err)
	}
	a.DB.Audit(w.Cfg.Name, who, "import", fmt.Sprintf("workspace %s: %d files, %d test files, %d feed hashes", tc.From, files, blobs, feedHashes))
	// власні й критичні правила — одразу в бібліотеку (вендорні — після «Завантажити джерела» / регенерації)
	if err := a.ReindexOwn(w); err != nil {
		return files, blobs, err
	}
	return files, blobs, nil
}
