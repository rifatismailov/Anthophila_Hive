package feeds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// YARA-Forge — дзеркало релізів github.com/YARAHQ/yara-forge як ВХІД для збирання правил (vendor-джерело
// yara-forge), а не для ПК: правила DocScan проходять відбір, лабораторію і підпис у Hive.

// ForgeAsset — файл релізу в дзеркалі.
type ForgeAsset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// ForgeRelease — реліз у дзеркалі.
type ForgeRelease struct {
	Tag       string       `json:"tag"`
	Published string       `json:"published"` // дата релізу на GitHub
	Mirrored  string       `json:"mirrored"`  // коли забрано в Hive
	Assets    []ForgeAsset `json:"assets"`
}

// forgeWanted — core / extended / full + журнал збирання.
var forgeWanted = regexp.MustCompile(`^(yara-forge-rules-(core|extended|full)\.zip|yara-forge-log\.txt)$`)

// ForgeMirror — тека дзеркала: <Dir>/<tag>/<файли> + <Dir>/<tag>/release.json.
type ForgeMirror struct {
	Dir       string
	Endpoint  string // GitHub API releases/latest
	Client    *http.Client
	UserAgent string
}

func (m *ForgeMirror) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return &http.Client{Timeout: 30 * time.Minute}
}

var tagRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Releases — релізи в дзеркалі, найновіші першими.
func (m *ForgeMirror) Releases() ([]ForgeRelease, error) {
	ents, err := os.ReadDir(m.Dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ForgeRelease
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(m.Dir, e.Name(), "release.json"))
		if err != nil {
			continue
		}
		var r ForgeRelease
		if json.Unmarshal(b, &r) == nil && r.Tag == e.Name() {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag > out[j].Tag })
	return out, nil
}

// File — шлях до файлу релізу в дзеркалі (лише відомі імена).
func (m *ForgeMirror) File(tag, name string) (string, error) {
	if !tagRe.MatchString(tag) || !forgeWanted.MatchString(name) {
		return "", fmt.Errorf("no such file")
	}
	p := filepath.Join(m.Dir, tag, name)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("no such file")
	}
	return p, nil
}

// Check — останній реліз на GitHub; новий — завантажити в дзеркало. Повертає реліз і чи він новий.
func (m *ForgeMirror) Check() (*ForgeRelease, bool, error) {
	req, err := http.NewRequest("GET", m.Endpoint, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if m.UserAgent != "" {
		req.Header.Set("User-Agent", m.UserAgent)
	}
	resp, err := m.client().Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("YARA-Forge: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, false, fmt.Errorf("YARA-Forge: GitHub API HTTP %d", resp.StatusCode)
	}
	var gh struct {
		Tag       string `json:"tag_name"`
		Published string `json:"published_at"`
		Assets    []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&gh); err != nil {
		return nil, false, fmt.Errorf("YARA-Forge: %w", err)
	}
	if !tagRe.MatchString(gh.Tag) {
		return nil, false, fmt.Errorf("YARA-Forge: unexpected tag %q", gh.Tag)
	}
	if b, err := os.ReadFile(filepath.Join(m.Dir, gh.Tag, "release.json")); err == nil {
		var r ForgeRelease
		if json.Unmarshal(b, &r) == nil {
			return &r, false, nil
		}
	}
	tmp, err := os.MkdirTemp(m.dirOrCreate(), ".new-")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(tmp)
	rel := &ForgeRelease{Tag: gh.Tag, Published: gh.Published, Mirrored: time.Now().UTC().Format(time.RFC3339)}
	for _, a := range gh.Assets {
		if !forgeWanted.MatchString(a.Name) {
			continue
		}
		if !strings.HasPrefix(a.URL, "https://") {
			return nil, false, fmt.Errorf("YARA-Forge: asset %s is not https", a.Name)
		}
		fa, err := m.download(a.URL, filepath.Join(tmp, a.Name))
		if err != nil {
			return nil, false, fmt.Errorf("YARA-Forge %s %s: %w", gh.Tag, a.Name, err)
		}
		fa.Name = a.Name
		rel.Assets = append(rel.Assets, fa)
	}
	if len(rel.Assets) == 0 {
		return nil, false, fmt.Errorf("YARA-Forge %s: no rules zip in the release", gh.Tag)
	}
	sort.Slice(rel.Assets, func(i, j int) bool { return rel.Assets[i].Name < rel.Assets[j].Name })
	b, _ := json.MarshalIndent(rel, "", "  ")
	if err := os.WriteFile(filepath.Join(tmp, "release.json"), append(b, '\n'), 0o644); err != nil {
		return nil, false, err
	}
	if err := os.Rename(tmp, filepath.Join(m.Dir, gh.Tag)); err != nil {
		return nil, false, err
	}
	return rel, true, nil
}

func (m *ForgeMirror) dirOrCreate() string {
	os.MkdirAll(m.Dir, 0o755)
	return m.Dir
}

func (m *ForgeMirror) download(u, dst string) (ForgeAsset, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return ForgeAsset{}, err
	}
	if m.UserAgent != "" {
		req.Header.Set("User-Agent", m.UserAgent)
	}
	resp, err := m.client().Do(req)
	if err != nil {
		return ForgeAsset{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ForgeAsset{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return ForgeAsset{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 2<<30))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return ForgeAsset{}, err
	}
	return ForgeAsset{Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}
