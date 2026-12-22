// Package cleanscan — прогін чистого набору (документи й exe / dll з чистої Windows) пакетом правил так, як його
// сканує DocScan на ПК, і порівняння з уже опублікованим пакетом: запобіжник автопублікації (новий збіг з вердиктом
// HIGH / MEDIUM на чистому файлі — стоп; саме так колись COD3NYM поклав choco.exe у карантин).
//
// Вердикт — як у вотчері DocScan (services/cmd/watcher/scan.go): yara64 --docscan-json дає вердикт модуля
// docscan і збіги; збіг правила виявлення на самому файлі (yara_file_matches) — для документа щонайменше MEDIUM,
// для general (exe / dll / скрипти) — HIGH; правила з тегом docscan_doc і збіги в частинах документа
// (yara_part_matches, розпакований VBA — yara_matches) рахуються лише для документів і zip; docscan_info — ніколи.
package cleanscan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// Розширення категорій — копія services/cmd/watcher/config.go (defDocExt, defGenExt) DocScan.
var (
	DocExt = []string{
		".doc", ".dot", ".docx", ".docm", ".dotx", ".dotm",
		".xls", ".xlt", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb",
		".ppt", ".pps", ".pot", ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm",
		".xla", ".xlam", ".ppa", ".ppam",
		".rtf", ".pdf", ".lnk",
		".one",
		".iqy", ".slk",
	}
	GenExt = []string{
		".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".msi",
		".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".jar",
		".xll",
		".msc",
		".url",
		".svg", ".htm", ".html",
		".zip", ".rar", ".7z", ".iso", ".img", ".vhd", ".vhdx",
	}
)

// Category — document | general | "" (DocScan такий файл не сканує).
func Category(p string) string {
	ext := strings.ToLower(filepath.Ext(p))
	for _, e := range DocExt {
		if e == ext {
			return "document"
		}
	}
	for _, e := range GenExt {
		if e == ext {
			return "general"
		}
	}
	return ""
}

// File — результат одного файлу набору.
type File struct {
	Path     string   `json:"path"` // відносно теки набору, через "/"
	SHA256   string   `json:"sha256"`
	Category string   `json:"category"`
	Verdict  string   `json:"verdict"`           // HIGH | MEDIUM | INFO | ERROR
	Reasons  []string `json:"reasons,omitempty"` // finding:<код> і rule:<правило> — що дало вердикт
	Error    string   `json:"error,omitempty"`
}

// Result — прогін набору одним пакетом.
type Result struct {
	Files   []File `json:"files"`
	Skipped int    `json:"skipped"` // файли, яких DocScan не сканує (розширення)
}

// Counts — скільки файлів з кожним вердиктом.
func (r *Result) Counts() map[string]int {
	c := map[string]int{}
	for _, f := range r.Files {
		c[f.Verdict]++
	}
	return c
}

// docscanJSON — вивід yara64 --docscan-json (DOCSCAN.md: «Розбір документа»).
type docscanJSON struct {
	Verdict         string   `json:"verdict"`
	Findings        []string `json:"findings"`
	YaraMatches     []string `json:"yara_matches"`
	YaraFileMatches []string `json:"yara_file_matches"`
	YaraDocMatches  []string `json:"yara_doc_matches"`
	YaraPartMatches []struct {
		Rules []string `json:"rules"`
	} `json:"yara_part_matches"`
}

var rank = map[string]int{"": 0, "INFO": 1, "MEDIUM": 2, "HIGH": 3}

func maxVerdict(a, b string) string {
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// verdict — вердикт файлу категорії cat за виводом yara (як вотчер).
func verdict(cat string, d docscanJSON, isZip bool) (string, []string) {
	v := d.Verdict
	var reasons []string
	for _, f := range d.Findings {
		reasons = append(reasons, "finding:"+f)
	}
	matches := append([]string{}, d.YaraFileMatches...)
	if cat == "document" || isZip {
		matches = append(matches, d.YaraDocMatches...)
		for _, pm := range d.YaraPartMatches {
			matches = append(matches, pm.Rules...)
		}
		matches = append(matches, d.YaraMatches...)
	}
	seen := map[string]bool{}
	for _, m := range matches {
		if !seen[m] {
			seen[m] = true
			reasons = append(reasons, "rule:"+m)
		}
	}
	if len(seen) > 0 {
		if cat == "document" {
			v = maxVerdict(v, "MEDIUM")
		} else {
			v = "HIGH"
		}
	}
	if v == "" {
		v = "INFO"
	}
	sort.Strings(reasons)
	return v, reasons
}

// Scan — набір setDir пакетом, розпакованим у pkgDir (docscan-index.yar у корені). yara — DocScan; без неї
// перевірки немає (помилка, не «зелено»).
func Scan(t yaraexec.Tools, pkgDir, setDir string) (*Result, error) {
	if !t.Configured() {
		return nil, fmt.Errorf("no DocScan yara / yarac: the clean set cannot be scanned")
	}
	if fi, err := os.Stat(setDir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("clean set %s: not a folder", setDir)
	}
	tmp, err := os.MkdirTemp("", "hive-clean-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	yarc := filepath.Join(tmp, "rules.yarc")
	if _, err := t.CompileYarc(pkgDir, yarc); err != nil {
		return nil, err
	}
	var paths []string
	res := &Result{}
	err = filepath.WalkDir(setDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && p != setDir {
				return filepath.SkipDir // .git тощо
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if Category(p) == "" {
			res.Skipped++
			return nil
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil, fmt.Errorf("clean set %s: no files DocScan scans (documents, exe / dll ...)", setDir)
	}
	st := t
	if yaraexec.SandboxKind() != "" {
		st.Sandbox = tmp
	}
	res.Files = make([]File, len(paths))
	jobs := make(chan int)
	var wg sync.WaitGroup
	n := runtime.NumCPU()
	if n > 8 {
		n = 8
	}
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				res.Files[i] = scanOne(st, yarc, setDir, paths[i])
			}
		}()
	}
	for i := range paths {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return res, nil
}

func scanOne(t yaraexec.Tools, yarc, setDir, p string) File {
	rel, _ := filepath.Rel(setDir, p)
	f := File{Path: filepath.ToSlash(rel), Category: Category(p)}
	if b, err := os.Open(p); err == nil {
		h := sha256.New()
		io.Copy(h, b)
		b.Close()
		f.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	r, err := t.RunYara("", "-w", "--docscan-json", "-C", yarc, p)
	if err != nil {
		f.Verdict, f.Error = "ERROR", err.Error()
		return f
	}
	out := strings.TrimSpace(r.Output)
	if i := strings.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	if j := strings.LastIndexByte(out, '}'); j >= 0 {
		out = out[:j+1]
	}
	var d docscanJSON
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		f.Verdict, f.Error = "ERROR", fmt.Sprintf("yara exit %d: %s", r.ExitCode, firstLine(r.Output))
		return f
	}
	f.Verdict, f.Reasons = verdict(f.Category, d, strings.EqualFold(filepath.Ext(p), ".zip"))
	return f
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Regression — новий збіг з вердиктом HIGH / MEDIUM на чистому файлі.
type Regression struct {
	Path    string   `json:"path"`
	SHA256  string   `json:"sha256"`
	Was     string   `json:"was"` // вердикт опублікованим пакетом ("" — файлу тоді не було / пакета не було)
	Now     string   `json:"now"`
	Reasons []string `json:"reasons"` // нові причини (finding:… / rule:…)
}

// Compare — файли, де новий пакет дає HIGH / MEDIUM з причиною, якої опублікований не давав (або вищий вердикт).
// old == nil — опублікованого пакета ще немає: кожен HIGH / MEDIUM — новий. Помилка сканування теж стоп: чистий
// файл, який DocScan не може прочитати, — сигнал, що зламано щось у правилах.
func Compare(old, cur *Result) []Regression {
	was := map[string]File{}
	if old != nil {
		for _, f := range old.Files {
			was[f.SHA256+"|"+f.Path] = f
		}
	}
	var out []Regression
	for _, f := range cur.Files {
		if f.Verdict == "ERROR" {
			o, ok := was[f.SHA256+"|"+f.Path]
			if !ok || o.Verdict != "ERROR" {
				out = append(out, Regression{Path: f.Path, SHA256: f.SHA256, Was: o.Verdict, Now: "ERROR", Reasons: []string{f.Error}})
			}
			continue
		}
		if rank[f.Verdict] < rank["MEDIUM"] {
			continue
		}
		o := was[f.SHA256+"|"+f.Path]
		prev := map[string]bool{}
		for _, r := range o.Reasons {
			prev[r] = true
		}
		var nw []string
		for _, r := range f.Reasons {
			if !prev[r] {
				nw = append(nw, r)
			}
		}
		if len(nw) > 0 || rank[f.Verdict] > rank[o.Verdict] {
			out = append(out, Regression{Path: f.Path, SHA256: f.SHA256, Was: o.Verdict, Now: f.Verdict, Reasons: nw})
		}
	}
	return out
}
