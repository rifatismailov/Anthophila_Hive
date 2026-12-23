package hive

// Щоденний цикл: оновити джерела (pin -> новий коміт) -> згенерувати набір -> зібрати й перевірити -> запобіжники
// -> якщо все зелене, опублікувати всі редакції / цілі; інакше не публікувати і показати причину на «Стан».
//
// Запобіжники (усі обов'язкові; без будь-якого з них публікації немає):
//   - DocScan yara / yarac є (компіляція docscan-index.yar і critical/, критичні тести — у Build);
//   - контракт і критичні тести зелені;
//   - чистий набір (налаштування): немає НОВИХ збігів з вердиктом HIGH / MEDIUM порівняно з опублікованим пакетом;
//   - обсяг зміни: додалося або зникло не більше N правил (auto.max_rule_change, 200);
//   - «чотири ока» і публічні цілі з даними організації без рішення auto_ack — чекають людину.
//
// Стоп — це не помилка: реліз зібраний, причина й подробиці — у стані циклу; людина може прийняти його (Accept).
// Кожен крок — подія seclog (Wazuh).

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/cleanscan"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/install"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/source"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraparse"
	"gopkg.in/yaml.v3"
)

// CycleStep — один крок циклу.
type CycleStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | fail | stop | skip
	Detail string `json:"detail,omitempty"`
}

// Cycle — останній цикл простору (стан для «Стан»).
type Cycle struct {
	WS       string      `json:"ws"`
	Started  time.Time   `json:"started"`
	Finished time.Time   `json:"finished"`
	By       string      `json:"by"`
	Steps    []CycleStep `json:"steps"`
	Version  string      `json:"version,omitempty"`
	// Outcome — published | unchanged | stopped | failed
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
	// Pending — стоп, який вирішує людина (прийняти реліз — Accept); false для failed і для стопу, що не
	// приймається (контракт, критичні тести)
	Pending      bool                   `json:"pending,omitempty"`
	Regressions  []cleanscan.Regression `json:"regressions,omitempty"`
	Clean        map[string]int         `json:"clean,omitempty"` // вердикти чистого набору новим пакетом
	Added        int                    `json:"added"`
	Removed      int                    `json:"removed"`
	AddedNames   []string               `json:"added_names,omitempty"`
	RemovedNames []string               `json:"removed_names,omitempty"`
	Published    []string               `json:"published,omitempty"` // цілі
	ListsSHA     string                 `json:"lists_sha,omitempty"` // whitelist.json, що опублікований
	Accepted     string                 `json:"accepted,omitempty"`  // хто прийняв стоп
}

var cycleMu sync.Map // простір -> *sync.Mutex: один цикл простору водночас

func (a *App) cyclePath(ws string) string { return filepath.Join(a.Data, "state", ws+"-cycle.json") }

// LastCycle — стан останнього циклу (nil — циклів ще не було).
func (a *App) LastCycle(ws string) *Cycle {
	b, err := os.ReadFile(a.cyclePath(ws))
	if err != nil {
		return nil
	}
	var c Cycle
	if json.Unmarshal(b, &c) != nil {
		return nil
	}
	return &c
}

func (a *App) saveCycle(c *Cycle) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	p := a.cyclePath(c.WS)
	os.MkdirAll(filepath.Dir(p), 0o700)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func cycleEvent(c *Cycle, name, sev, outcome, detail string) {
	seclog.Log(seclog.Event{Event: "cycle." + name, Severity: sev, Outcome: outcome, User: c.By, Workspace: c.WS, Target: c.Version, Detail: detail})
}

// RunCycle — один цикл (розклад або кнопка «зараз»). Результат — і в стані простору.
func (a *App) RunCycle(w *workspace.WS, who string) *Cycle {
	mu, _ := cycleMu.LoadOrStore(w.Cfg.Name, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	if !m.TryLock() {
		return &Cycle{WS: w.Cfg.Name, By: who, Started: time.Now(), Finished: time.Now(), Outcome: "failed", Reason: "a cycle of this workspace is already running"}
	}
	defer m.Unlock()
	prev := a.LastCycle(w.Cfg.Name)
	c := &Cycle{WS: w.Cfg.Name, By: who, Started: time.Now().UTC()}
	if prev != nil {
		c.ListsSHA = prev.ListsSHA
	}
	cycleEvent(c, "start", seclog.Info, "success", "")
	a.cycle(w, c)
	c.Finished = time.Now().UTC()
	sev, outcome := seclog.Info, "success"
	switch c.Outcome {
	case "stopped":
		sev, outcome = seclog.Medium, "failure"
	case "failed":
		sev, outcome = seclog.High, "failure"
	case "published":
		sev = seclog.Medium
	}
	cycleEvent(c, c.Outcome, sev, outcome, c.Reason)
	a.saveCycle(c)
	a.DB.Audit(w.Cfg.Name, who, "cycle", c.Outcome+" "+c.Version+": "+c.Reason)
	return c
}

func (c *Cycle) step(name, status, f string, args ...any) {
	d := fmt.Sprintf(f, args...)
	c.Steps = append(c.Steps, CycleStep{Name: name, Status: status, Detail: d})
	sev, out := seclog.Info, "success"
	switch status {
	case "fail":
		sev, out = seclog.High, "failure"
	case "stop":
		sev, out = seclog.Medium, "failure"
	}
	cycleEvent(c, "step."+name, sev, out, d)
}

func (c *Cycle) fail(name, f string, args ...any) {
	c.step(name, "fail", f, args...)
	c.Outcome, c.Reason = "failed", name+": "+fmt.Sprintf(f, args...)
}

func (c *Cycle) stop(name string, pending bool, f string, args ...any) {
	c.step(name, "stop", f, args...)
	c.Outcome, c.Reason, c.Pending = "stopped", name+": "+fmt.Sprintf(f, args...), pending
}

func (a *App) cycle(w *workspace.WS, c *Cycle) {
	// 0. DocScan yara — без неї перевірок немає, а отже й публікації
	if !a.Tools.Configured() {
		c.fail("yara", "DocScan yara / yarac are not set (HIVE_YARA, HIVE_YARAC): nothing is published without them")
		return
	}
	if _, err := a.Tools.Probe(); err != nil {
		c.fail("yara", "%v", err)
		return
	}
	c.step("yara", "ok", "DocScan yara")
	// 1. джерела: закріпити останній коміт кожного git-джерела
	if ch, err := a.updateSources(w, c.By); err != nil {
		c.fail("sources", "%v", err)
		return
	} else if len(ch) > 0 {
		c.step("sources", "ok", "%s", strings.Join(ch, "; "))
	} else {
		c.step("sources", "ok", "no new commits")
	}
	// 2. набір правил джерел (vendor/report.md — свіжий)
	if cfg, _, err := w.Vendor(); err == nil && cfg != nil {
		rep, err := a.VendorRegenerate(w, "cycle", c.By)
		if err != nil {
			c.fail("generate", "%v", err)
			return
		}
		c.step("generate", "ok", "%d files, %d rules kept, %d dropped", rep.Files, rep.Rules, len(rep.Dropped))
	}
	// 3. чистий набір (оновлення — до збирання, щоб збій мережі не лишив пів-набору)
	cleanDir, cerr := a.cleanSet(w)
	// 4. збирання: контракт, компіляція, критичні тести
	br, err := a.Build(w, "patch", true, c.By)
	if err != nil {
		c.fail("build", "%v", err)
		return
	}
	c.Version = br.Version
	if !br.OK() {
		var why []string
		if br.Contract != nil {
			for _, ch := range br.Contract.Checks {
				if ch.Status != "PASS" {
					why = append(why, ch.ID+" "+ch.Title+": "+ch.Detail)
				}
			}
		}
		if br.Critical != nil {
			for _, m := range br.Critical.Missed {
				why = append(why, "critical test missed: "+m)
			}
			for _, m := range br.Critical.Unwanted {
				why = append(why, "critical test matched (no-match): "+m)
			}
		}
		c.stop("build", false, "%s is not green: %s", br.Version, strings.Join(why, "; "))
		return
	}
	c.step("build", "ok", "%s: contract PASS, %d files", br.Version, br.Files)
	pub := a.lastPublished(w)
	listsSHA := fileSHA(filepath.Join(w.Dir, "lists", "whitelist.json"))
	newPkg := filepath.Join(br.Dir, install.PackageName)
	var oldPkg string
	if pub != nil {
		oldPkg = a.packageOf(w, pub)
		if same, err := samePackage(oldPkg, newPkg); err == nil && same && listsSHA == c.ListsSHA {
			c.step("publish", "skip", "the rules are the same as published %s and the exceptions did not change", pub.Version)
			c.Outcome, c.Reason = "unchanged", "nothing new since "+pub.Version
			return
		}
	}
	// 5. обсяг зміни
	limit := w.Cfg.Auto.Limit()
	nw, err := packageRules(newPkg)
	if err != nil {
		c.fail("change", "%v", err)
		return
	}
	if oldPkg != "" {
		old, err := packageRules(oldPkg)
		if err != nil {
			c.fail("change", "published %s: %v", pub.Version, err)
			return
		}
		c.AddedNames, c.RemovedNames = diffNames(old, nw)
		c.Added, c.Removed = len(c.AddedNames), len(c.RemovedNames)
		c.AddedNames, c.RemovedNames = firstN(c.AddedNames, 100), firstN(c.RemovedNames, 100)
		if c.Added > limit || c.Removed > limit {
			c.stop("change", true, "%d rules added, %d removed since %s (limit %d per cycle)", c.Added, c.Removed, pub.Version, limit)
			return
		}
		c.step("change", "ok", "+%d / -%d rules since %s (limit %d)", c.Added, c.Removed, pub.Version, limit)
	} else {
		c.Added = len(nw)
		c.step("change", "ok", "first release: %d rules", len(nw))
	}
	// 6. чистий набір (не задано — крок пропускається, публікація йде далі)
	if cerr == errNoCleanSet {
		c.step("clean", "skip", "the clean set is not configured (settings): no false-positive check")
	} else if cerr != nil {
		c.stop("clean", true, "%v", cerr)
		return
	} else if regs, counts, err := a.cleanCompare(cleanDir, oldPkg, newPkg); err != nil {
		c.stop("clean", true, "%v", err)
		return
	} else if c.Regressions, c.Clean = regs, counts; len(regs) > 0 {
		c.stop("clean", true, "%d new HIGH / MEDIUM on clean files (%s)", len(regs), regSummary(regs))
		return
	} else {
		c.step("clean", "ok", "no new HIGH / MEDIUM on %d clean files", sumCounts(counts))
	}
	// 7. публікація
	if w.Cfg.FourEyes {
		c.stop("publish", true, "four eyes: a person publishes %s", br.Version)
		return
	}
	if why := a.needsHuman(w, br.Version); why != "" {
		c.stop("publish", true, "%s", why)
		return
	}
	a.publishAll(w, c, false)
	if c.Outcome == "" {
		c.ListsSHA = listsSHA
		c.Outcome, c.Reason = "published", br.Version+" -> "+strings.Join(c.Published, ", ")
	}
}

// Accept — людина приймає реліз, на якому цикл зупинився (новий HIGH / MEDIUM на чистому наборі, обсяг зміни,
// публічна ціль з даними організації, «чотири ока»): публікація в усі цілі від її імені.
func (a *App) Accept(w *workspace.WS, version, who string) (*Cycle, error) {
	c := a.LastCycle(w.Cfg.Name)
	if c == nil || !c.Pending || c.Version != version {
		return nil, fmt.Errorf("%s is not waiting for a decision", version)
	}
	c.By, c.Outcome, c.Reason, c.Pending, c.Published = who, "", "", false, nil
	c.step("accept", "ok", "%s accepted by %s", version, who)
	a.publishAll(w, c, true)
	if c.Outcome == "" {
		c.ListsSHA = fileSHA(filepath.Join(w.Dir, "lists", "whitelist.json"))
		c.Accepted = who
		c.Outcome, c.Reason = "published", version+" (accepted by "+who+") -> "+strings.Join(c.Published, ", ")
	}
	c.Finished = time.Now().UTC()
	cycleEvent(c, "accept", seclog.Medium, map[bool]string{true: "success", false: "failure"}[c.Outcome == "published"], c.Reason)
	a.saveCycle(c)
	a.DB.Audit(w.Cfg.Name, who, "cycle", "accept "+version+": "+c.Outcome)
	if c.Outcome != "published" {
		return c, fmt.Errorf("%s", c.Reason)
	}
	return c, nil
}

// needsHuman — публічна ціль з даними організації без рішення auto_ack.
func (a *App) needsHuman(w *workspace.WS, version string) string {
	rel, err := a.DB.Release(w.Cfg.Name, version)
	if err != nil {
		return err.Error()
	}
	for _, t := range w.Cfg.Targets {
		if !IsEditionsTarget(t) || t.AutoAck != "" {
			continue
		}
		if p, err := a.PlanEditions(w, rel, t.ID); err == nil && p.NeedsAck {
			return fmt.Sprintf("target %s is PUBLIC and gets organisation data (%s): a person publishes it, or set auto_ack for it", t.ID, strings.Join(sortedKeys(p.Sensitive), ", "))
		}
	}
	return ""
}

// publishAll — реліз c.Version у всі цілі правил; ack — людина підтвердила публічні цілі.
func (a *App) publishAll(w *workspace.WS, c *Cycle, ack bool) {
	for _, t := range w.Cfg.Targets {
		var err error
		switch {
		case IsEditionsTarget(t):
			_, err = a.PublishEditions(w, c.Version, t.ID, c.By, ack || t.AutoAck != "", nil)
		case t.Kind == "lists-folder" || t.Kind == "lists-branch":
			_, err = a.PublishListsAck(w, t.ID, c.By, ack || t.AutoAck != "", nil)
		default:
			_, err = a.Publish(w, c.Version, t.ID, c.By, nil)
		}
		if err != nil {
			c.fail("publish", "%s: %v", t.ID, err)
			return
		}
		c.Published = append(c.Published, t.ID)
		c.step("publish", "ok", "%s -> %s", c.Version, t.ID)
	}
	if len(c.Published) == 0 {
		c.stop("publish", false, "no targets to publish to (settings)")
	}
}

// updateSources — кожне git-джерело генератора закріплюється на останньому коміті своєї гілки за замовчуванням
// (zip-релізи — лише вручну: новий тег — нове рішення).
func (a *App) updateSources(w *workspace.WS, who string) ([]string, error) {
	cfg, _, err := w.Vendor()
	if err != nil || cfg == nil {
		return nil, err
	}
	var out []string
	vc := a.vendorCache()
	changed := false
	for i, s := range cfg.Sources {
		if s.IsRelease() {
			// zip-реліз: закріплене має бути в кеші (генератор бере лише завантажене); sha256 звіряє Fetch
			if _, err := vc.Fetch(s, ""); err != nil {
				return out, fmt.Errorf("%s: %w", s.Name, err)
			}
			// YARA-Forge: дзеркало Hive щодня забирає новий реліз з sha256 — закріпити найновіший
			if s.Name != "yara-forge" {
				continue
			}
			if _, _, err := a.ForgeCheck(who); err != nil {
				// GitHub API недоступний (403 — ліміт запитів без токена, мережа): лишається закріплений реліз
				out = append(out, fmt.Sprintf("yara-forge: %v, kept %s", err, strings.TrimPrefix(s.Pin, "release:")))
				continue
			}
			rels, _ := a.ForgeMirror().Releases()
			old := strings.TrimPrefix(s.Pin, "release:")
			if len(rels) == 0 || rels[0].Tag <= old || !strings.Contains(s.URL, "/"+old+"/") {
				continue
			}
			nu := strings.Replace(s.URL, "/"+old+"/", "/"+rels[0].Tag+"/", 1)
			sum := ""
			for _, as := range rels[0].Assets {
				if strings.HasSuffix(nu, "/"+as.Name) {
					sum = as.SHA256
				}
			}
			if sum == "" {
				continue // у дзеркалі немає саме цього файлу
			}
			// завантажити в кеш зараз (генератор бере лише завантажене) і звірити sha256 з дзеркалом
			ns := vendor.Source{Name: s.Name, URL: nu, Pin: "release:" + rels[0].Tag, SHA256: sum}
			got, err := vc.Fetch(ns, "")
			if err != nil {
				return out, fmt.Errorf("yara-forge %s: %w", rels[0].Tag, err)
			}
			if got != "" && got != sum {
				return out, fmt.Errorf("yara-forge %s: sha256 %s, the mirror has %s", rels[0].Tag, first(got, 12), first(sum, 12))
			}
			cfg.Sources[i].URL, cfg.Sources[i].Pin, cfg.Sources[i].SHA256 = nu, "release:"+rels[0].Tag, sum
			changed = true
			out = append(out, fmt.Sprintf("%s %s -> %s", s.Name, old, rels[0].Tag))
			a.DB.Audit(w.Cfg.Name, who, "vendor-pin", fmt.Sprintf("%s release %s -> %s (sha256 %s)", s.Name, old, rels[0].Tag, first(sum, 12)))
			continue
		}
		if _, err := vc.Fetch(s, ""); err != nil {
			return out, fmt.Errorf("%s: %w", s.Name, err)
		}
		r, err := vc.Repo(s)
		if err != nil {
			return out, err
		}
		if _, err := r.Run("fetch", "-q", "--tags", "origin", "+refs/heads/*:refs/heads/*"); err != nil {
			return out, fmt.Errorf("%s: %w", s.Name, err)
		}
		head, err := r.Resolve("HEAD")
		if err != nil || head == "" {
			return out, fmt.Errorf("%s: no default branch", s.Name)
		}
		if head == s.Pin {
			continue
		}
		if _, err := a.VendorPin(w, s.Name, head, who); err != nil {
			return out, fmt.Errorf("%s: %w", s.Name, err)
		}
		out = append(out, fmt.Sprintf("%s %s -> %s", s.Name, first(s.Pin, 8), first(head, 8)))
		if c2, _, err := w.Vendor(); err == nil && c2 != nil { // VendorPin зберіг конфігурацію — далі з неї
			for j := range c2.Sources {
				if c2.Sources[j].Name == s.Name {
					cfg.Sources[i] = c2.Sources[j]
				}
			}
		}
	}
	if changed {
		if err := w.SaveVendorConfig(cfg); err != nil {
			return out, err
		}
		if err := a.commit(w, "vendor: yara-forge release pinned by the cycle", who); err != nil {
			return out, err
		}
	}
	return out, nil
}

var errNoCleanSet = fmt.Errorf("the clean set is not configured (settings)")

// cleanSet — тека чистого набору (оновлена з репозиторію, якщо задано).
func (a *App) cleanSet(w *workspace.WS) (string, error) {
	ac := w.Cfg.Auto
	if ac.CleanRepo == "" {
		if ac.CleanSet == "" {
			return "", errNoCleanSet
		}
		return ac.CleanSet, nil
	}
	auth, err := a.auth(ac.CleanToken)
	if err != nil {
		return "", err
	}
	r, err := gitx.Mirror(ac.CleanRepo, filepath.Join(a.Data, "cache", "clean", w.Cfg.Name+".git"), auth)
	if err != nil {
		return "", fmt.Errorf("clean set repository: %w", err)
	}
	head, err := r.Resolve("HEAD")
	if err != nil || head == "" {
		return "", fmt.Errorf("clean set repository: no default branch")
	}
	dir := ac.CleanSet
	if dir == "" {
		dir = filepath.Join(a.Data, "cleanset", w.Cfg.Name)
	}
	stamp := filepath.Join(dir, ".hive-commit")
	if b, _ := os.ReadFile(stamp); strings.TrimSpace(string(b)) == head {
		return dir, nil
	}
	tmp := dir + ".new"
	os.RemoveAll(tmp)
	if err := r.Extract(head, tmp); err != nil {
		return "", err
	}
	os.WriteFile(filepath.Join(tmp, ".hive-commit"), []byte(head+"\n"), 0o644)
	os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// cleanCompare — набір новим і опублікованим пакетом (oldPkg "" — опублікованого немає).
func (a *App) cleanCompare(dir, oldPkg, newPkg string) ([]cleanscan.Regression, map[string]int, error) {
	tmp, err := os.MkdirTemp("", "hive-cycle-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(tmp)
	scan := func(pkg, name string) (*cleanscan.Result, error) {
		d := filepath.Join(tmp, name)
		if err := unzipTo(pkg, d); err != nil {
			return nil, err
		}
		return cleanscan.Scan(a.Tools, d, dir)
	}
	cur, err := scan(newPkg, "new")
	if err != nil {
		return nil, nil, err
	}
	var old *cleanscan.Result
	if oldPkg != "" {
		if old, err = scan(oldPkg, "old"); err != nil {
			return nil, nil, fmt.Errorf("published package: %w", err)
		}
	}
	return cleanscan.Compare(old, cur), cur.Counts(), nil
}

// lastPublished — найновіший опублікований реліз простору (nil — ще немає).
func (a *App) lastPublished(w *workspace.WS) *store.Release {
	rs, _ := a.DB.Releases(w.Cfg.Name)
	var best *store.Release
	for i := range rs {
		if rs[i].Status != "published" {
			continue
		}
		if best == nil || manifest.Compare(rs[i].Version, best.Version) > 0 {
			best = &rs[i]
		}
	}
	return best
}

// packageOf — DocScan-rules.zip релізу (тека збирання або сховище за .lock).
func (a *App) packageOf(w *workspace.WS, rel *store.Release) string {
	p := filepath.Join(rel.Dir, install.PackageName)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	b, err := os.ReadFile(filepath.Join(w.Dir, "releases", rel.Version+".lock"))
	if err != nil {
		return ""
	}
	var l Lock
	if yaml.Unmarshal(b, &l) != nil {
		return ""
	}
	bp, err := a.Blobs.Path(l.Assets[install.PackageName])
	if err != nil {
		return ""
	}
	return bp
}

// samePackage — ті самі файли (крім VERSION.txt).
func samePackage(a, b string) (bool, error) {
	if a == "" {
		return false, fmt.Errorf("no package")
	}
	fa, err := zipSums(a)
	if err != nil {
		return false, err
	}
	fb, err := zipSums(b)
	if err != nil {
		return false, err
	}
	delete(fa, "VERSION.txt")
	delete(fb, "VERSION.txt")
	if len(fa) != len(fb) {
		return false, nil
	}
	for k, v := range fa {
		if fb[k] != v {
			return false, nil
		}
	}
	return true, nil
}

func zipSums(p string) (map[string]string, error) {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		io.Copy(h, rc)
		rc.Close()
		out[f.Name] = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}

// packageRules — імена правил пакета (виявлення й політика; critical/ — окремо, з префіксом critical:).
func packageRules(p string) (map[string]bool, error) {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := map[string]bool{}
	for _, f := range zr.File {
		if !source.IsRulesFile(f.Name) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		pre := ""
		if strings.HasPrefix(f.Name, "critical/") {
			pre = "critical:"
		}
		for _, r := range yaraparse.RuleNames(string(b)) {
			out[pre+r.Name] = true
		}
	}
	return out, nil
}

func diffNames(old, cur map[string]bool) (added, removed []string) {
	for n := range cur {
		if !old[n] {
			added = append(added, n)
		}
	}
	for n := range old {
		if !cur[n] {
			removed = append(removed, n)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// unzipTo — пакет у теку (шляхи перевіряються).
func unzipTo(p, dst string) error {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if !manifest.SafePath(f.Name) {
			return fmt.Errorf("unsafe path %q in %s", f.Name, p)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		out := filepath.Join(dst, filepath.FromSlash(f.Name))
		os.MkdirAll(filepath.Dir(out), 0o755)
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func fileSHA(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return sha(b)
}

func regSummary(rs []cleanscan.Regression) string {
	var s []string
	for _, r := range firstRegs(rs, 3) {
		s = append(s, r.Path+" "+r.Now+" "+strings.Join(r.Reasons, ","))
	}
	if len(rs) > 3 {
		s = append(s, fmt.Sprintf("+%d more", len(rs)-3))
	}
	return strings.Join(s, "; ")
}

func firstRegs(rs []cleanscan.Regression, n int) []cleanscan.Regression {
	if len(rs) > n {
		return rs[:n]
	}
	return rs
}

func sumCounts(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
