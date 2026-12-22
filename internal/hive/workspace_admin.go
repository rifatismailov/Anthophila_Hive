package hive

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/dupes"
	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/publish"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraparse"
)

// ---------------------------------------------------------------- дублікати

// DupGroup — група дублікатів з рішеннями.
type DupGroup struct {
	dupes.Group
	Dropped map[string]string // origin|file|name -> причина
}

// Dupes — групи L0 / L1 / L4 у бібліотеці простору.
func (a *App) Dupes(w *workspace.WS) ([]DupGroup, error) {
	rs, err := a.DB.AllRules(w.Cfg.Name)
	if err != nil {
		return nil, err
	}
	var ms []dupes.Member
	var sims []dupes.SimMember
	for _, r := range rs {
		if r.Kind == "policy" || r.Kind == "dropped" {
			continue
		}
		m := dupes.Member{Origin: r.Origin, File: r.File, Name: r.Name, Kind: r.Kind, Private: r.Private, TextHash: r.TextHash, BodyHash: r.BodyHash}
		ms = append(ms, m)
		sims = append(sims, dupes.SimMember{Member: m, Strings: r.Strings, Cond: r.Cond})
	}
	dec, _ := w.Decisions()
	dropped := map[string]string{}
	for _, d := range dec {
		dropped[d.Source+"|"+d.File+"|"+d.Rule] = d.Reason
	}
	var out []DupGroup
	for _, g := range append(dupes.Groups(ms), dupes.Similar(sims)...) {
		dg := DupGroup{Group: g, Dropped: map[string]string{}}
		for _, m := range g.Members {
			if r, ok := dropped[m.Origin+"|"+m.File+"|"+m.Name]; ok {
				dg.Dropped[m.Origin+"|"+m.File+"|"+m.Name] = r
			}
		}
		out = append(out, dg)
	}
	return out, nil
}

// usedNames — назви правил, на які посилаються умови інших правил джерела (їх не можна відкидати).
func (a *App) usedNames(w *workspace.WS) (map[string]bool, error) {
	tmp, err := os.MkdirTemp("", "hive-used-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	wsTree, srcTree, _, err := a.snapshot(w, tmp)
	if err != nil {
		return nil, err
	}
	trees := []string{srcTree}
	if out, _, err := a.vendorTree(wsTree, srcTree); err != nil {
		return nil, err
	} else if out != "" {
		trees = append(trees, out) // вендорні правила генерує Hive
	}
	used := map[string]bool{}
	for _, tree := range trees {
		err = filepath.Walk(tree, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() || !yaraparse.IsRulesFile(p) {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, r := range yaraparse.Parse(string(b)).Rules {
				for _, x := range yaraparse.ConditionWords(r) {
					used[x] = true
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return used, nil
}

// KeepOne — у групі L0 / L1 лишити одне правило, решту правил джерела відкинути з причиною «duplicate of …».
// Повертає, скільки відкинуто і які лишилися (на них посилаються інші правила або це не правила джерел).
func (a *App) KeepOne(w *workspace.WS, level, key, keep, who string) (int, []string, error) {
	groups, err := a.Dupes(w)
	if err != nil {
		return 0, nil, err
	}
	for _, g := range groups {
		if g.Level == level && g.Key == key {
			n, skipped, err := a.dropDupes(w, []DupGroup{g}, func(m dupes.Member) bool { return m.Origin+"|"+m.File+"|"+m.Name == keep }, who, false)
			return n, skipped, err
		}
	}
	return 0, nil, fmt.Errorf("no duplicate group %s %s (reload)", level, key)
}

// DropDupesIn — для всіх груп L0 / L1: відкинути члени з файлів, шлях яких містить pattern, якщо в групі лишається
// хоч один член з іншого файлу (напр. копії YARA-Forge, коли те саме правило вже є в signature-base).
func (a *App) DropDupesIn(w *workspace.WS, pattern, who string) (int, []string, error) {
	return a.dropDupesIn(w, pattern, who, false)
}

// PlanDropDupesIn — що відкинула б DropDupesIn (нічого не змінює): кількість і перші рішення.
func (a *App) PlanDropDupesIn(w *workspace.WS, pattern string) (int, []string, error) {
	return a.dropDupesIn(w, pattern, "", true)
}

func (a *App) dropDupesIn(w *workspace.WS, pattern, who string, dry bool) (int, []string, error) {
	if strings.TrimSpace(pattern) == "" {
		return 0, nil, fmt.Errorf("give a file pattern")
	}
	groups, err := a.Dupes(w)
	if err != nil {
		return 0, nil, err
	}
	var sel []DupGroup
	for _, g := range groups {
		if g.Level != "L0" && g.Level != "L1" {
			continue // схожі й варіанти — лише рішенням по кожній групі
		}
		outside := false
		for _, m := range g.Members {
			if !strings.Contains(m.File, pattern) && g.Dropped[m.Origin+"|"+m.File+"|"+m.Name] == "" {
				outside = true
			}
		}
		if outside {
			sel = append(sel, g)
		}
	}
	return a.dropDupes(w, sel, func(m dupes.Member) bool { return !strings.Contains(m.File, pattern) }, who, dry)
}

// dropDupes — dry: нічого не змінювати, у другому значенні — заплановані рішення (до 50) і пропущені.
func (a *App) dropDupes(w *workspace.WS, groups []DupGroup, keep func(dupes.Member) bool, who string, dry bool) (int, []string, error) {
	var planned []string
	used, err := a.usedNames(w)
	if err != nil {
		return 0, nil, err
	}
	n := 0
	var skipped []string
	srcs, _ := w.Sources()
	isSource := map[string]bool{}
	for _, s := range srcs {
		isSource[s.ID] = true
	}
	for _, g := range groups {
		if g.Level == "L4" {
			return 0, nil, fmt.Errorf("an L4 group (same name, different rules) is resolved by renaming or editing, not by dropping")
		}
		var kept *dupes.Member
		for i, m := range g.Members {
			if keep(m) && g.Dropped[m.Origin+"|"+m.File+"|"+m.Name] == "" {
				kept = &g.Members[i]
				break
			}
		}
		if kept == nil {
			continue
		}
		for _, m := range g.Members {
			id := m.Origin + "|" + m.File + "|" + m.Name
			if keep(m) || g.Dropped[id] != "" {
				continue
			}
			switch {
			case !isSource[m.Origin]:
				skipped = append(skipped, m.File+":"+m.Name+" (not a source rule)")
				continue
			case used[m.Name] && m.Name != kept.Name:
				skipped = append(skipped, m.File+":"+m.Name+" (other rules use it)")
				continue
			}
			what := "duplicate of"
			switch g.Level {
			case "L2":
				what = "similar to"
			case "L3":
				what = "variant of"
			}
			d := workspace.Decision{Source: m.Origin, File: m.File, Rule: m.Name, Status: "drop", By: who,
				Reason: fmt.Sprintf("%s %s:%s (%s)", what, kept.File, kept.Name, g.Level)}
			n++
			if dry {
				if len(planned) < 50 {
					planned = append(planned, fmt.Sprintf("drop %s:%s — %s", m.File, m.Name, d.Reason))
				}
				continue
			}
			if err := w.SetDecision(d); err != nil {
				return n, skipped, err
			}
		}
	}
	if dry {
		sort.Strings(skipped)
		return n, append(planned, skipped...), nil
	}
	if n > 0 {
		if err := a.commit(w, fmt.Sprintf("drop %d duplicate rules", n), who); err != nil {
			return n, skipped, err
		}
		a.DB.Audit(w.Cfg.Name, who, "dupes", fmt.Sprintf("dropped %d duplicates", n))
	}
	sort.Strings(skipped)
	return n, skipped, nil
}

// ---------------------------------------------------------------- керування простором

// DeleteTarget — прибрати ціль публікації.
func (a *App) DeleteTarget(w *workspace.WS, id, who string) error {
	var out []workspace.Target
	found := false
	for _, t := range w.Cfg.Targets {
		if t.ID == id {
			found = true
			continue
		}
		out = append(out, t)
	}
	if !found {
		return fmt.Errorf("no target %q", id)
	}
	w.Cfg.Targets = out
	if err := w.SaveConfig(); err != nil {
		return err
	}
	a.DB.Audit(w.Cfg.Name, who, "target", "remove "+id)
	return a.commit(w, "remove target "+id, who)
}

// SaveTarget — додати / замінити ціль.
func (a *App) SaveTarget(w *workspace.WS, t workspace.Target, who string) error {
	if !workspace.ValidID(t.ID) {
		return fmt.Errorf("target id %q", t.ID)
	}
	switch t.Kind {
	case "folder", "lists-folder", "editions-folder":
		if t.Path == "" {
			return fmt.Errorf("target %s: a folder / UNC path is needed", t.ID)
		}
	case "mirror-branch", "lists-branch", "editions-branch":
		if t.Repo == "" || t.Branch == "" {
			return fmt.Errorf("target %s: repo and branch are needed", t.ID)
		}
	case "release":
		if _, err := publish.NewForge(t, ""); err != nil {
			return err
		}
		if t.CommitTree && (t.Repo == "" || t.Branch == "") {
			return fmt.Errorf("target %s: commit_tree needs repo and branch", t.ID)
		}
	default:
		return fmt.Errorf("target kind %q: folder | mirror-branch | release | lists-folder | lists-branch | editions-folder | editions-branch", t.Kind)
	}
	if IsEditionsTarget(t) {
		if _, err := w.Cfg.TargetEditions(t); err != nil {
			return err
		}
	} else if len(t.Editions) > 0 {
		t.Editions = nil
	}
	var out []workspace.Target
	for _, x := range w.Cfg.Targets {
		if x.ID != t.ID {
			out = append(out, x)
		}
	}
	w.Cfg.Targets = append(out, t)
	if err := w.SaveConfig(); err != nil {
		return err
	}
	a.DB.Audit(w.Cfg.Name, who, "target", t.ID+" "+t.Kind)
	return a.commit(w, "target "+t.ID+" ("+t.Kind+")", who)
}

// SetFloor — версія, що вже стоїть на ПК (перша власна має бути більшою).
func (a *App) SetFloor(w *workspace.WS, floor, who string) error {
	if floor != "" && !manifest.ValidVersion(floor) {
		return fmt.Errorf("%q is not vX.Y.Z", floor)
	}
	w.Cfg.VersionFloor = floor
	if err := w.SaveConfig(); err != nil {
		return err
	}
	a.DB.Audit(w.Cfg.Name, who, "settings", "version floor "+floor)
	return a.commit(w, "version floor "+floor, who)
}

// Resolved — у групі L0 / L1 лишилося не більше одного невідкинутого правила.
func (g DupGroup) Resolved() bool {
	if g.Level == "L4" {
		return false
	}
	return len(g.Members)-len(g.Dropped) <= 1
}

var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// SetAuto — налаштування щоденного циклу (Налаштування → Автоматика).
func (a *App) SetAuto(w *workspace.WS, c workspace.AutoConfig, who string) error {
	if c.Schedule != "" && !hhmmRe.MatchString(c.Schedule) {
		return fmt.Errorf("schedule %q: HH:MM (server time)", c.Schedule)
	}
	if c.MaxRuleChange < 0 {
		return fmt.Errorf("rule change limit must be 0 (default %d) or more", workspace.DefaultMaxRuleChange)
	}
	if c.CleanSet != "" && !filepath.IsAbs(c.CleanSet) {
		return fmt.Errorf("clean set %q: an absolute folder on the server", c.CleanSet)
	}
	if c.CleanRepo != "" {
		if c.CleanSet == "" {
			return fmt.Errorf("the clean set repository needs a folder to update (clean set)")
		}
		if err := gitx.CheckURL(c.CleanRepo); err != nil {
			return err
		}
	}
	if c.CleanToken != "" {
		if _, err := secrets.Parse(c.CleanToken); err != nil {
			return err
		}
	}
	w.Cfg.Auto = c
	if err := w.SaveConfig(); err != nil {
		return err
	}
	d := fmt.Sprintf("auto enabled=%v at %s limit %d clean %q", c.Enabled, c.At(), c.Limit(), c.CleanSet)
	a.DB.Audit(w.Cfg.Name, who, "settings", d)
	seclog.Log(seclog.Event{Event: "settings.auto", Severity: seclog.Medium, Outcome: "success", User: who, Detail: w.Cfg.Name + ": " + d})
	return a.commit(w, "auto: "+d, who)
}

// SetAutoAck — дозволити (on) чи заборонити щоденному циклу публікувати в ПУБЛІЧНУ ціль редакцій дані організації.
func (a *App) SetAutoAck(w *workspace.WS, id string, on bool, who string) error {
	t, err := w.Target(id)
	if err != nil {
		return err
	}
	if !IsEditionsTarget(*t) {
		return fmt.Errorf("target %s: auto_ack is for editions targets", id)
	}
	for i := range w.Cfg.Targets {
		if w.Cfg.Targets[i].ID == id {
			w.Cfg.Targets[i].AutoAck = ""
			if on {
				w.Cfg.Targets[i].AutoAck = who + " " + time.Now().UTC().Format("2006-01-02")
			}
		}
	}
	if err := w.SaveConfig(); err != nil {
		return err
	}
	d := fmt.Sprintf("target %s auto_ack=%v", id, on)
	a.DB.Audit(w.Cfg.Name, who, "settings", d)
	seclog.Log(seclog.Event{Event: "settings.auto_ack", Severity: seclog.High, Outcome: "success", User: who, Detail: w.Cfg.Name + ": " + d})
	return a.commit(w, d, who)
}
