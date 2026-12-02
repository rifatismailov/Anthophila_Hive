package hive

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/feeds"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
	"github.com/rifatismailov/Anthophila_Hive/internal/publish"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"gopkg.in/yaml.v3"
)

// Стрічки відомого ШПЗ → щоденний чорний список DocScan.
//
// Запуск: джерела (з лімітами abuse.ch: повторний запуск раніше за годину бере вже завантажене) → накопичення в
// базі → вікно → відомо чисті (CIRCL) → винятки організації → збирання (записи організації як є) → запобіжники
// (порожній; записів стрічок менше min_ratio% попередньої версії; обов'язкове джерело впало) → підпис ключем
// списків → docscan-updater -CheckList (той самий код, що на ПК) → публікація лише списків у цілі → знімок записів
// стрічок (його ж бере реліз правил, щоб не затерти записи стрічок списком лише організації).
//
// Публікація списків стрічок — автоматична (рішення організації, PLAN.md §14); правила й релізи — як і раніше,
// лише явною дією людини.

// FeedSourceLog — джерело в журналі запуску.
type FeedSourceLog struct {
	ID         string `json:"id"`
	Required   bool   `json:"required"`
	Downloaded string `json:"downloaded,omitempty"` // час вивантаження файлу, з якого взято
	Reused     bool   `json:"reused,omitempty"`     // ліміт джерела: взято вже завантажене
	Read       int    `json:"read"`                 // хешів у вивантаженні
	Other      int    `json:"other,omitempty"`      // ThreatFox: IOC не-sha256 (окремо, не публікуються)
	Error      string `json:"error,omitempty"`
}

// FeedTargetLog — ціль у журналі запуску.
type FeedTargetLog struct {
	ID, Kind, Location, Commit string
	Editions                   []string `json:",omitempty"`
	Skipped                    string   `json:",omitempty"`
	Error                      string   `json:",omitempty"`
}

// FeedLog — журнал запуску (записується в базу як JSON).
type FeedLog struct {
	Sources   []FeedSourceLog   `json:"sources"`
	Window    string            `json:"window"`
	Samples   int               `json:"samples"`
	Known     map[string]int    `json:"known,omitempty"` // checked / good / cached / unchecked
	Own       int               `json:"own"`
	Taken     map[string]int    `json:"taken"`
	Dropped   map[string]int    `json:"dropped"`
	Feed      int               `json:"feed"`
	Previous  int               `json:"previous"`
	Bytes     int               `json:"bytes"`
	Limit     int64             `json:"limit"`
	Serial    map[string]int64  `json:"serial,omitempty"`
	CheckList map[string]string `json:"checklist,omitempty"`
	Targets   []FeedTargetLog   `json:"targets,omitempty"`
	Forge     string            `json:"forge,omitempty"`
	Notes     []string          `json:"notes,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// FeedSnapshot — останні опубліковані записи стрічок (data/feeds/<ws>/feed.json).
type FeedSnapshot struct {
	At      string           `json:"at"`
	Serial  int64            `json:"serial"`
	Entries []orglists.Entry `json:"entries"`
	Status  *FeedStatus      `json:"status,omitempty"`
	OwnSHA  string           `json:"own_sha,omitempty"` // записи організації (білий + чорний), уже опубліковані
	// OwnWhite / OwnBlack — білий список і власні записи чорного в тому вигляді, в якому їх востаннє опублікувала
	// ЛЮДИНА (Списки → Опублікувати, реліз): щоденний запуск стрічок публікує лише їх — правка робочої копії не йде
	// на ПК без публікатора
	OwnWhite *orglists.List `json:"own_white,omitempty"`
	OwnBlack *orglists.List `json:"own_black,omitempty"`
}

// FeedStatus — status.json для людей поруч зі списками.
type FeedStatus struct {
	Workspace string                      `json:"workspace"`
	Generated string                      `json:"generated"`
	Serial    map[string]int64            `json:"serial"`
	Entries   map[string]int              `json:"entries"`
	Sources   map[string]FeedStatusSource `json:"sources"`
	Files     map[string]FeedStatusFile   `json:"files"`
	Note      string                      `json:"note"`
}

// FeedStatusSource — джерело в status.json.
type FeedStatusSource struct {
	Downloaded string `json:"downloaded,omitempty"`
	OK         bool   `json:"ok"`
}

// FeedStatusFile — файл у status.json.
type FeedStatusFile struct {
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

func (a *App) feedDir(ws string) string { return filepath.Join(a.Data, "feeds", ws) }

func (a *App) feedCache() string { return filepath.Join(a.Data, "feeds", "cache") }

// FeedEndpoints — адреси джерел (тести підставляють свій сервер).
func (a *App) feedEndpoints() feeds.Endpoints {
	if a.FeedEndpoints != nil {
		return *a.FeedEndpoints
	}
	return feeds.DefaultEndpoints
}

func (a *App) httpClient(timeout time.Duration) *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return &http.Client{Timeout: timeout}
}

// LoadFeedSnapshot — знімок записів стрічок (nil — стрічки ще не публікувались).
func (a *App) LoadFeedSnapshot(ws string) (*FeedSnapshot, error) {
	b, err := os.ReadFile(filepath.Join(a.feedDir(ws), "feed.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s FeedSnapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("feeds snapshot: %w", err)
	}
	return &s, nil
}

func (a *App) saveFeedSnapshot(ws string, s *FeedSnapshot) error {
	if err := os.MkdirAll(a.feedDir(ws), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(a.feedDir(ws), "feed.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.feedDir(ws), "feed.json"))
}

// FeedExceptions — винятки організації (feeds.exceptions): sha256 -> причина.
func FeedExceptions(w *workspace.WS) (map[string]string, error) {
	out := map[string]string{}
	if w.Cfg.Feeds != nil {
		for h, why := range w.Cfg.Feeds.Exceptions {
			out[strings.ToLower(h)] = why
		}
	}
	return out, nil
}

// effectiveBlack — чорний список для підпису: записи організації + записи стрічок з останнього знімка (без хешів,
// що вже є в організації або в білому списку; найстаріші відкидаються, якщо не влазить у межу).
func (a *App) effectiveBlack(w *workspace.WS, white, own *orglists.List) (*orglists.List, error) {
	snap, err := a.LoadFeedSnapshot(w.Cfg.Name)
	if err != nil || snap == nil || len(snap.Entries) == 0 {
		return own, err
	}
	var samples []feeds.Sample
	for _, e := range snap.Entries {
		t, _ := time.Parse("2006-01-02", e.Added)
		samples = append(samples, feeds.Sample{SHA256: e.SHA256, Source: e.By, FirstSeen: t, Family: e.Comment})
	}
	// винятки (нова хибна тривога) і «відомо чисті» — одразу, не чекаючи наступного запуску стрічок
	ex, _ := FeedExceptions(w)
	shas := make([]string, 0, len(samples))
	for _, s := range samples {
		shas = append(shas, s.SHA256)
	}
	known, _ := a.DB.KnownVerdicts(shas)
	l, _, err := feeds.Build(own, white, samples, feeds.Options{MaxBytes: lists.Limit(w.Cfg.ListsMaxBytes()), Exceptions: ex, KnownGood: known})
	if err != nil {
		return nil, err
	}
	// коментарі — як у знімку (Build склав би їх заново з «родини»)
	byHash := map[string]string{}
	for _, e := range snap.Entries {
		byHash[e.SHA256] = e.Comment
	}
	for i := len(own.Entries); i < len(l.Entries); i++ {
		l.Entries[i].Comment = byHash[l.Entries[i].SHA256]
	}
	return l, nil
}

// feedRoot — status.json для кореня цілі (nil — стрічок немає).
func (a *App) feedRoot(w *workspace.WS, signed []*lists.Signed) map[string][]byte {
	snap, _ := a.LoadFeedSnapshot(w.Cfg.Name)
	if snap == nil || snap.Status == nil {
		return nil
	}
	st := *snap.Status
	st.Serial, st.Files = map[string]int64{}, map[string]FeedStatusFile{}
	for _, s := range signed {
		if s == nil {
			continue
		}
		st.Serial[s.Kind] = s.Serial
		st.Files[s.File] = FeedStatusFile{SHA256: sha(s.Data), Bytes: len(s.Data)}
	}
	st.Generated = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.MarshalIndent(st, "", "  ")
	return map[string][]byte{"status.json": append(b, '\n')}
}

// get — секрет (hive:…, дозволений розкладу, — без пароля сховища).
func (a *App) get(ref string) ([]byte, error) { return secrets.Get(ref, a.Unlock) }

// ---------------------------------------------------------------- секрети запуску

// feedRefs — секрети, потрібні запуску стрічок простору.
func feedRefs(w *workspace.WS) []string {
	refs := []string{w.Cfg.ListsKey.Secret}
	if w.Cfg.Feeds != nil {
		refs = append(refs, w.Cfg.Feeds.AuthKey)
	}
	for _, t := range feedTargets(w) {
		refs = append(refs, t.Token, t.PCsToken)
	}
	return refs
}

// FeedSecret — секрет, потрібний щоденному запуску, і чи він йому доступний.
type FeedSecret struct {
	Ref     string
	For     string // для чого
	Missing bool   // hive:… немає в сховищі
	Allowed bool   // hive:… дозволено розкладу (env / keychain — завжди true)
}

// FeedSecrets — секрети запуску стрічок і стан кожного (щоденний запуск — без пароля сховища).
func (a *App) FeedSecrets(w *workspace.WS) []FeedSecret {
	var out []FeedSecret
	seen := map[string]bool{}
	add := func(ref, what string) {
		if ref == "" || seen[ref] {
			return
		}
		seen[ref] = true
		fs := FeedSecret{Ref: ref, For: what, Allowed: true}
		if r, err := secrets.Parse(ref); err == nil && r.Kind == "hive" {
			fs.Allowed, fs.Missing = false, true
			for _, e := range a.Keys.List() {
				if e.Name == r.Name {
					fs.Missing, fs.Allowed = false, e.Auto
				}
			}
		}
		out = append(out, fs)
	}
	if w.Cfg.Feeds != nil {
		add(w.Cfg.Feeds.AuthKey, "abuse.ch")
	}
	add(w.Cfg.ListsKey.Secret, "підпис списків")
	for _, t := range feedTargets(w) {
		add(t.Token, "запис у "+t.ID)
		add(t.PCsToken, "читання "+t.ID)
	}
	return out
}

// ---------------------------------------------------------------- запуск

// feedTargets — цілі, куди йде список зі стрічок: задані в feeds.targets або всі цілі редакцій і списків.
func feedTargets(w *workspace.WS) []workspace.Target {
	var out []workspace.Target
	for _, t := range w.Cfg.Targets {
		if !IsEditionsTarget(t) && t.Kind != "lists-folder" && t.Kind != "lists-branch" {
			continue
		}
		if f := w.Cfg.Feeds; f != nil && len(f.Targets) > 0 {
			ok := false
			for _, id := range f.Targets {
				ok = ok || id == t.ID
			}
			if !ok {
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

// FeedOptions — запуск.
type FeedOptions struct {
	Trigger string // manual | schedule
	DryRun  bool   // зібрати й перевірити, не публікувати
	Say     func(string, ...any)
}

// FeedRun — запуск стрічок простору. Помилка — список не опубліковано (стара версія лишається).
func (a *App) FeedRun(w *workspace.WS, who string, o FeedOptions) (*FeedLog, int64, error) {
	say := o.Say
	if say == nil {
		say = func(string, ...any) {}
	}
	if o.Trigger == "" {
		o.Trigger = "manual"
	}
	started := time.Now()
	lg := &FeedLog{Taken: map[string]int{}, Dropped: map[string]int{}}
	var serial int64
	result := "ok"
	err := a.feedRun(w, o, lg, &serial, say)
	switch {
	case err != nil:
		lg.Error = err.Error()
		result = "error: " + err.Error()
	case o.DryRun:
		result = "dry-run"
	}
	raw, _ := json.Marshal(lg)
	id, _ := a.DB.AddFeedRun(store.FeedRun{WS: w.Cfg.Name, Started: started, Finished: time.Now(), By: who, Trigger: o.Trigger,
		Result: result, Serial: serial, Log: raw})
	a.DB.Audit(w.Cfg.Name, who, "feeds", fmt.Sprintf("run #%d (%s): %s", id, o.Trigger, result))
	if err != nil {
		a.notifyFeedError(w, id, err)
	}
	return lg, id, err
}

func (a *App) feedRun(w *workspace.WS, o FeedOptions, lg *FeedLog, serial *int64, say func(string, ...any)) error {
	cfg := w.Cfg.Feeds
	if cfg == nil {
		return fmt.Errorf("feeds are not configured for %s (Стрічки)", w.Cfg.Name)
	}
	if err := cfg.Check(); err != nil {
		return err
	}
	now := time.Now().UTC()
	since := now.AddDate(0, 0, -cfg.DaysOr())
	lg.Window = fmt.Sprintf("%d days (since %s), max %d", cfg.DaysOr(), since.Format("2006-01-02"), cfg.MaxOr())
	lg.Limit = lists.Limit(w.Cfg.ListsMaxBytes())

	// 1. джерела
	var key []byte
	if cfg.AuthKey != "" {
		var err error
		if key, err = a.get(cfg.AuthKey); err != nil {
			return fmt.Errorf("abuse.ch Auth-Key: %w", err)
		}
		defer secrets.Wipe(key)
	}
	f := &feeds.Fetcher{Client: a.HTTP, Endpoints: a.feedEndpoints(), AuthKey: string(key), UserAgent: "Anthophila_Hive/" + Version}
	var enabled []string
	var failed []string
	for _, src := range cfg.SourceList() {
		if src.Off {
			continue
		}
		enabled = append(enabled, src.ID)
		sl := FeedSourceLog{ID: src.ID, Required: src.Required}
		if err := a.feedSource(f, src.ID, since, &sl, say); err != nil {
			sl.Error = err.Error()
			if src.Required {
				failed = append(failed, src.ID)
			}
			say("%s: %v", src.ID, err)
		}
		lg.Sources = append(lg.Sources, sl)
	}
	if len(failed) > 0 {
		return fmt.Errorf("required source(s) failed: %s - the list is not published, the previous version stays (the organisation's entries go out with Списки → Опублікувати)", strings.Join(failed, ", "))
	}
	if n, _ := a.DB.PruneFeedSamples(since); n > 0 {
		lg.Notes = append(lg.Notes, fmt.Sprintf("%d hash(es) older than the window removed from the store", n))
	}

	// 2. накопичене у вікні
	stored, err := a.DB.FeedSamples(since, enabled)
	if err != nil {
		return err
	}
	samples := make([]feeds.Sample, 0, len(stored))
	for _, x := range stored {
		samples = append(samples, feeds.Sample{SHA256: x.SHA256, SHA1: x.SHA1, MD5: x.MD5, Type: x.Type, Family: x.Family,
			Ref: x.Ref, FirstSeen: x.FirstSeen, Source: x.Source})
	}
	lg.Samples = len(samples)
	say("%d hash(es) in the window", len(samples))

	// 3. відомо чисті
	var known map[string]bool
	if cfg.KnownGood {
		if known, err = a.feedKnownGood(samples, cfg, lg, say); err != nil {
			return fmt.Errorf("known-good check (CIRCL hashlookup): %w - not published (known-good files could get blocked)", err)
		}
	}

	// 4. збирання
	ex, err := FeedExceptions(w)
	if err != nil {
		return err
	}
	prevSnap, err := a.LoadFeedSnapshot(w.Cfg.Name)
	if err != nil {
		return err
	}
	if prevSnap == nil || prevSnap.OwnWhite == nil || prevSnap.OwnBlack == nil {
		return fmt.Errorf("the organisation's lists were not published by a person yet - publish them once (Списки → Опублікувати); " +
			"the daily run republishes only what a person published, with fresh feed entries")
	}
	white, own := prevSnap.OwnWhite, prevSnap.OwnBlack
	l, st, err := feeds.Build(own, white, samples, feeds.Options{Types: cfg.TypeList(), Since: since, Max: cfg.MaxOr(),
		MaxBytes: lg.Limit, Exceptions: ex, KnownGood: known, RequireChecked: cfg.KnownGood, Description: "Чорний список організації"})
	if err != nil {
		return err
	}
	lg.Own, lg.Taken, lg.Dropped, lg.Feed, lg.Bytes = st.Own, st.Taken, st.Dropped, st.Total(), st.Bytes
	say("list: %d own entries, %d from feeds %v; not taken: %v", st.Own, st.Total(), st.Taken, st.Dropped)
	if st.Dropped["size"] > 0 {
		lg.Notes = append(lg.Notes, fmt.Sprintf("%d hash(es) did not fit into %d bytes (the PCs' limit; lists_max_bytes when DocScan takes more)", st.Dropped["size"], lg.Limit))
	}

	// 5. запобіжники
	prev, err := a.LoadFeedSnapshot(w.Cfg.Name)
	if err != nil {
		return err
	}
	if prev != nil {
		lg.Previous = len(prev.Entries)
	}
	if len(l.Entries) == 0 || st.Total() == 0 {
		return fmt.Errorf("the list from the feeds is empty - not published")
	}
	if lg.Previous > 0 && st.Total()*100 < lg.Previous*cfg.MinRatioOr() {
		return fmt.Errorf("%d feed entries is less than %d%% of the previous %d - not published (a feed broken?)", st.Total(), cfg.MinRatioOr(), lg.Previous)
	}

	// 6. підпис: serial більший за все, що на цілях і в попередньому знімку
	targets := feedTargets(w)
	if len(targets) == 0 && !o.DryRun {
		return fmt.Errorf("no target for the lists: add an editions / lists target (Огляд -> PUBLISH TARGETS)")
	}
	cur := map[string]map[string]publish.EditionState{}
	curLists := map[string]map[string]int64{}
	floor := map[string]int64{}
	if prev != nil {
		floor["black"] = prev.Serial
	}
	envs := map[string]publish.Env{}
	for _, t := range targets {
		e, err := a.env(w, t, say)
		if err != nil {
			return fmt.Errorf("target %s: %w", t.ID, err)
		}
		envs[t.ID] = e
		if IsEditionsTarget(t) {
			c, err := publish.CurrentEditions(t, e)
			if err != nil {
				return fmt.Errorf("target %s: %w", t.ID, err)
			}
			cur[t.ID] = c
			for _, s := range c {
				for k, v := range s.Serials {
					if v > floor[k] {
						floor[k] = v
					}
				}
			}
		} else {
			c, err := publish.CurrentSerials(t, e)
			if err != nil {
				return fmt.Errorf("target %s: %w", t.ID, err)
			}
			curLists[t.ID] = c
			for k, v := range c {
				if v > floor[k] {
					floor[k] = v
				}
			}
		}
	}
	seed, err := a.seed(w.Cfg.ListsKey, "lists")
	if err != nil {
		return err
	}
	signedBlack, err := lists.SignMax(l, "black", seed, w.Cfg.ListsKey.Public, floor["black"], now, lg.Limit)
	if err != nil {
		return err
	}
	signedWhite, err := lists.SignMax(white, "white", seed, w.Cfg.ListsKey.Public, floor["white"], now, lg.Limit)
	if err != nil {
		return err
	}
	*serial = signedBlack.Serial
	lg.Serial = map[string]int64{"black": signedBlack.Serial, "white": signedWhite.Serial}
	for _, s := range []*lists.Signed{signedBlack, signedWhite} {
		if _, _, err := lists.VerifySignedMax(s.Data, s.Sig, s.Kind, []string{w.Cfg.ListsKey.Public}, floor[s.Kind], lg.Limit); err != nil {
			return fmt.Errorf("%s: self-check: %w", s.File, err)
		}
	}

	// 7. docscan-updater -CheckList — той самий код, що на ПК
	lg.CheckList = map[string]string{}
	tmp, err := os.MkdirTemp("", "hive-feeds-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, s := range []*lists.Signed{signedBlack, signedWhite} {
		p := filepath.Join(tmp, s.File)
		if err := os.WriteFile(p, s.Data, 0o600); err != nil {
			return err
		}
		out, err := a.checkList(s.Kind, p)
		lg.CheckList[s.Kind] = out
		if err != nil {
			return fmt.Errorf("docscan-updater -CheckList %s: %v - not published", s.Kind, err)
		}
	}
	say("docscan-updater -CheckList: black %s; white %s", lg.CheckList["black"], lg.CheckList["white"])

	// status.json
	status := &FeedStatus{Workspace: w.Cfg.Name, Generated: now.Format(time.RFC3339), Sources: map[string]FeedStatusSource{},
		Entries: map[string]int{"own": st.Own, "white": len(white.Entries)},
		Note:    "Чорний список DocScan зі стрічок відомого ШПЗ (abuse.ch) + записи організації. Підпис: ed25519, ключ списків організації."}
	for k, v := range st.Taken {
		status.Entries[k] = v
	}
	for _, s := range lg.Sources {
		status.Sources[s.ID] = FeedStatusSource{Downloaded: s.Downloaded, OK: s.Error == ""}
	}
	feedEntries := l.Entries[st.Own:]
	snap := &FeedSnapshot{At: now.Format(time.RFC3339), Serial: signedBlack.Serial, Entries: feedEntries, Status: status,
		OwnSHA: prevSnap.OwnSHA, OwnWhite: prevSnap.OwnWhite, OwnBlack: prevSnap.OwnBlack}
	if o.DryRun {
		lg.Notes = append(lg.Notes, "dry run: signed and checked, not published")
		return nil
	}

	// 8. публікація лише списків
	signed := []*lists.Signed{signedWhite, signedBlack}
	st0 := *status
	st0.Serial = map[string]int64{"black": signedBlack.Serial, "white": signedWhite.Serial}
	st0.Files = map[string]FeedStatusFile{}
	for _, s := range signed {
		st0.Files[s.File] = FeedStatusFile{SHA256: sha(s.Data), Bytes: len(s.Data)}
	}
	sb, _ := json.MarshalIndent(st0, "", "  ")
	root := map[string][]byte{"status.json": append(sb, '\n')}
	var bad []string
	for _, t := range targets {
		tl := FeedTargetLog{ID: t.ID, Kind: t.Kind}
		res, err := a.publishFeedLists(w, t, envs[t.ID], cur[t.ID], signedWhite, signedBlack, root, &tl)
		if res != nil {
			tl.Location, tl.Commit = res.Location, res.Commit
		}
		status := "ok"
		if err != nil {
			tl.Error = err.Error()
			status = err.Error()
			bad = append(bad, t.ID)
		}
		lg.Targets = append(lg.Targets, tl)
		for _, s := range signed {
			a.DB.AddPublication(store.Publication{WS: w.Cfg.Name, What: s.Kind + "list", Version: fmt.Sprint(s.Serial), Target: t.ID,
				At: time.Now(), By: "feeds", Location: tl.Location, Result: status})
		}
		say("%s: %s", t.ID, status)
	}
	if len(bad) == len(targets) {
		return fmt.Errorf("publishing failed on every target (%s)", strings.Join(bad, ", "))
	}
	if err := a.saveFeedSnapshot(w.Cfg.Name, snap); err != nil {
		return err
	}
	if len(bad) > 0 {
		return fmt.Errorf("published, but not to %s", strings.Join(bad, ", "))
	}
	return nil
}

// publishFeedLists — списки в одну ціль: редакції — лише теки з білим / чорним списком; цілі списків — обидва.
func (a *App) publishFeedLists(w *workspace.WS, t workspace.Target, e publish.Env, cur map[string]publish.EditionState,
	white, black *lists.Signed, root map[string][]byte, tl *FeedTargetLog) (*publish.Result, error) {
	if !IsEditionsTarget(t) {
		return publish.Lists(w.Cfg, t, []*lists.Signed{white, black}, []string{w.Cfg.ListsKey.Public}, e)
	}
	up := publish.ListsUpdate{Workspace: w.Cfg.Name, ListsKey: w.Cfg.ListsKey.Public, MaxBytes: w.Cfg.ListsMaxBytes(), Root: root,
		PublicAck: t.ListsPublic != "",
		Message: fmt.Sprintf("DocScan lists: black serial %d (%d entries), white serial %d (Anthophila_Hive feeds, %s)",
			black.Serial, black.Entries, white.Serial, w.Cfg.Name)}
	eds, err := w.Cfg.TargetEditions(t)
	if err != nil {
		return nil, err
	}
	var skipped []string
	for _, ed := range eds {
		if !ed.White && !ed.Black {
			continue
		}
		if _, there := cur[ed.ID]; !there && ed.Rules {
			skipped = append(skipped, ed.ID)
			continue
		}
		el := publish.EditionLists{ID: ed.ID}
		if ed.White {
			el.Lists = append(el.Lists, white)
		}
		if ed.Black {
			el.Lists = append(el.Lists, black)
		}
		up.Editions = append(up.Editions, el)
		tl.Editions = append(tl.Editions, ed.ID)
	}
	if len(skipped) > 0 {
		tl.Skipped = "not yet there (publish a rules release first): " + strings.Join(skipped, ", ")
		if e.Say != nil {
			e.Say("editions not yet on %s (publish a rules release first): %s", t.ID, strings.Join(skipped, ", "))
		}
	}
	return publish.EditionsLists(w.Cfg, t, up, cur, e)
}

// feedSource — завантажити (з лімітом частоти) і накопичити одне джерело.
func (a *App) feedSource(f *feeds.Fetcher, id string, since time.Time, sl *FeedSourceLog, say func(string, ...any)) error {
	ext := ".csv.zip"
	if id == "urlhaus" {
		ext = ".json"
	}
	p := filepath.Join(a.feedCache(), id+ext)
	fi, err := os.Stat(p)
	if err == nil && time.Since(fi.ModTime()) < feeds.MinInterval[id] {
		sl.Reused = true
		say("%s: downloaded %s ago - taken as is (abuse.ch limit)", id, time.Since(fi.ModTime()).Round(time.Second))
	} else {
		say("%s: downloading", id)
		if err := f.Download(id, p); err != nil {
			return err
		}
		fi, err = os.Stat(p)
		if err != nil {
			return err
		}
	}
	sl.Downloaded = fi.ModTime().UTC().Format(time.RFC3339)
	var batch []store.FeedSample
	put := func(s feeds.Sample) error {
		sl.Read++
		if sl.Read%200000 == 0 {
			say("%s: %d hash(es) read…", id, sl.Read)
		}
		if !s.FirstSeen.IsZero() && s.FirstSeen.Before(since) {
			return nil
		}
		if s.FirstSeen.IsZero() {
			s.FirstSeen = fi.ModTime().UTC()
		}
		batch = append(batch, store.FeedSample{SHA256: s.SHA256, Source: s.Source, SHA1: s.SHA1, MD5: s.MD5, Type: s.Type,
			Family: s.Family, Ref: s.Ref, FirstSeen: s.FirstSeen})
		if len(batch) >= 5000 {
			if err := a.DB.PutFeedSamples(batch); err != nil {
				return err
			}
			batch = batch[:0]
		}
		return nil
	}
	switch id {
	case "malwarebazaar":
		r, err := feeds.OpenCSV(p)
		if err != nil {
			return err
		}
		defer r.Close()
		err = feeds.ParseMalwareBazaar(r, put)
		if err != nil {
			return err
		}
	case "threatfox":
		r, err := feeds.OpenCSV(p)
		if err != nil {
			return err
		}
		defer r.Close()
		other, err := os.Create(filepath.Join(a.feedCache(), "threatfox-other-iocs.csv.tmp"))
		if err != nil {
			return err
		}
		cw := csv.NewWriter(other)
		cw.Write([]string{"first_seen_utc", "ioc_id", "ioc_type", "ioc_value", "malware"})
		err = feeds.ParseThreatFox(r, put, func(x feeds.ThreatFoxOther) error {
			sl.Other++
			return cw.Write([]string{x.FirstSeen.Format(time.RFC3339), x.ID, x.Type, x.Value, x.Malware})
		})
		cw.Flush()
		other.Close()
		if err != nil {
			return err
		}
		// URL / домени / IP — окремо, не публікуються (лише для людей і майбутніх перевірок)
		os.Rename(other.Name(), filepath.Join(a.feedCache(), "threatfox-other-iocs.csv"))
	case "urlhaus":
		r, err := os.Open(p)
		if err != nil {
			return err
		}
		defer r.Close()
		if err := feeds.ParseURLhaus(r, put); err != nil {
			return err
		}
	}
	if err := a.DB.PutFeedSamples(batch); err != nil {
		return err
	}
	if sl.Read == 0 {
		return fmt.Errorf("no hashes in the export (not the expected format?)")
	}
	say("%s: %d hash(es) read", id, sl.Read)
	return nil
}

// feedKnownGood — вердикти: з кешу бази, решта — CIRCL hashlookup (лише хеші, що можуть потрапити в список).
func (a *App) feedKnownGood(samples []feeds.Sample, cfg *workspace.Feeds, lg *FeedLog, say func(string, ...any)) (map[string]bool, error) {
	shas := make([]string, 0, len(samples))
	for _, s := range samples {
		shas = append(shas, s.SHA256)
	}
	cached, err := a.DB.KnownVerdicts(shas)
	if err != nil {
		return nil, err
	}
	var todo []feeds.Sample
	seen := map[string]bool{}
	for _, s := range samples {
		if _, ok := cached[s.SHA256]; ok || seen[s.SHA256] {
			continue
		}
		seen[s.SHA256] = true
		todo = append(todo, s)
	}
	kg := &feeds.KnownGood{Base: a.feedEndpoints().CIRCL, Client: a.HTTP, UserAgent: "Anthophila_Hive/" + Version,
		Progress: func(done, total int) { say("known-good (CIRCL): %d of %d checked…", done, total) }}
	say("known-good (CIRCL): %d new hash(es) to check, %d already known", len(todo), len(cached))
	v, err := kg.Check(todo)
	fresh := map[string]bool{}
	for s, x := range v {
		if x.Checked {
			fresh[s] = x.Good
		}
	}
	if perr := a.DB.PutKnownVerdicts(fresh); perr != nil && err == nil {
		err = perr
	}
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	good := 0
	for s, g := range cached {
		out[s] = g
		if g {
			good++
		}
	}
	for s, g := range fresh {
		out[s] = g
		if g {
			good++
		}
	}
	lg.Known = map[string]int{"cached": len(cached), "checked": len(fresh), "good": good, "unchecked": len(todo) - len(fresh)}
	say("known-good: %d cached, %d checked now, %d known good, %d not checked (limit of single lookups)", len(cached), len(fresh), good, len(todo)-len(fresh))
	return out, nil
}

// checkList — docscan-updater -CheckList <kind> <file>: "OK: …" — гаразд.
func (a *App) checkList(kind, p string) (string, error) {
	if a.Updater == "" {
		return "", fmt.Errorf("docscan-updater is not configured (HIVE_DOCSCAN_UPDATER / --docscan-updater: build it from DocScan services/cmd/updater)")
	}
	cmd := exec.Command(a.Updater, "-CheckList", kind, p)
	cmd.Env = secrets.ChildEnv()
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(s, "OK") {
		if s == "" && err != nil {
			s = err.Error()
		}
		return s, fmt.Errorf("%s", s)
	}
	return s, nil
}

// notifyFeedError — сповіщення про помилку: вебхук (необов'язково); журнал і банер в інтерфейсі — завжди.
func (a *App) notifyFeedError(w *workspace.WS, id int64, err error) {
	if w.Cfg.Feeds == nil || w.Cfg.Feeds.NotifyURL == "" {
		return
	}
	body, _ := json.Marshal(map[string]any{
		"text":      fmt.Sprintf("Anthophila_Hive %s: feeds run #%d failed: %v", w.Cfg.Name, id, err),
		"workspace": w.Cfg.Name, "run": id, "error": err.Error(), "component": "feeds",
	})
	go func() {
		resp, err := a.httpClient(30*time.Second).Post(w.Cfg.Feeds.NotifyURL, "application/json", bytes.NewReader(body))
		if err == nil {
			resp.Body.Close()
		}
	}()
}

// ---------------------------------------------------------------- YARA-Forge

// ForgeMirror — дзеркало релізів YARA-Forge у Hive (вхід для збирання правил, не для ПК).
func (a *App) ForgeMirror() *feeds.ForgeMirror {
	return &feeds.ForgeMirror{Dir: filepath.Join(a.Data, "mirror", "yara-forge"), Endpoint: a.feedEndpoints().YARAForge,
		Client: a.HTTP, UserAgent: "Anthophila_Hive/" + Version}
}

// ForgeCheck — перевірити останній реліз YARA-Forge і забрати новий у дзеркало.
func (a *App) ForgeCheck(who string) (*feeds.ForgeRelease, bool, error) {
	rel, isNew, err := a.ForgeMirror().Check()
	switch {
	case err != nil:
		a.DB.Audit("*", who, "yara-forge", "check: "+err.Error())
	case isNew:
		a.DB.Audit("*", who, "yara-forge", fmt.Sprintf("new release %s mirrored (%d file(s))", rel.Tag, len(rel.Assets)))
	}
	return rel, isNew, err
}

// SaveFeeds — налаштування стрічок простору (hive.yaml, git).
func (a *App) SaveFeeds(w *workspace.WS, f *workspace.Feeds, who string) error {
	if f != nil {
		norm := map[string]string{}
		for h, why := range f.Exceptions {
			norm[strings.ToLower(strings.TrimSpace(h))] = strings.TrimSpace(why)
		}
		if len(norm) > 0 {
			f.Exceptions = norm
		} else {
			f.Exceptions = nil
		}
		if err := f.Check(); err != nil {
			return err
		}
		for _, id := range f.Targets {
			if _, err := w.Target(id); err != nil {
				return fmt.Errorf("feeds.targets: %w", err)
			}
		}
	}
	w.Cfg.Feeds = f
	if err := w.SaveConfig(); err != nil {
		return err
	}
	state := "off"
	if f != nil && f.Enabled {
		state = "on, schedule " + f.Schedule
	}
	a.DB.Audit(w.Cfg.Name, who, "feeds", "settings: "+state)
	return a.commit(w, "feeds settings: "+state, who)
}

// FeedsYAML — налаштування стрічок як YAML (для вікна редагування); nil — приклад.
func FeedsYAML(f *workspace.Feeds) string {
	if f == nil {
		return FeedsExample
	}
	b, _ := yaml.Marshal(f)
	return string(b)
}

// FeedsExample — приклад для нового простору.
const FeedsExample = `enabled: true
auth_key: hive:abuse_ch
schedule: "03:00"
known_good: true
targets: []
exceptions: {}
`

// SaveFeedsYAML — зберегти налаштування з YAML (невідоме поле — помилка; порожньо — вимкнути стрічки).
func (a *App) SaveFeedsYAML(w *workspace.WS, text, who string) error {
	if strings.TrimSpace(text) == "" {
		return a.SaveFeeds(w, nil, who)
	}
	d := yaml.NewDecoder(strings.NewReader(text))
	d.KnownFields(true)
	var f workspace.Feeds
	if err := d.Decode(&f); err != nil {
		return fmt.Errorf("YAML: %w", err)
	}
	if f.AuthKey != "" && !strings.Contains(f.AuthKey, ":") {
		f.AuthKey = "hive:" + f.AuthKey // назва з Ключів
	}
	return a.SaveFeeds(w, &f, who)
}

// SetTargetToken — токен запису наявної цілі.
func (a *App) SetTargetToken(w *workspace.WS, id, ref, who string) error {
	t, err := w.Target(id)
	if err != nil {
		return err
	}
	nt := *t
	nt.Token = ref
	return a.SaveTarget(w, nt, who)
}

// ownListsSHA — відбиток записів організації (білий + чорний), щоб знати, чи вони вже опубліковані.
func ownListsSHA(white, black *orglists.List) string {
	var b bytes.Buffer
	for _, l := range []*orglists.List{white, black} {
		x := *l
		x.Serial = 0
		e, _ := lists.Encode(&x)
		b.Write(e)
	}
	return sha(b.Bytes())
}

// noteOwnPublished — записи організації опубліковано (ручна публікація списків або запасна при збої стрічок).
func (a *App) noteOwnPublished(w *workspace.WS, serial int64) {
	white, own, _, err := a.Lists(w)
	if err != nil {
		return
	}
	snap, _ := a.LoadFeedSnapshot(w.Cfg.Name)
	if snap == nil {
		snap = &FeedSnapshot{}
	}
	snap.OwnSHA = ownListsSHA(white, own)
	snap.OwnWhite, snap.OwnBlack = white, own
	if serial > snap.Serial {
		snap.Serial = serial
	}
	a.saveFeedSnapshot(w.Cfg.Name, snap)
}
