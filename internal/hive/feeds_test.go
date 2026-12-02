package hive

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/feeds"
	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

func init() { feeds.RetryWait = time.Millisecond } // повтори завантаження — без справжніх пауз

// fakeAbuse — abuse.ch і CIRCL для тестів: n хешів MalwareBazaar, ThreatFox, URLhaus; fail — джерело відповідає 500.
type fakeAbuse struct {
	mu        sync.Mutex
	mb, tf    int
	fail      map[string]bool
	key       string
	downloads map[string]int
}

func fsha(i int, src string) string {
	return fmt.Sprintf("%s%060x", map[string]string{"mb": "aaaa", "tf": "bbbb", "uh": "cccc"}[src], i)
}

func (f *fakeAbuse) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		day := time.Now().UTC().Add(-time.Hour)
		switch {
		case strings.HasPrefix(r.URL.Path, "/mb/") || strings.HasPrefix(r.URL.Path, "/tf/"):
			src := r.URL.Path[1:3]
			f.downloads[src]++
			if !strings.Contains(r.URL.Path, "/"+f.key+"/") || r.Header.Get("Auth-Key") != f.key {
				w.WriteHeader(403)
				return
			}
			if f.fail[src] {
				w.WriteHeader(500)
				return
			}
			var b strings.Builder
			if src == "mb" {
				b.WriteString(`# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"` + "\n")
				for i := 0; i < f.mb; i++ {
					typ := "exe"
					if i%10 == 9 {
						typ = "elf" // не Windows
					}
					fmt.Fprintf(&b, `"%s", "%s", "%032x", "%040x", "r", "f", "%s", "m", "AgentTesla", "n/a", "1", "", "", ""`+"\n",
						day.Add(-time.Duration(i)*time.Minute).Format("2006-01-02 15:04:05"), fsha(i, "mb"), i, i, typ)
				}
				// дуже старий зразок — поза вікном
				fmt.Fprintf(&b, `"2020-01-01 00:00:00", "%s", "", "", "r", "f", "exe", "m", "Old", "", "", "", "", ""`+"\n", strings.Repeat("e", 64))
			} else {
				b.WriteString(`# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"` + "\n")
				for i := 0; i < f.tf; i++ {
					fmt.Fprintf(&b, `"%s", "%d", "%s", "sha256_hash", "payload", "win.remcos", "", "Remcos", "", "100", "False", "", "", "0", "x"`+"\n",
						day.Format("2006-01-02 15:04:05"), 5000+i, fsha(i, "tf"))
				}
				// той самий хеш, що в MalwareBazaar — один запис
				fmt.Fprintf(&b, `"%s", "9999", "%s", "sha256_hash", "payload", "win.agent_tesla", "", "Agent Tesla", "", "100", "False", "", "", "0", "x"`+"\n", day.Format("2006-01-02 15:04:05"), fsha(0, "mb"))
				fmt.Fprintf(&b, `"%s", "9998", "evil.example", "domain", "botnet_cc", "win.remcos", "", "Remcos", "", "100", "False", "", "", "0", "x"`+"\n", day.Format("2006-01-02 15:04:05"))
			}
			var z bytes.Buffer
			zw := zip.NewWriter(&z)
			fw, _ := zw.Create("full.csv")
			io.WriteString(fw, b.String())
			zw.Close()
			w.Write(z.Bytes())
		case r.URL.Path == "/uh":
			f.downloads["uh"]++
			if f.fail["uh"] {
				w.WriteHeader(500)
				return
			}
			fmt.Fprintf(w, `{"query_status":"ok","payloads":[{"firstseen":"%s","md5_hash":"","sha256_hash":"%s","file_type":"dll","signature":"Formbook"},{"firstseen":"%s","sha256_hash":"%s","file_type":"apk","signature":"x"}]}`,
				day.Format("2006-01-02 15:04:05"), fsha(1, "uh"), day.Format("2006-01-02 15:04:05"), fsha(2, "uh"))
		case r.URL.Path == "/circl/bulk/sha1" || r.URL.Path == "/circl/bulk/md5":
			var q struct{ Hashes []string }
			json.NewDecoder(r.Body).Decode(&q)
			var out []map[string]any
			for _, x := range q.Hashes {
				if r.URL.Path == "/circl/bulk/sha1" && x == fmt.Sprintf("%040x", 3) { // MalwareBazaar #3 — відомо чистий
					out = append(out, map[string]any{"SHA-1": strings.ToUpper(x), "source": "NSRL"})
				}
			}
			json.NewEncoder(w).Encode(out)
		case strings.HasPrefix(r.URL.Path, "/circl/lookup/sha256/"):
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

func readList(t *testing.T, p, kind, pub string) *orglists.List {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(p + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	l, _, err := lists.VerifySigned(data, sig, kind, []string{pub}, 0)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return l
}

// Повний прогін: джерела → фільтри → підпис → docscan-updater -CheckList → публікація лише списків у теку
// редакцій, git-гілку редакцій (пакет правил на гілці не змінюється) і теку списків; запобіжники.
func TestFeedsRun(t *testing.T) {
	d := t.TempDir()
	fa := &fakeAbuse{mb: 40, tf: 10, key: "KEY-123", fail: map[string]bool{}, downloads: map[string]int{}}
	srv := httptest.NewServer(fa.handler(t))
	defer srv.Close()
	a, err := Open(filepath.Join(d, "data"), yaraexec.Tools{})
	if err != nil {
		t.Fatal(err)
	}
	a.FeedEndpoints = &feeds.Endpoints{MalwareBazaar: srv.URL + "/mb/{KEY}/full.csv.zip", ThreatFox: srv.URL + "/tf/{KEY}/full.csv.zip",
		URLhaus: srv.URL + "/uh", CIRCL: srv.URL + "/circl"}
	w, _ := a.CreateWS(workspace.Config{Name: "org", Visibility: "private", VersionFloor: "v1.0.0"}, "tester")
	_, lseed, _ := a.NewKey(w, "lists", "env:HIVE_TEST_FEEDS_LISTS", "tester")
	t.Setenv("HIVE_TEST_FEEDS_LISTS", lseed)
	t.Setenv("HIVE_TEST_ABUSE", "KEY-123")
	pub := w.Cfg.ListsKey.Public
	own := &orglists.List{Schema: 1, Description: "Чорний список організації", Entries: []orglists.Entry{
		{Path: `C:\Users\*\Desktop\**.exe`, Comment: "org path"},
		{LnkTarget: `\\evil-srv\share\`, Comment: "org lnk"},
		{SHA256: fsha(5, "mb"), Comment: "own hash (also in the feed)"},
	}}
	if err := a.SaveList(w, "black", own, "own", "tester"); err != nil {
		t.Fatal(err)
	}
	if err := a.SaveList(w, "white", &orglists.List{Schema: 1, Entries: []orglists.Entry{{SHA256: fsha(6, "mb"), Comment: "our tool"}}}, "own", "tester"); err != nil {
		t.Fatal(err)
	}

	// цілі: тека редакцій, git-гілка редакцій з уже опублікованим пакетом правил редакції full, тека списків
	edDir := filepath.Join(d, "editions")
	listsDir := filepath.Join(d, "lists")
	bare := filepath.Join(d, "pollen.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", bare).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	seedRepo, _ := gitx.Init(filepath.Join(d, "seed"))
	put(t, seedRepo.Dir, map[string]string{"README.md": "root readme\n", "full/rules-manifest.json": `{"version":"v1.0.5"}`,
		"full/DocScan-rules.zip": "PK-rules-bytes", "full/README.md": "full\n"})
	seedRepo.CommitAll("seed", "")
	if out, err := exec.Command("git", "-C", seedRepo.Dir, "push", "-q", bare, "HEAD:main").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, tg := range []workspace.Target{
		{ID: "edfolder", Kind: "editions-folder", Path: edDir, Editions: []string{"lists", "full"}},
		{ID: "pollen", Kind: "editions-branch", Repo: bare, Branch: "main", Public: true},
		{ID: "lists", Kind: "lists-folder", Path: listsDir},
	} {
		if err := a.SaveTarget(w, tg, "tester"); err != nil {
			t.Fatal(err)
		}
	}
	// налаштування — як з вікна YAML (винятки — там само)
	if err := a.SaveFeedsYAML(w, "enabled: true\nauth_key: env:HIVE_TEST_ABUSE\nknown_good: true\nschedule: \"03:00\"\nexceptions:\n  "+fsha(7, "mb")+": \"FP: our build server\"\n", "tester"); err != nil {
		t.Fatal(err)
	}

	// щоденний запуск повторює лише те, що опублікувала людина: спершу — ні
	if _, _, err := a.FeedRun(w, "tester", FeedOptions{}); err == nil || !strings.Contains(err.Error(), "published by a person") {
		t.Fatalf("feeds published lists no person published: %v", err)
	}
	// у публічну ціль списки — лише з дозволом людини
	if _, err := a.PublishListsAck(w, "pollen", "tester", false, nil); err == nil || !strings.Contains(err.Error(), "public") {
		t.Fatalf("lists to a public target without the allowance: %v", err)
	}
	if _, err := a.PublishListsAck(w, "pollen", "tester", true, nil); err != nil {
		t.Fatal(err)
	}
	if tg, _ := w.Target("pollen"); tg.ListsPublic == "" {
		t.Fatal("the allowance is not recorded on the target")
	}
	// без docscan-updater — не публікується
	if _, _, err := a.FeedRun(w, "tester", FeedOptions{}); err == nil || !strings.Contains(err.Error(), "docscan-updater") {
		t.Fatalf("published without -CheckList: %v", err)
	}
	a.Updater = os.Getenv("HIVE_DOCSCAN_UPDATER")
	if a.Updater == "" {
		t.Skip("HIVE_DOCSCAN_UPDATER is not set (build DocScan services/cmd/updater)")
	}

	lg, id, err := a.FeedRun(w, "tester", FeedOptions{})
	if err != nil {
		t.Fatalf("run #%d: %v\n%+v", id, err, lg)
	}
	// 40 MB (4 elf) + 10 TF + 1 URLhaus dll (apk — ні); один хеш у двох джерелах; #3 відомо чистий; #5 своє; #6 білий; #7 виняток
	if lg.Taken["malwarebazaar"] != 40-4-4 || lg.Taken["threatfox"] != 10 || lg.Taken["urlhaus"] != 1 {
		t.Fatalf("taken %v dropped %v", lg.Taken, lg.Dropped)
	}
	for k, v := range map[string]int{"type": 5, "known_good": 1, "own": 1, "white": 1, "exception": 1, "duplicate": 1} {
		if lg.Dropped[k] != v {
			t.Fatalf("dropped[%s] = %d, want %d: %v", k, lg.Dropped[k], v, lg.Dropped)
		}
	}
	if lg.Dropped["age"] != 0 { // старий зразок не потрапляє навіть у базу
		t.Fatalf("age %v", lg.Dropped)
	}
	if !strings.HasPrefix(lg.CheckList["black"], "OK") {
		t.Fatalf("checklist %v", lg.CheckList)
	}

	// тека редакцій: lists — створено (без правил); full — правил на цілі немає → пропущено
	black := readList(t, filepath.Join(edDir, "lists", "blacklist.json"), "black", pub)
	if len(black.Entries) != 3+lg.Feed || black.Entries[0] != own.Entries[0] || black.Entries[2].Comment != own.Entries[2].Comment {
		t.Fatalf("black %d entries, own first? %+v", len(black.Entries), black.Entries[:3])
	}
	if black.Entries[1].LnkTarget != `\\evil-srv\share\` {
		t.Fatalf("own lnk changed: %+v", black.Entries[1])
	}
	white := readList(t, filepath.Join(edDir, "lists", "whitelist.json"), "white", pub)
	if len(white.Entries) != 1 {
		t.Fatalf("white %+v", white.Entries)
	}
	if _, err := os.Stat(filepath.Join(edDir, "full")); err == nil {
		t.Fatal("full (with rules) created by a lists-only update")
	}
	raw, _ := os.ReadFile(filepath.Join(edDir, "lists", "blacklist.json"))
	if lines := strings.Count(string(raw), "\n"); lines != len(black.Entries)+2 {
		t.Fatalf("one entry per line: %d lines", lines)
	}
	for _, e := range black.Entries[3:] {
		if !feeds.IsFeedBy(e.By) || e.Added == "" || e.Comment == "" {
			t.Fatalf("feed entry %+v", e)
		}
	}
	var st FeedStatus
	sb, _ := os.ReadFile(filepath.Join(edDir, "status.json"))
	if err := json.Unmarshal(sb, &st); err != nil || st.Serial["black"] != black.Serial || st.Entries["malwarebazaar"] != lg.Taken["malwarebazaar"] ||
		st.Files["blacklist.json"].SHA256 != fmt.Sprintf("%x", sha256Of(raw)) || strings.Contains(string(sb), "KEY-123") {
		t.Fatalf("status.json %s", sb)
	}
	// docscan-updater -CheckList на опублікованому файлі
	if out, err := exec.Command(a.Updater, "-CheckList", "black", filepath.Join(edDir, "lists", "blacklist.json")).CombinedOutput(); err != nil || !strings.HasPrefix(string(out), "OK") {
		t.Fatalf("CheckList: %v %s", err, out)
	}

	// гілка: full — списки додано, пакет правил і README не змінені
	r := &gitx.Repo{Dir: filepath.Join(d, "check.git"), Bare: true}
	exec.Command("git", "init", "-q", "--bare", r.Dir).Run()
	c, err := r.FetchBranch(bare, "main")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := r.Show(c, "full/DocScan-rules.zip"); string(b) != "PK-rules-bytes" {
		t.Fatalf("rules package changed: %q", b)
	}
	if b, _ := r.Show(c, "README.md"); string(b) != "root readme\n" {
		t.Fatalf("readme changed: %q", b)
	}
	for _, p := range []string{"full/blacklist.json", "full/whitelist.json", "lists/blacklist.json", "status.json"} {
		if b, _ := r.Show(c, p); b == nil {
			t.Fatalf("branch has no %s", p)
		}
	}
	if b, _ := r.Show(c, "full-black/blacklist.json"); b != nil {
		t.Fatal("full-black (rules not on the target) got a list")
	}
	// тека списків
	readList(t, filepath.Join(listsDir, "blacklist.json"), "black", pub)

	// реліз правил не затирає записи стрічок
	signed, err := a.SignLists(w, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signed {
		if s.Kind == "black" && s.Entries != len(black.Entries) {
			t.Fatalf("release signing: %d entries, feeds list has %d", s.Entries, len(black.Entries))
		}
	}

	// другий запуск за годину — вивантаження не повторюються (ліміт), serial росте
	before := map[string]int{"mb": fa.downloads["mb"], "tf": fa.downloads["tf"]}
	lg2, _, err := a.FeedRun(w, "tester", FeedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if fa.downloads["mb"] != before["mb"] || fa.downloads["tf"] != before["tf"] || !lg2.Sources[0].Reused {
		t.Fatalf("abuse.ch limit not respected: %v -> %v", before, fa.downloads)
	}
	if lg2.Serial["black"] <= black.Serial {
		t.Fatalf("serial %d not above %d", lg2.Serial["black"], black.Serial)
	}
	published := readList(t, filepath.Join(edDir, "lists", "blacklist.json"), "black", pub).Serial

	// запобіжник: обов'язкове джерело впало — не публікується
	old := time.Now().Add(-2 * time.Hour)
	for _, n := range []string{"malwarebazaar.csv.zip", "threatfox.csv.zip", "urlhaus.json"} {
		os.Chtimes(filepath.Join(a.feedCache(), n), old, old)
	}
	fa.fail["tf"] = true
	if lgf, _, err := a.FeedRun(w, "tester", FeedOptions{}); err == nil || !strings.Contains(err.Error(), "threatfox") || len(lgf.Targets) != 0 {
		t.Fatalf("published with a failed source: %v", err)
	}
	if got := readList(t, filepath.Join(edDir, "lists", "blacklist.json"), "black", pub).Serial; got != published {
		t.Fatal("unchanged organisation entries republished")
	}
	// стрічка впала, організація додала запис: щоденний запуск його НЕ публікує (без людини) ...
	own.Entries = append(own.Entries, orglists.Entry{Path: `C:\Users\*\Downloads\**.hta`, Comment: "new org entry"})
	if err := a.SaveList(w, "black", own, "add", "tester"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.FeedRun(w, "tester", FeedOptions{}); err == nil {
		t.Fatal("published with a failed source")
	}
	if got := readList(t, filepath.Join(edDir, "lists", "blacklist.json"), "black", pub); got.Serial != published || len(got.Entries) != len(black.Entries) {
		t.Fatal("an unpublished organisation entry went out without a person")
	}
	// ... а людина публікує — з записами стрічок попередньої версії
	if _, err := a.PublishLists(w, "edfolder", "tester", nil); err != nil {
		t.Fatal(err)
	}
	nb := readList(t, filepath.Join(edDir, "lists", "blacklist.json"), "black", pub)
	if nb.Serial <= published || len(nb.Entries) != len(black.Entries)+1 || nb.Entries[3].Comment != "new org entry" {
		t.Fatalf("manual list: serial %d (was %d), %d entries (want %d)", nb.Serial, published, len(nb.Entries), len(black.Entries)+1)
	}
	published = nb.Serial
	fa.fail["tf"] = false
	// запобіжник: записів стрічок менше 50% попередньої версії (напр. винятки)
	ex := map[string]string{}
	for i := 0; i < 40; i++ {
		ex[fsha(i, "mb")] = "test"
	}
	setEx := func() {
		f := *w.Cfg.Feeds
		f.Exceptions = ex
		if err := a.SaveFeeds(w, &f, "tester"); err != nil {
			t.Fatal(err)
		}
	}
	setEx()
	if _, _, err := a.FeedRun(w, "tester", FeedOptions{}); err == nil || !strings.Contains(err.Error(), "less than 50%") {
		t.Fatalf("smaller list published: %v", err)
	}
	// запобіжник: порожній
	for i := 0; i < 10; i++ {
		ex[fsha(i, "tf")] = "test"
	}
	ex[fsha(1, "uh")] = "test"
	setEx()
	if _, _, err := a.FeedRun(w, "tester", FeedOptions{}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty list published: %v", err)
	}
	if got := readList(t, filepath.Join(edDir, "lists", "blacklist.json"), "black", pub).Serial; got != published {
		t.Fatalf("a refused run changed the published list: %d -> %d", published, got)
	}
	runs, _ := a.DB.FeedRuns("org", 10)
	if len(runs) != 8 || runs[0].Result == "ok" || runs[4].Result != "ok" {
		var rs []string
		for _, r := range runs {
			rs = append(rs, fmt.Sprintf("#%d %s", r.ID, r.Result))
		}
		t.Fatalf("runs %v", rs)
	}

	// ключ abuse.ch ніде не записаний
	filepath.Walk(d, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || strings.Contains(p, ".git") || fi.Size() > 64<<20 {
			return nil
		}
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("KEY-123")) {
			t.Errorf("the abuse.ch key is written to %s", p)
		}
		return nil
	})
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }

// Ключ додається одним кроком: прив'язка до стрічок, дозвіл розкладу — і щоденний запуск бере його без пароля.
func TestAddTokenForFeeds(t *testing.T) {
	d := t.TempDir()
	a, err := Open(filepath.Join(d, "data"), yaraexec.Tools{})
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("correct horse battery staple")
	if err := a.Keys.Init(pass); err != nil {
		t.Fatal(err)
	}
	w, _ := a.CreateWS(workspace.Config{Name: "org", Visibility: "private"}, "tester")
	if err := a.AddToken(TokenInput{Name: "abuse_ch", Value: []byte("KEY-XYZ"), WS: w, Use: "abuse.ch", Auto: true}, "admin"); err == nil {
		t.Fatal("stored without the passphrase")
	}
	a.Unlock = func(string) ([]byte, error) { return append([]byte(nil), pass...), nil }
	if err := a.AddToken(TokenInput{Name: "abuse_ch", Value: []byte("KEY-XYZ"), WS: w, Use: "abuse.ch", Auto: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	a.Unlock = nil // як у розкладі: пароля немає
	if w.Cfg.Feeds == nil || w.Cfg.Feeds.AuthKey != "hive:abuse_ch" {
		t.Fatalf("not bound: %+v", w.Cfg.Feeds)
	}
	if v, err := a.get("hive:abuse_ch"); err != nil || string(v) != "KEY-XYZ" {
		t.Fatalf("%q %v", v, err)
	}
	var found bool
	for _, x := range a.FeedSecrets(w) {
		if x.Ref == "hive:abuse_ch" {
			found = x.Allowed && !x.Missing
		}
	}
	if !found {
		t.Fatalf("secrets %+v", a.FeedSecrets(w))
	}
	if e := a.Keys.List(); len(e) != 1 || e[0].Note == "" || !e[0].Auto {
		t.Fatalf("entry %+v", e)
	}
	a.DenySecret("abuse_ch", "admin")
	if _, err := a.get("hive:abuse_ch"); err == nil {
		t.Fatal("denied secret opens without the passphrase")
	}
	// YAML: невідоме поле — помилка; назва ключа без hive: — доповнюється
	if err := a.SaveFeedsYAML(w, "enabled: true\nauth_key: abuse_ch\nfoo: 1\n", "admin"); err == nil {
		t.Fatal("unknown field accepted")
	}
	if err := a.SaveFeedsYAML(w, "enabled: true\nauth_key: abuse_ch\nexceptions:\n  abc: x\n", "admin"); err == nil {
		t.Fatal("bad exception accepted")
	}
	if err := a.SaveFeedsYAML(w, "enabled: true\nauth_key: abuse_ch\n", "admin"); err != nil || w.Cfg.Feeds.AuthKey != "hive:abuse_ch" {
		t.Fatalf("%v %+v", err, w.Cfg.Feeds)
	}
}
