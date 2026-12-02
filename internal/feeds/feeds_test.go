package feeds

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
)

func init() { RetryWait = time.Millisecond } // повтори завантаження — без справжніх пауз

func h(c string) string { return strings.Repeat(c, 64) }

// MBCSV — зразок вивантаження MalwareBazaar (коментарі, заголовок у коментарі, пробіли після ком).
func MBCSV(rows ...[3]string) string {
	var b strings.Builder
	b.WriteString("################################################################\n")
	b.WriteString("# MalwareBazaar full data dump (CSV)                            #\n")
	b.WriteString(`# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"` + "\n")
	for _, r := range rows { // sha, type, date
		fmt.Fprintf(&b, `"%s 10:00:00", "%s", "%s", "%s", "rep", "x.%s", "%s", "application/x", "AgentTesla", "n/a", "50", "n/a", "n/a", "n/a"`+"\n",
			r[2], strings.ToUpper(r[0]), strings.Repeat("a", 32), strings.Repeat("b", 39)+r[0][:1], r[1], r[1])
	}
	b.WriteString("# Number of entries: x\n")
	return b.String()
}

func zipOf(t *testing.T, name, body string) []byte {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, _ := z.Create(name)
	io.WriteString(f, body)
	z.Close()
	return buf.Bytes()
}

func TestParseSources(t *testing.T) {
	d := t.TempDir()
	day := time.Now().UTC().Format("2006-01-02")
	p := filepath.Join(d, "full.csv.zip")
	os.WriteFile(p, zipOf(t, "full.csv", MBCSV([3]string{h("a"), "exe", day}, [3]string{h("b"), "elf", day}, [3]string{"zz", "exe", day})), 0o600)
	r, err := OpenCSV(p)
	if err != nil {
		t.Fatal(err)
	}
	var got []Sample
	if err := ParseMalwareBazaar(r, func(s Sample) error { got = append(got, s); return nil }); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if len(got) != 2 || got[0].SHA256 != h("a") || got[0].Type != "exe" || got[0].Family != "AgentTesla" || got[0].SHA1 == "" || got[0].FirstSeen.IsZero() {
		t.Fatalf("MalwareBazaar: %+v", got)
	}

	tf := `################################################################
# ThreatFox IOCs: full data dump (CSV)                         #
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"
"` + day + ` 11:00:00", "1001", "` + h("c") + `", "sha256_hash", "payload", "win.agent_tesla", "", "Agent Tesla", "", "100", "False", "", "", "0", "x"
"` + day + ` 11:00:00", "1002", "` + h("d") + `", "sha256_hash", "payload", "elf.mirai", "", "Mirai", "", "100", "False", "", "", "0", "x"
"` + day + ` 11:00:00", "1003", "http://evil.example/x", "url", "payload_delivery", "win.agent_tesla", "", "Agent Tesla", "", "100", "False", "", "", "0", "x"
`
	var tfs []Sample
	var other []ThreatFoxOther
	if err := ParseThreatFox(strings.NewReader(tf), func(s Sample) error { tfs = append(tfs, s); return nil },
		func(o ThreatFoxOther) error { other = append(other, o); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(tfs) != 2 || tfs[0].Family != "Agent Tesla" || tfs[0].Ref != "1001" || tfs[0].Type != "" || tfs[1].Type != "-" {
		t.Fatalf("ThreatFox: %+v", tfs)
	}
	if len(other) != 1 || other[0].Type != "url" {
		t.Fatalf("ThreatFox other: %+v", other)
	}
	if Comment(tfs[0]) != "ThreatFox: Agent Tesla (1001)" {
		t.Fatal(Comment(tfs[0]))
	}

	uh := `{"query_status":"ok","payloads":[{"firstseen":"` + day + ` 12:00:00","md5_hash":"` + strings.Repeat("c", 32) + `","sha256_hash":"` + strings.ToUpper(h("e")) + `","file_type":"exe","signature":"Formbook"},{"sha256_hash":"bad"}]}`
	var us []Sample
	if err := ParseURLhaus(strings.NewReader(uh), func(s Sample) error { us = append(us, s); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(us) != 1 || us[0].SHA256 != h("e") || Comment(us[0]) != "URLhaus payload: Formbook (exe)" {
		t.Fatalf("URLhaus: %+v", us)
	}
	if err := ParseURLhaus(strings.NewReader(`{"query_status":"unknown_auth_key"}`), func(Sample) error { return nil }); err == nil {
		t.Fatal("bad status accepted")
	}
}

func TestBuildFilters(t *testing.T) {
	now := time.Now().UTC()
	own := &orglists.List{Schema: 1, Description: "Чорний список організації", Entries: []orglists.Entry{
		{Path: `C:\Users\*\Desktop\**.exe`, Comment: "org path"},
		{SHA256: h("1"), Comment: "own hash", By: "admin"},
	}}
	white := &orglists.List{Schema: 1, Entries: []orglists.Entry{{SHA256: h("2"), Comment: "our app"}}}
	s := func(sha, typ, src string, age int) Sample {
		return Sample{SHA256: sha, Type: typ, Source: src, Family: "Fam", FirstSeen: now.AddDate(0, 0, -age)}
	}
	samples := []Sample{
		s(h("a"), "exe", "malwarebazaar", 1),
		s(h("a"), "", "threatfox", 3),        // той самий хеш — один запис, дата найраніша, опис MalwareBazaar
		s(h("b"), "elf", "malwarebazaar", 1), // не Windows
		s(h("c"), "dll", "malwarebazaar", 400),
		s(h("1"), "exe", "malwarebazaar", 1), // уже в списку організації
		s(h("2"), "exe", "urlhaus", 1),       // у білому списку
		s(h("3"), "exe", "urlhaus", 2),       // виняток
		s(h("4"), "exe", "urlhaus", 2),       // відомо чистий
		s(h("5"), "", "threatfox", 5),
		s(h("6"), "-", "threatfox", 5),
		s(h("7"), "docm", "malwarebazaar", 6),
		s(h("8"), "js", "urlhaus", 7),
	}
	o := Options{Types: []string{"exe", "dll", "docm", "js"}, Since: now.AddDate(0, 0, -180), Max: 3,
		Exceptions: map[string]string{h("3"): "FP"}, KnownGood: map[string]bool{h("4"): true}}
	l, st, err := Build(own, white, samples, o)
	if err != nil {
		t.Fatal(err)
	}
	if st.Own != 2 || st.Total() != 3 {
		t.Fatalf("stats %+v", st)
	}
	for k, v := range map[string]int{"duplicate": 1, "type": 2, "age": 1, "own": 1, "white": 1, "exception": 1, "known_good": 1, "max": 1} {
		if st.Dropped[k] != v {
			t.Fatalf("dropped[%s] = %d, want %d (%v)", k, st.Dropped[k], v, st.Dropped)
		}
	}
	// записи організації — перші й незмінні
	if l.Entries[0] != own.Entries[0] || l.Entries[1] != own.Entries[1] || l.Description != own.Description {
		t.Fatalf("own entries changed: %+v", l.Entries[:2])
	}
	// найновіші першими; дата a — найраніша з двох джерел; опис — MalwareBazaar
	e := l.Entries[2]
	if e.SHA256 != h("a") || e.By != "malwarebazaar" || e.Comment != "MalwareBazaar: Fam (exe)" || e.Added != now.AddDate(0, 0, -3).Format("2006-01-02") {
		t.Fatalf("merged entry %+v", e)
	}
	if l.Entries[3].SHA256 != h("5") || l.Entries[4].SHA256 != h("7") {
		t.Fatalf("order %+v", l.Entries[2:])
	}
	// формат DocScan: суворий Parse, лише дозволені поля, один запис на рядок
	b, err := lists.Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orglists.Parse(b, "black"); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "\n"); n != len(l.Entries)+2 {
		t.Fatalf("lines %d for %d entries:\n%s", n, len(l.Entries), b)
	}
	if bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		t.Fatal("BOM")
	}
}

func TestBuildSizeLimit(t *testing.T) {
	now := time.Now().UTC()
	var samples []Sample
	for i := 0; i < 2000; i++ {
		samples = append(samples, Sample{SHA256: fmt.Sprintf("%064x", i+1), Type: "exe", Source: "malwarebazaar", Family: "Fam", FirstSeen: now.Add(-time.Duration(i) * time.Minute)})
	}
	max := int64(64 << 10)
	l, st, err := Build(nil, nil, samples, Options{Types: []string{"exe"}, MaxBytes: max, Max: 200000})
	if err != nil {
		t.Fatal(err)
	}
	l.Serial = 20261128120000
	b, _ := lists.Encode(l)
	if int64(len(b)) > max || st.Dropped["size"] == 0 || st.Total()+st.Dropped["size"] != 2000 {
		t.Fatalf("size %d > %d or stats %+v", len(b), max, st)
	}
	if l.Entries[0].SHA256 != fmt.Sprintf("%064x", 1) {
		t.Fatal("the newest must stay")
	}
	big := &orglists.List{Schema: 1, Entries: make([]orglists.Entry, 0)}
	for i := 0; i < 3000; i++ {
		big.Entries = append(big.Entries, orglists.Entry{SHA256: fmt.Sprintf("%064x", i+1), Comment: "own"})
	}
	if _, _, err := Build(big, nil, nil, Options{MaxBytes: max}); err == nil {
		t.Fatal("own list over the limit accepted")
	}
}

func TestKnownGood(t *testing.T) {
	var single int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/bulk/sha1":
			var q struct{ Hashes []string }
			json.NewDecoder(r.Body).Decode(&q)
			var out []map[string]any
			for _, x := range q.Hashes {
				switch x {
				case strings.Repeat("1", 40):
					out = append(out, map[string]any{"SHA-1": strings.ToUpper(x), "FileName": "notepad.exe"})
				case strings.Repeat("2", 40):
					out = append(out, map[string]any{"SHA-1": x, "KnownMalicious": "malshare"})
				default:
					out = append(out, map[string]any{"message": "Non existing SHA-1", "query": x})
				}
			}
			json.NewEncoder(w).Encode(out)
		case strings.HasPrefix(r.URL.Path, "/lookup/sha256/"):
			single++
			if strings.HasSuffix(r.URL.Path, h("d")) {
				json.NewEncoder(w).Encode(map[string]any{"SHA-256": strings.ToUpper(h("d"))})
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &KnownGood{Base: srv.URL, Batch: 2}
	v, err := k.Check([]Sample{
		{SHA256: h("a"), SHA1: strings.Repeat("1", 40)},
		{SHA256: h("b"), SHA1: strings.Repeat("2", 40)},
		{SHA256: h("c"), SHA1: strings.Repeat("3", 40)},
		{SHA256: h("d")},
		{SHA256: h("e")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{h("a"): true, h("b"): false, h("c"): false, h("d"): true, h("e"): false}
	for s, g := range want {
		if !v[s].Checked || v[s].Good != g {
			t.Fatalf("%s: %+v", s[:4], v[s])
		}
	}
	if single != 2 {
		t.Fatalf("single lookups %d (only sha256-only samples)", single)
	}
}

func TestFetcherHidesKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Auth-Key") != "SECRET-KEY" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(500)
		io.WriteString(w, "boom "+r.URL.Path)
	}))
	defer srv.Close()
	f := &Fetcher{Endpoints: Endpoints{MalwareBazaar: srv.URL + "/v2/files/exports/{KEY}/full.csv.zip"}, AuthKey: "SECRET-KEY"}
	err := f.Download("malwarebazaar", filepath.Join(t.TempDir(), "x"))
	if err == nil || strings.Contains(err.Error(), "SECRET-KEY") || !strings.Contains(err.Error(), "<AUTH-KEY>") {
		t.Fatalf("error leaks the key or is missing: %v", err)
	}
	f.AuthKey = "WRONG"
	if err := f.Download("malwarebazaar", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("403: %v", err)
	}
}

func TestForgeMirror(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			json.NewEncoder(w).Encode(map[string]any{"tag_name": "20261129", "published_at": "2026-11-29T00:00:00Z", "assets": []map[string]any{
				{"name": "yara-forge-rules-core.zip", "size": 4, "browser_download_url": srv.URL + "/dl/core"},
				{"name": "yara-forge-log.txt", "size": 3, "browser_download_url": srv.URL + "/dl/log"},
				{"name": "something-else.zip", "size": 1, "browser_download_url": srv.URL + "/dl/x"},
			}})
		case "/dl/core":
			io.WriteString(w, "core")
		case "/dl/log":
			io.WriteString(w, "log")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	// у тесті сервер — http, а мирор приймає лише https-файли
	m := &ForgeMirror{Dir: t.TempDir(), Endpoint: srv.URL + "/latest", Client: srv.Client()}
	if _, _, err := m.Check(); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("http asset accepted: %v", err)
	}
	tls := httptest.NewTLSServer(srv.Config.Handler)
	defer tls.Close()
	srv.URL = tls.URL
	m = &ForgeMirror{Dir: t.TempDir(), Endpoint: tls.URL + "/latest", Client: tls.Client()}
	rel, isNew, err := m.Check()
	if err != nil || !isNew || len(rel.Assets) != 2 {
		t.Fatalf("%v %v %+v", err, isNew, rel)
	}
	core := sha256.Sum256([]byte("core"))
	if rel.Assets[1].Name != "yara-forge-rules-core.zip" || rel.Assets[1].SHA256 != hex.EncodeToString(core[:]) || rel.Assets[1].Size != 4 {
		t.Fatalf("assets %+v", rel.Assets)
	}
	if _, again, err := m.Check(); err != nil || again {
		t.Fatalf("second check: %v new=%v", err, again)
	}
	rs, _ := m.Releases()
	if len(rs) != 1 {
		t.Fatalf("releases %+v", rs)
	}
	if _, err := m.File("20261129", "../../etc/passwd"); err == nil {
		t.Fatal("path escape")
	}
	if p, err := m.File("20261129", "yara-forge-rules-core.zip"); err != nil {
		t.Fatal(err)
	} else if b, _ := os.ReadFile(p); string(b) != "core" {
		t.Fatal(string(b))
	}
}

// URLhaus: GET з Auth-Key у заголовку; POST — 405 (як у справжнього API), 401 / 403 — ключ не прийнято.
func TestURLhausGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			w.WriteHeader(405)
			io.WriteString(w, `{"query_status": "http_get_expected"}`)
			return
		}
		if r.Header.Get("Auth-Key") != "K" {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, `{"query_status":"ok","payloads":[{"sha256_hash":"`+h("a")+`","file_type":"exe","signature":"X","firstseen":"2026-11-29 10:00:00"}]}`)
	}))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "uh.json")
	f := &Fetcher{Endpoints: Endpoints{URLhaus: srv.URL}, AuthKey: "K"}
	if err := f.Download("urlhaus", dst); err != nil {
		t.Fatalf("GET: %v", err)
	}
	r, _ := os.Open(dst)
	defer r.Close()
	n := 0
	if err := ParseURLhaus(r, func(Sample) error { n++; return nil }); err != nil || n != 1 {
		t.Fatalf("%v %d", err, n)
	}
	f.AuthKey = "bad"
	if err := f.Download("urlhaus", dst); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad key: %v", err)
	}
}

// Обрив з'єднання / 5xx — ще спроба; 403 — без повтору.
func TestDownloadRetry(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n < 3 {
			w.WriteHeader(502)
			return
		}
		io.WriteString(w, `{"query_status":"ok","payloads":[]}`)
	}))
	defer srv.Close()
	f := &Fetcher{Endpoints: Endpoints{URLhaus: srv.URL}, AuthKey: "K"}
	if err := f.Download("urlhaus", filepath.Join(t.TempDir(), "x")); err != nil || n != 3 {
		t.Fatalf("retry: %v after %d", err, n)
	}
	n = 0
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n++; w.WriteHeader(403) }))
	defer bad.Close()
	f.Endpoints.URLhaus = bad.URL
	if err := f.Download("urlhaus", filepath.Join(t.TempDir(), "x")); err == nil || n != 1 {
		t.Fatalf("403 retried: %v %d", err, n)
	}
}
