package web

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/feeds"
	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

func setup(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	d := t.TempDir()
	src, _ := gitx.Init(filepath.Join(d, "src"))
	for n, s := range map[string]string{
		"docscan-index.yar": "include \"file-index.yar\"\n", "file-index.yar": "include \"general/a.yar\"\n",
		"general/a.yar": "rule Vendor_A : apt { meta: author = \"x\" strings: $a = \"vendor-a\" condition: $a }\nrule Vendor_B { condition: false }\n",
	} {
		p := filepath.Join(src.Dir, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s), 0o644)
	}
	src.CommitAll("rules", "")
	a, err := hive.Open(filepath.Join(d, "data"), yaraexec.FromEnv())
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.CreateWS(workspace.Config{Name: "org", Visibility: "private", VersionFloor: "v1.0.0"}, "t")
	_, seed, _ := a.NewKey(w, "rules", "env:HIVE_WEB_TEST_KEY", "t")
	t.Setenv("HIVE_WEB_TEST_KEY", seed)
	_, lseed, _ := a.NewKey(w, "lists", "env:HIVE_WEB_TEST_LKEY", "t")
	t.Setenv("HIVE_WEB_TEST_LKEY", lseed)
	if err := a.AddSource(w, workspace.Source{ID: "docscan-rules", URL: src.Dir, Ref: "main"}, "t"); err != nil {
		t.Fatal(err)
	}
	w.Cfg.Targets = []workspace.Target{{ID: "share", Kind: "folder", Path: filepath.Join(d, "share")}, {ID: "lists", Kind: "lists-folder", Path: filepath.Join(d, "lists")}}
	w.SaveConfig()
	w.Commit("targets", "t")
	s, err := New(a, "org")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	if err := a.Auth.Add("admin", auth.Admin, "the admin password"); err != nil {
		t.Fatal(err)
	}
	sessions[ts.URL] = login(t, s, ts, "admin", "the admin password", "")
	return s, ts, d
}

// клієнт з входом
type client struct {
	c    *http.Client
	csrf string
}

var sessions = map[string]*client{}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var preRe = regexp.MustCompile(`name="pre" value="([^"]+)"`)

// login — вхід через форму; повертає клієнта з сесією і її CSRF-токеном.
func login(t *testing.T, s *Server, ts *httptest.Server, name, pass, code string) *client {
	t.Helper()
	c := newClient()
	resp, err := c.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := preRe.FindStringSubmatch(string(b))
	if m == nil {
		t.Fatalf("no login form:\n%s", b)
	}
	resp, err = c.PostForm(ts.URL+"/login", url.Values{"pre": {m[1]}, "name": {name}, "password": {pass}, "totp": {code}, "next": {"/"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		return &client{c: c, csrf: "login failed: " + string(b)}
	}
	u, _ := url.Parse(ts.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == sessionCookie {
			ss, err := s.app.Auth.Session(ck.Value, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return &client{c: c, csrf: ss.CSRF}
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func get(t *testing.T, ts *httptest.Server, path string) string {
	t.Helper()
	resp, err := sessions[ts.URL].c.Get(ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d\n%s", path, resp.StatusCode, b)
	}
	return string(b)
}

func postAs(t *testing.T, cl *client, ts *httptest.Server, path string, v url.Values) (int, string, string) {
	t.Helper()
	v.Set("csrf", cl.csrf)
	if v.Get("ws") == "" {
		v.Set("ws", "org")
	}
	resp, err := cl.c.PostForm(ts.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b), resp.Header.Get("Location")
}

func postForm(t *testing.T, s *Server, ts *httptest.Server, path string, v url.Values) (int, string, string) {
	t.Helper()
	return postAs(t, sessions[ts.URL], ts, path, v)
}

func TestPagesAndProtection(t *testing.T) {
	_, ts, _ := setup(t)
	for _, p := range []string{"/", "/sources", "/library", "/library?q=Vendor&kind=detection", "/own", "/own/edit?template=malware",
		"/own/edit?template=critical", "/lists", "/releases", "/ws/create",
		"/rule?origin=docscan-rules&file=general%2Fa.yar&name=Vendor_A"} {
		body := get(t, ts, p)
		if strings.Contains(body, "template:") || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: broken page\n%s", p, body)
		}
	}
	if !strings.Contains(get(t, ts, "/library?q=Vendor"), "Vendor_B") {
		t.Fatal("library search")
	}
	// без токена форми
	code, _, _ := postAs(t, &client{c: sessions[ts.URL].c, csrf: "wrong"}, ts, "/decide", url.Values{})
	if code != http.StatusForbidden {
		t.Fatalf("POST without csrf: %d", code)
	}
	// без входу
	anon := newClient()
	resp, _ := anon.Get(ts.URL + "/library")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("anonymous GET: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = anon.PostForm(ts.URL+"/decide", url.Values{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous POST: %d", resp.StatusCode)
	}
}

func TestFlowThroughForms(t *testing.T) {
	s, ts, d := setup(t)
	// рішення
	code, _, loc := postForm(t, s, ts, "/decide", url.Values{"origin": {"docscan-rules"}, "file": {"general/a.yar"}, "name": {"Vendor_B"}, "status": {"drop"}, "reason": {"FP"}})
	if code != http.StatusSeeOther || !strings.Contains(get(t, ts, loc), "Відкинуто") {
		t.Fatalf("decide: %d %s", code, loc)
	}
	// власне правило з помилкою — не зберігається
	if s.app.Tools.Configured() {
		_, body, _ := postForm(t, s, ts, "/own/save", url.Values{"new": {"1"}, "kind": {"org"}, "name": {"inc"}, "text": {"rule ORG_X { condition: nosuch }"}, "action": {"save"}})
		if !strings.Contains(body, "nosuch") || strings.Contains(body, "Збережено") {
			t.Fatalf("bad rule saved:\n%s", body)
		}
	}
	_, body, _ := postForm(t, s, ts, "/own/save", url.Values{"new": {"1"}, "kind": {"org"}, "name": {"inc"}, "text": {"rule ORG_X { strings: $a = \"inc-marker\" condition: $a }"}, "action": {"save"}})
	if !strings.Contains(body, "Збережено") {
		t.Fatalf("good rule not saved:\n%s", body)
	}
	// тестовий файл (multipart)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"csrf": sessions[ts.URL].csrf, "ws": "org", "kind": "org", "name": "inc.yar", "rule": "ORG_X", "expect": "match", "sample_kind": "malware"} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "dropper.exe")
	fw.Write([]byte("MZ inc-marker"))
	mw.Close()
	resp, err := sessions[ts.URL].c.Post(ts.URL+"/own/test/add", mw.FormDataContentType(), &buf)
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("test add: %v %d %s", err, resp.StatusCode, b)
	}
	if !strings.Contains(get(t, ts, "/own/edit?kind=org&name=inc.yar"), "dropper.exe") {
		t.Fatal("test not listed")
	}
	// зразок не в git простору
	ws := filepath.Join(d, "data", "workspaces", "org")
	out, _ := (&gitx.Repo{Dir: ws}).Run("grep", "-l", "inc-marker", "HEAD", "--", "tests.yaml")
	if out != "" {
		t.Fatal("sample content in git")
	}
	// список
	code, _, _ = postForm(t, s, ts, "/lists/add", url.Values{"kind": {"black"}, "sha256": {strings.Repeat("2", 64)}, "comment": {"dropper"}})
	if code != http.StatusSeeOther {
		t.Fatalf("lists add %d", code)
	}
	code, _, _ = postForm(t, s, ts, "/lists/add", url.Values{"kind": {"white"}, "path": {`C:\Users\*\Downloads\*`}, "comment": {"bad"}})
	if code != http.StatusBadRequest {
		t.Fatalf("white list allowing a whole folder accepted: %d", code)
	}
	_, body, _ = postForm(t, s, ts, "/lists/publish", url.Values{"target": {"lists"}, "confirm": {"no"}})
	if !strings.Contains(body, "Введіть") {
		t.Fatal("no confirmation page for lists")
	}
	if code, body, _ = postForm(t, s, ts, "/lists/publish", url.Values{"target": {"lists"}, "confirm": {"yes"}}); code != http.StatusSeeOther {
		t.Fatalf("lists publish %d %s", code, body)
	}
	if !s.app.Tools.Configured() {
		return
	}
	// збирання і публікація
	code, body, loc = postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}})
	if code != http.StatusSeeOther {
		t.Fatalf("build %d %s", code, body)
	}
	page := get(t, ts, loc)
	if !regexp.MustCompile(`v1\.0\.1`).MatchString(page) || !strings.Contains(page, "r-pass") {
		t.Fatalf("release page:\n%s", page)
	}
	_, body, _ = postForm(t, s, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"share"}, "confirm": {"v1.0.0"}})
	if !strings.Contains(body, "Введіть версію") {
		t.Fatal("wrong version typed, but no confirmation page")
	}
	if code, body, _ = postForm(t, s, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"share"}, "confirm": {" v1.0.1 "}}); code != http.StatusSeeOther {
		t.Fatalf("publish %d %s", code, body)
	}
	if _, err := os.Stat(filepath.Join(d, "share", "rules-manifest.json")); err != nil {
		t.Fatal("not published")
	}
	// завантажити на свій ПК: zip для теки-дзеркала — три файли, ті самі байти, що в теці публікації; bundle — окремо
	if !strings.Contains(get(t, ts, "/release?v=v1.0.1"), "/release/download?ws=org&amp;v=v1.0.1&amp;file=rules-manifest.sig") {
		t.Fatal("no download links on the release page")
	}
	all := get(t, ts, "/release/download?ws=org&v=v1.0.1&file=mirror")
	zr, err := zip.NewReader(strings.NewReader(all), int64(len(all)))
	if err != nil || len(zr.File) != 3 {
		t.Fatalf("download zip: %v", err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		got, _ := io.ReadAll(rc)
		rc.Close()
		want, _ := os.ReadFile(filepath.Join(d, "share", f.Name))
		if !bytes.Equal(got, want) {
			t.Fatalf("%s differs from the published file", f.Name)
		}
	}
	for _, f := range zr.File {
		if f.Name == "DocScan-rules-bundle.zip" {
			t.Fatal("bundle duplicated in the mirror zip")
		}
	}
	want, _ := os.ReadFile(filepath.Join(d, "share", "DocScan-rules-bundle.zip"))
	if b := get(t, ts, "/release/download?ws=org&v=v1.0.1&file=DocScan-rules-bundle.zip"); b != string(want) {
		t.Fatal("bundle download differs")
	}
	for _, bad := range []string{"../../hive.db", "hive.yaml", ""} {
		resp, _ := sessions[ts.URL].c.Get(ts.URL + "/release/download?ws=org&v=v1.0.1&file=" + url.QueryEscape(bad))
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 && !strings.Contains(string(b), "unknown file") {
			t.Fatalf("file %q served", bad)
		}
	}
	s.app.Auth.Add("ed", auth.Editor, "the editor password")
	ed := login(t, s, ts, "ed", "the editor password", "")
	if resp, _ := ed.c.Get(ts.URL + "/release/download?ws=org&v=v1.0.1&file=mirror"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("editor download: %d", resp.StatusCode)
	}
}

func TestLabDupesSettingsPages(t *testing.T) {
	s, ts, d := setup(t)
	for _, p := range []string{"/lab", "/dupes", "/dupes?level=L1", "/settings"} {
		if body := get(t, ts, p); strings.Contains(body, "template:") || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: broken page\n%s", p, body)
		}
	}
	if !s.app.Tools.Configured() {
		return
	}
	clean := filepath.Join(d, "clean")
	os.MkdirAll(clean, 0o755)
	os.WriteFile(filepath.Join(clean, "a.txt"), []byte("vendor-a in a clean letter"), 0o644)
	if code, body, _ := postForm(t, s, ts, "/lab/set/add", url.Values{"id": {"clean"}, "kind": {"clean"}, "path": {clean}}); code != http.StatusSeeOther {
		t.Fatalf("set add %d %s", code, body)
	}
	if code, body, _ := postForm(t, s, ts, "/lab/config", url.Values{"sets": {"clean"}, "mode": {"fast"}}); code != http.StatusSeeOther {
		t.Fatalf("lab config %d %s", code, body)
	}
	if code, body, _ := postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}}); code != http.StatusSeeOther {
		t.Fatalf("build %d %s", code, body)
	}
	if page := get(t, ts, "/release?v=v1.0.1"); !strings.Contains(page, "ще не проганявся") || !strings.Contains(page, "Прогнати лабораторію зараз") ||
		!strings.Contains(page, "disabled>Опублікувати в share") {
		t.Fatalf("release page does not ask for the lab:\n%s", page)
	}
	code, body, loc := postForm(t, s, ts, "/lab/run", url.Values{"candidate": {"v1.0.1"}, "baseline": {"none"}})
	if code != http.StatusSeeOther {
		t.Fatalf("lab run %d %s", code, body)
	}
	rep := get(t, ts, loc)
	if !strings.Contains(rep, "G2") || !strings.Contains(rep, "Vendor_A") {
		t.Fatalf("report:\n%s", rep)
	}
	// збирання з «одразу прогнати лабораторію» — реліз готовий до публікації без окремих кроків
	if code, body, _ := postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}, "lab": {"on"}}); code != http.StatusSeeOther {
		t.Fatalf("build+lab %d %s", code, body)
	}
	if page := get(t, ts, "/release?v=v1.0.1"); strings.Contains(page, "Прогнати лабораторію зараз") || !strings.Contains(page, ">Опублікувати в share") || strings.Contains(page, "disabled>Опублікувати в share") {
		t.Fatalf("lab after build did not make the release ready:\n%s", page)
	}
	_, body, _ = postForm(t, s, ts, "/verify", url.Values{"path": {filepath.Join(d, "data", "out", "org", "v1.0.1")}})
	if !strings.Contains(body, "R03") || !strings.Contains(body, "PASS") {
		t.Fatalf("verify:\n%s", body)
	}
	_, body, _ = postForm(t, s, ts, "/reproduce", url.Values{"v": {"v1.0.1"}})
	if !strings.Contains(body, "not a published release") {
		t.Fatalf("reproduce of an unpublished release:\n%s", body)
	}
	if code, _, _ := postForm(t, s, ts, "/target/delete", url.Values{"id": {"share"}}); code != http.StatusSeeOther {
		t.Fatalf("target delete %d", code)
	}
	if strings.Contains(get(t, ts, "/settings"), "/share") {
		t.Fatal("target not deleted")
	}
}

func TestVendorPageWithoutGenerator(t *testing.T) {
	_, ts, _ := setup(t)
	body := get(t, ts, "/vendor")
	if !strings.Contains(body, "ще немає вендорних джерел") || strings.Contains(body, "template:") {
		t.Fatalf("vendor page:\n%s", body)
	}
}

func TestServerRolesTOTPKeystoreFourEyes(t *testing.T) {
	s, ts, d := setup(t)
	adm := sessions[ts.URL]
	// користувачі різних ролей — через сторінку адміністратора
	for _, u := range [][2]string{{"viewer1", "viewer"}, {"editor1", "editor"}, {"reviewer1", "reviewer"}, {"publisher1", "publisher"}} {
		if code, body, _ := postAs(t, adm, ts, "/users/add", url.Values{"name": {u[0]}, "role": {u[1]}, "password": {"a temporary password"}}); code != http.StatusSeeOther {
			t.Fatalf("add %s: %d %s", u[0], code, body)
		}
	}
	viewer := login(t, s, ts, "viewer1", "a temporary password", "")
	editor := login(t, s, ts, "editor1", "a temporary password", "")
	// переглядач бачить, але не змінює
	resp, _ := viewer.c.Get(ts.URL + "/library?ws=org")
	if resp.StatusCode != 200 {
		t.Fatalf("viewer GET %d", resp.StatusCode)
	}
	if code, _, _ := postAs(t, viewer, ts, "/decide", url.Values{"origin": {"docscan-rules"}, "file": {"general/a.yar"}, "name": {"Vendor_B"}, "status": {"drop"}, "reason": {"x"}}); code != http.StatusForbidden {
		t.Fatalf("viewer decided: %d", code)
	}
	if code, _, _ := postAs(t, editor, ts, "/users/add", url.Values{"name": {"x2"}, "role": {"admin"}, "password": {"a temporary password"}}); code != http.StatusForbidden {
		t.Fatalf("editor added a user: %d", code)
	}
	if code, _, _ := postAs(t, editor, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"share"}, "confirm": {"v1.0.1"}}); code != http.StatusForbidden {
		t.Fatalf("editor published: %d", code)
	}
	// невідомий маршрут POST — лише адміністратор
	if code, _, _ := postAs(t, editor, ts, "/no/such/action", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("unknown POST for an editor: %d", code)
	}
	// неправильний пароль
	if c := login(t, s, ts, "editor1", "wrong password!!", ""); !strings.HasPrefix(c.csrf, "login failed") {
		t.Fatal("wrong password accepted")
	}
	// TOTP через профіль
	page := get(t, ts, "/profile")
	m := regexp.MustCompile(`name="secret" value="([A-Z2-7]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no TOTP secret:\n%s", page)
	}
	code6, _ := auth.TOTPCode(m[1], time.Now().Unix()/30)
	if c, body, _ := postAs(t, adm, ts, "/profile/totp", url.Values{"secret": {m[1]}, "code": {code6}, "current": {"the admin password"}}); c != http.StatusSeeOther {
		t.Fatalf("enable TOTP: %d %s", c, body)
	}
	if c := login(t, s, ts, "admin", "the admin password", ""); !strings.HasPrefix(c.csrf, "login failed") || !strings.Contains(c.csrf, "one-time code") {
		t.Fatalf("no TOTP asked: %s", c.csrf)
	}
	next, _ := auth.TOTPCode(m[1], time.Now().Unix()/30+1) // наступний крок (поточний уже використано)
	if c := login(t, s, ts, "admin", "the admin password", next); strings.HasPrefix(c.csrf, "login failed") {
		t.Fatalf("TOTP login failed: %s", c.csrf)
	}
	// сховище ключів і ключ простору в ньому — через веб
	if c, body, _ := postAs(t, adm, ts, "/keys/init", url.Values{"passphrase": {"the keystore passphrase"}, "passphrase2": {"the keystore passphrase"}}); c != http.StatusSeeOther {
		t.Fatalf("keystore init %d %s", c, body)
	}
	if c, body, _ := postAs(t, adm, ts, "/key/new", url.Values{"kind": {"rules"}, "ref": {"hive:org-rules"}, "keystore_password": {"the keystore passphrase"}}); c != 200 || !strings.Contains(body, "Секрет записано") {
		t.Fatalf("key in keystore: %d %s", c, body)
	}
	b, _ := os.ReadFile(filepath.Join(d, "data", "keys", "org-rules.json"))
	if !strings.Contains(string(b), `"kind": "ed25519-seed"`) {
		t.Fatalf("keystore file:\n%s", b)
	}
	if !s.app.Tools.Configured() {
		return
	}
	// «чотири ока»: увімкнути, editor збирає, publisher публікує
	w, _ := s.app.WS("org")
	w.Cfg.FourEyes = true
	w.SaveConfig()
	w.Commit("four eyes", "admin")
	if c, body, _ := postAs(t, editor, ts, "/build", url.Values{"bump": {"patch"}}); c != http.StatusBadRequest || !strings.Contains(body, "passphrase") {
		t.Fatalf("build without the keystore passphrase: %d", c)
	}
	if c, body, _ := postAs(t, editor, ts, "/build", url.Values{"bump": {"patch"}, "keystore_password": {"the keystore passphrase"}}); c != http.StatusSeeOther {
		t.Fatalf("build %d %s", c, body)
	}
	pub := login(t, s, ts, "publisher1", "a temporary password", "")
	if c, body, _ := postAs(t, pub, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"share"}, "confirm": {"v1.0.1"}}); c != http.StatusSeeOther {
		t.Fatalf("publisher publish: %d %s", c, body)
	}
	rel := get(t, ts, "/release?ws=org&v=v1.0.1")
	if !strings.Contains(rel, "editor1") {
		t.Fatal("builder not shown")
	}
	// той, хто збирав, не схвалює
	ed2 := login(t, s, ts, "editor1", "a temporary password", "")
	s.app.Auth.SetRole("editor1", auth.Reviewer)
	if c, body, _ := postAs(t, ed2, ts, "/approve", url.Values{"v": {"v1.0.1"}, "note": {"mine"}}); c != http.StatusBadRequest || !strings.Contains(body, "another person") {
		t.Fatalf("builder approved: %d", c)
	}
}

func TestServeRefusals(t *testing.T) {
	a, err := hive.Open(t.TempDir(), yaraexec.Tools{})
	if err != nil {
		t.Fatal(err)
	}
	if err := Serve(a, Options{Listen: "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "first admin") {
		t.Fatalf("no users: %v", err)
	}
	a.Auth.Add("admin", auth.Admin, "the admin password")
	if err := Serve(a, Options{Listen: "0.0.0.0:0"}); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("plain HTTP on the network: %v", err)
	}
}

// Регресія (Firefox): сторінку входу відкрито двічі (дві вкладки / повторне завантаження) — форма з першої
// вкладки має працювати.
func TestLoginTwoTabs(t *testing.T) {
	_, ts, _ := setup(t)
	c := newClient()
	page := func() string {
		resp, _ := c.Get(ts.URL + "/login")
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return preRe.FindStringSubmatch(string(b))[1]
	}
	first := page()
	second := page()
	if first != second {
		t.Fatalf("each login page gets its own token: %s vs %s", first, second)
	}
	resp, _ := c.PostForm(ts.URL+"/login", url.Values{"pre": {first}, "name": {"admin"}, "password": {"the admin password"}, "next": {"/"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login from the first tab: %d", resp.StatusCode)
	}
}

// Регресія: посилання зі сторінок мають відкриватися (раніше шлях з «/» кодувався двічі: critical%252Fzsu.yar).
func TestLinksFromPagesOpen(t *testing.T) {
	s, ts, _ := setup(t)
	if fs, ok, err := s.app.SaveOwnRule(mustWS(t, s), "critical", "zsu.yar", "rule crit_x { strings: $a = \"службов\" condition: $a }\n", "admin"); !ok || err != nil {
		t.Fatalf("%+v %v", fs, err)
	}
	hrefRe := regexp.MustCompile(`href="(/(?:rule|own/edit)\?[^"]+)"`)
	seen := 0
	for _, page := range []string{"/library?ws=org", "/library?ws=org&kind=critical", "/own?ws=org"} {
		for _, m := range hrefRe.FindAllStringSubmatch(get(t, ts, page), -1) {
			link := strings.ReplaceAll(m[1], "&amp;", "&")
			if strings.Contains(link, "%25") {
				t.Errorf("%s: double-escaped link %s", page, link)
			}
			get(t, ts, link) // 200, інакше тест падає
			seen++
		}
	}
	if seen < 3 {
		t.Fatalf("only %d links checked", seen)
	}
	// посилання «відкрити в редакторі» зі сторінки критичного правила
	body := get(t, ts, "/rule?ws=org&origin=critical&file=critical%2Fzsu.yar&name=crit_x")
	m := regexp.MustCompile(`href="(/own/edit\?[^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no editor link")
	}
	if !strings.Contains(get(t, ts, strings.ReplaceAll(m[1], "&amp;", "&")), "crit_x") {
		t.Fatal("editor did not open the file")
	}
}

func mustWS(t *testing.T, s *Server) *workspace.WS {
	w, err := s.app.WS("org")
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestDocsPageAndHelpLinks(t *testing.T) {
	_, ts, _ := setup(t)
	body := get(t, ts, "/docs?ws=org")
	if strings.Contains(body, "template:") || !strings.Contains(body, "Документація") {
		t.Fatalf("docs page:\n%s", body)
	}
	// кожна сторінка веде «? довідкою» на розділ, що існує
	for _, p := range []string{"/", "/sources", "/vendor", "/library", "/own", "/lists", "/dupes", "/lab", "/releases", "/settings", "/keys", "/profile", "/users"} {
		a := docAnchor(p)
		if !strings.Contains(body, `id="`+a+`"`) {
			t.Errorf("%s: no section #%s in the docs", p, a)
		}
		if page := get(t, ts, p+"?ws=org"); !strings.Contains(page, "#"+a+`"`) {
			t.Errorf("%s: no help link to #%s", p, a)
		}
	}
}

// Додати файли в наявний набір через веб: кілька за раз, лише для читання, оригінальна тека не змінюється;
// viewer не може; прибрати можна.
func TestLabSetAddFiles(t *testing.T) {
	s, ts, d := setup(t)
	mal := filepath.Join(d, "mal")
	os.MkdirAll(mal, 0o755)
	os.WriteFile(filepath.Join(mal, "s1.bin"), []byte("xx"), 0o644)
	if code, body, _ := postForm(t, s, ts, "/lab/set/add", url.Values{"id": {"malware"}, "kind": {"malware"}, "path": {mal}}); code != http.StatusSeeOther {
		t.Fatalf("set add %d %s", code, body)
	}
	upload := func(cl *client, files map[string]string) (int, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("csrf", cl.csrf)
		mw.WriteField("ws", "org")
		mw.WriteField("id", "malware")
		for n, c := range files {
			fw, _ := mw.CreateFormFile("file", n)
			fw.Write([]byte(c))
		}
		mw.Close()
		resp, err := cl.c.Post(ts.URL+"/lab/set/files", mw.FormDataContentType(), &buf)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	if code, body := upload(sessions[ts.URL], map[string]string{"miner.exe": "MZ miner", `C:\temp\drop.dll`: "MZ dll"}); code != http.StatusSeeOther {
		t.Fatalf("upload %d %s", code, body)
	}
	added := filepath.Join(d, "data", "lab", "added", "malware")
	for _, n := range []string{"miner.exe", "drop.dll"} {
		fi, err := os.Stat(filepath.Join(added, n))
		if err != nil || fi.Mode().Perm() != 0o400 {
			t.Fatalf("%s: %v %v", n, err, fi)
		}
	}
	if ents, _ := os.ReadDir(mal); len(ents) != 1 {
		t.Fatal("original folder changed")
	}
	page := get(t, ts, "/lab")
	if !strings.Contains(page, "miner.exe") || !strings.Contains(page, "додано через веб: 2") {
		t.Fatalf("lab page does not list added files:\n%s", page)
	}
	sets, _ := s.app.DB.LabSets()
	if sets[0].Files != 3 {
		t.Fatalf("inventory %d", sets[0].Files)
	}
	// той самий вміст — без змін; інший вміст під тим самим ім'ям — відмова; недозволені імена
	if code, _ := upload(sessions[ts.URL], map[string]string{"miner.exe": "MZ miner"}); code != http.StatusSeeOther {
		t.Fatal("same file again refused")
	}
	if code, _ := upload(sessions[ts.URL], map[string]string{"miner.exe": "other"}); code == http.StatusSeeOther {
		t.Fatal("other content under the same name accepted")
	}
	for _, n := range []string{".hidden", "expected.tsv", "../../x"} {
		upload(sessions[ts.URL], map[string]string{n: "x"})
	}
	if ents, _ := os.ReadDir(added); len(ents) != 3 { // miner.exe, drop.dll і «../../x», обрізане до x у теці набору
		t.Fatalf("bad names written: %v", ents)
	}
	if _, err := os.Stat(filepath.Join(d, "data", "lab", "x")); err == nil {
		t.Fatal("path traversal")
	}
	// viewer — ні
	s.app.Auth.Add("viewer", auth.Viewer, "the viewer password")
	v := login(t, s, ts, "viewer", "the viewer password", "")
	if code, _ := upload(v, map[string]string{"v.exe": "x"}); code != http.StatusForbidden {
		t.Fatalf("viewer upload: %d", code)
	}
	// прибрати
	if code, body, _ := postForm(t, s, ts, "/lab/set/file/remove", url.Values{"id": {"malware"}, "name": {"drop.dll"}}); code != http.StatusSeeOther {
		t.Fatalf("remove %d %s", code, body)
	}
	if _, err := os.Stat(filepath.Join(added, "drop.dll")); err == nil {
		t.Fatal("not removed")
	}
	// прибрати набір — разом з доданими
	postForm(t, s, ts, "/lab/set/remove", url.Values{"id": {"malware"}})
	if _, err := os.Stat(added); err == nil {
		t.Fatal("added files left after the set was removed")
	}
}

// Редакції у веб: сторінка, збереження набору, ціль, збирання, сторінка релізу, публікація в публічну ціль лише
// з окремою позначкою, завантаження пакета редакції.
func TestEditionsWeb(t *testing.T) {
	s, ts, d := setup(t)
	if body := get(t, ts, "/editions?ws=org"); !strings.Contains(body, "Повна") || !strings.Contains(body, "за замовчуванням") {
		t.Fatalf("editions page:\n%s", body)
	}
	v := url.Values{"n": {"3"},
		"e0_id": {"full"}, "e0_title": {"Повна"}, "e0_rules": {"on"}, "e0_own": {"on"}, "e0_critical": {"on"}, "e0_white": {"on"}, "e0_black": {"on"},
		"e1_id": {"vendor"}, "e1_title": {"Лише джерела"}, "e1_desc": {"без нічого свого"}, "e1_rules": {"on"},
		"e2_id": {""}}
	if code, body, _ := postForm(t, s, ts, "/editions/save", v); code != http.StatusSeeOther {
		t.Fatalf("save %d %s", code, body)
	}
	ws, _ := s.app.WS("org")
	if len(ws.Cfg.Editions) != 2 || ws.Cfg.Editions[1].Description != "без нічого свого" {
		t.Fatalf("saved %+v", ws.Cfg.Editions)
	}
	v.Set("e1_own", "on")
	v.Set("e1_rules", "")
	v.Set("e1_black", "on")
	if _, body, _ := postForm(t, s, ts, "/editions/save", v); !strings.Contains(body, "need the rules package") {
		t.Fatalf("own without rules accepted:\n%s", body)
	}
	bare := filepath.Join(d, "pollen.git")
	if _, err := (&gitx.Repo{}).Run("init", "-q", "--bare", bare); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := postForm(t, s, ts, "/target/add", url.Values{"id": {"pollen"}, "kind": {"editions-branch"}, "repo": {bare}, "branch": {"main"}, "public": {"on"}, "editions": {"full, vendor"}}); code != http.StatusSeeOther {
		t.Fatalf("target %d %s", code, body)
	}
	if !s.app.Tools.Configured() {
		return
	}
	if code, body, _ := postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}}); code != http.StatusSeeOther {
		t.Fatalf("build %d %s", code, body)
	}
	page := get(t, ts, "/release?ws=org&v=v1.0.1")
	if !strings.Contains(page, "Лише джерела") || !strings.Contains(page, "edition=vendor&amp;file=mirror") {
		t.Fatalf("release page without editions:\n%s", page)
	}
	// підтвердження: публічна ціль + дані організації — без позначки не публікується
	_, body, _ := postForm(t, s, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"pollen"}, "confirm": {"v1.0.1"}})
	if !strings.Contains(body, "ПУБЛІЧНА") || !strings.Contains(body, `name="ack_public"`) {
		t.Fatalf("no public confirmation:\n%s", body)
	}
	if out, _ := (&gitx.Repo{Dir: bare, Bare: true}).Run("branch", "--list"); strings.TrimSpace(out) != "" {
		t.Fatal("published without the acknowledgement")
	}
	if code, body, _ := postForm(t, s, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"pollen"}, "confirm": {"v1.0.1"}, "ack_public": {"on"}}); code != http.StatusSeeOther {
		t.Fatalf("publish %d %s", code, body)
	}
	r := &gitx.Repo{Dir: bare, Bare: true}
	for _, p := range []string{"README.md", "full/rules-manifest.json", "full/whitelist.json", "vendor/rules-manifest.json"} {
		if b, _ := r.Show("main", p); b == nil {
			t.Fatalf("%s not published", p)
		}
	}
	if b, _ := r.Show("main", "vendor/whitelist.json"); b != nil {
		t.Fatal("vendor edition got the whitelist")
	}
	// завантаження пакета редакції
	z := get(t, ts, "/release/download?ws=org&v=v1.0.1&edition=vendor&file=mirror")
	zr, err := zip.NewReader(strings.NewReader(z), int64(len(z)))
	if err != nil || len(zr.File) != 3 {
		t.Fatalf("edition download: %v", err)
	}
}

// Токен запису цілі — зі сховища ключів: після «Ключі → Токен» він є у списку форми цілі; наявній цілі його
// можна призначити (і прибрати).
func TestTargetTokenFromKeystore(t *testing.T) {
	s, ts, d := setup(t)
	if body := get(t, ts, "/keys"); !strings.Contains(body, "Що з'явиться після цього") {
		t.Fatal("keys page does not explain the token form")
	}
	pass := "the keystore passphrase"
	if c, body, _ := postForm(t, s, ts, "/keys/init", url.Values{"passphrase": {pass}, "passphrase2": {pass}}); c != http.StatusSeeOther {
		t.Fatalf("init %d %s", c, body)
	}
	if c, body, _ := postForm(t, s, ts, "/keys/token", url.Values{"name": {"pollen-push"}, "value": {"ghp_secret_value"}, "keystore_password": {pass}}); c != http.StatusSeeOther {
		t.Fatalf("token %d %s", c, body)
	}
	if home := get(t, ts, "/?ws=org"); !strings.Contains(home, "<option>hive:pollen-push</option>") || strings.Contains(home, "ghp_secret_value") {
		t.Fatal("token not offered in the target form (or its value shown)")
	}
	postForm(t, s, ts, "/target/add", url.Values{"id": {"pollen"}, "kind": {"editions-branch"}, "repo": {filepath.Join(d, "p.git")}, "branch": {"main"}})
	if c, body, _ := postForm(t, s, ts, "/target/token", url.Values{"id": {"pollen"}, "token": {"hive:pollen-push"}}); c != http.StatusSeeOther {
		t.Fatalf("set token %d %s", c, body)
	}
	ws, _ := s.app.WS("org")
	if tg, _ := ws.Target("pollen"); tg.Token != "hive:pollen-push" {
		t.Fatalf("token %q", tg.Token)
	}
	if _, body, _ := postForm(t, s, ts, "/target/token", url.Values{"id": {"pollen"}, "token_other": {"nonsense"}}); !strings.Contains(body, "secret ref") {
		t.Fatalf("bad ref accepted:\n%s", body)
	}
}

// Стрічки: вікно YAML (адмін), ключ abuse.ch одним кроком (прив'язка + дозвіл розкладу), розклад.
func TestFeedsWeb(t *testing.T) {
	s, ts, _ := setup(t)
	dead := "http://127.0.0.1:1"
	s.app.FeedEndpoints = &feeds.Endpoints{MalwareBazaar: dead + "/{KEY}", ThreatFox: dead + "/{KEY}", URLhaus: dead, CIRCL: dead, YARAForge: dead}
	if body := get(t, ts, "/feeds?ws=org"); !strings.Contains(body, "Стрічки відомого ШПЗ") || !strings.Contains(body, "auth_key: hive:abuse_ch") {
		t.Fatalf("feeds page:\n%s", body)
	}
	yml := "enabled: true\nschedule: \"03:00\"\nauth_key: abuse_ch\nknown_good: true\ndays: 90\nexceptions:\n  " + strings.Repeat("ab", 32) + ": \"FP: our tool\"\n"
	if code, body, _ := postForm(t, s, ts, "/feeds/save", url.Values{"yaml": {yml}}); code != http.StatusSeeOther {
		t.Fatalf("save %d %s", code, body)
	}
	ws, _ := s.app.WS("org")
	if f := ws.Cfg.Feeds; f == nil || !f.Enabled || f.Days != 90 || f.AuthKey != "hive:abuse_ch" || f.Exceptions[strings.Repeat("ab", 32)] != "FP: our tool" {
		t.Fatalf("saved %+v", ws.Cfg.Feeds)
	}
	if _, body, _ := postForm(t, s, ts, "/feeds/save", url.Values{"yaml": {"enabled: true\nschedule: 25:00\nauth_key: x\n"}}); !strings.Contains(body, "HH:MM") {
		t.Fatalf("bad schedule accepted:\n%s", body)
	}
	if _, body, _ := postForm(t, s, ts, "/feeds/save", url.Values{"yaml": {"enabled: true\nshedule: \"03:00\"\n"}}); !strings.Contains(body, "shedule") {
		t.Fatalf("typo accepted:\n%s", body)
	}
	if body := get(t, ts, "/feeds?ws=org"); !strings.Contains(body, "немає в сховищі") {
		t.Fatalf("missing key not shown:\n%s", body)
	}
	// розклад: ключа немає — запуск у журналі як помилка
	today := time.Now().UTC() // запуск записується справжнім часом — «сьогодні» має збігатися
	ran := s.scheduleTick(time.Date(today.Year(), today.Month(), today.Day(), 23, 58, 0, 0, time.UTC))
	if len(ran) != 1 {
		t.Fatalf("scheduled runs %v", ran)
	}
	if run, _ := s.app.DB.FeedRunByID(ran[0]); run == nil || run.Trigger != "schedule" || run.Result == "ok" {
		t.Fatalf("run %+v", run)
	}
	if again := s.scheduleTick(time.Date(today.Year(), today.Month(), today.Day(), 23, 59, 0, 0, time.UTC)); len(again) != 0 {
		t.Fatal("ran twice a day")
	}
	if body := get(t, ts, "/feeds/run/view?ws=org&id="+strconv.FormatInt(ran[0], 10)); !strings.Contains(body, "abuse.ch") {
		t.Fatalf("run view:\n%s", body)
	}
	// «Запустити зараз» — у фоні, одразу сторінка прогресу; після завершення — посилання на журнал
	code, _, loc := postForm(t, s, ts, "/feeds/run", url.Values{"dry": {"on"}})
	if code != http.StatusSeeOther || !strings.Contains(loc, "/feeds/progress") {
		t.Fatalf("run: %d %s", code, loc)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if j := s.currentJob("org"); j != nil && j.view().Done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background run did not finish")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if body := get(t, ts, "/feeds/progress?ws=org"); !strings.Contains(body, "Журнал запуску #") || !strings.Contains(body, "почато") {
		t.Fatalf("progress page:\n%s", body)
	}
	// ключ одним кроком: сховище, прив'язка до стрічок, дозвіл розкладу
	pass := "correct horse battery staple"
	if err := s.app.Keys.Init([]byte(pass)); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := postForm(t, s, ts, "/keys/token", url.Values{"name": {"abuse_ch"}, "value": {"KEY-1"}, "use": {"abuse.ch"}, "auto": {"on"}, "keystore_password": {pass}}); code != http.StatusSeeOther {
		t.Fatalf("token %d %s", code, body)
	}
	if body := get(t, ts, "/keys?ws=org"); !strings.Contains(body, "дозволено") || !strings.Contains(body, "abuse.ch Auth-Key") {
		t.Fatalf("keys page:\n%s", body)
	}
	if body := get(t, ts, "/feeds?ws=org"); strings.Contains(body, "немає в сховищі") || strings.Contains(body, "не дозволено") {
		t.Fatalf("key still not ready:\n%s", body)
	}
	if v, err := secrets.Get("hive:abuse_ch", nil); err != nil || string(v) != "KEY-1" {
		t.Fatalf("schedule cannot open the key: %q %v", v, err)
	}
	if code, _, _ := postForm(t, s, ts, "/keys/deny", url.Values{"name": {"abuse_ch"}}); code != http.StatusSeeOther {
		t.Fatal("deny")
	}
	if body := get(t, ts, "/feeds?ws=org"); !strings.Contains(body, "не дозволено") {
		t.Fatalf("denied key not shown:\n%s", body)
	}
}

// Дзеркало: лише з токеном читання цілі; ціль без токена не роздається; вихід за теку, приховані файли — ні.
func TestMirror(t *testing.T) {
	s, ts, d := setup(t)
	share := filepath.Join(d, "share") // ціль share (folder) із setup
	os.MkdirAll(filepath.Join(share, "full"), 0o755)
	os.WriteFile(filepath.Join(share, "full", "rules-manifest.json"), []byte(`{"v":1}`), 0o644)
	os.WriteFile(filepath.Join(share, "full", ".x.tmp"), []byte("tmp"), 0o644)
	os.WriteFile(filepath.Join(d, "secret.txt"), []byte("no"), 0o644)
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(p, auth string) (int, string) {
		req, _ := http.NewRequest("GET", ts.URL+p, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	seclogFile := filepath.Join(d, "security.log")
	if err := seclog.Setup(seclog.Config{File: seclogFile, Host: "test"}); err != nil {
		t.Fatal(err)
	}
	f := "/mirror/share/full/rules-manifest.json"
	if c, _ := get(f, ""); c != 404 { // ціль без токена — закрита
		t.Fatalf("no token on the target: %d", c)
	}
	t.Setenv("HIVE_TEST_MIRROR", "read-token-123")
	ws, _ := s.app.WS("org")
	if err := s.app.SetTargetPCsToken(ws, "share", "env:HIVE_TEST_MIRROR", "t"); err != nil {
		t.Fatal(err)
	}
	if c, _ := get(f, ""); c != 401 {
		t.Fatalf("without a token: %d", c)
	}
	if c, _ := get(f, "token wrong"); c != 401 {
		t.Fatalf("wrong token: %d", c)
	}
	if c, b := get(f, "token read-token-123"); c != 200 || b != `{"v":1}` {
		t.Fatalf("token: %d %q", c, b)
	}
	if c, _ := get(f, "Bearer read-token-123"); c != 200 {
		t.Fatalf("bearer: %d", c)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/mirror/share/full/", nil)
	req.SetBasicAuth("pc", "read-token-123")
	if resp, err := plain.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("basic: %v", err)
	}
	if c, b := get("/mirror/", "token read-token-123"); c != 200 || !strings.Contains(b, "share/") {
		t.Fatalf("index: %d %s", c, b)
	}
	if c, _ := get("/mirror/", ""); c != 401 {
		t.Fatalf("index without a token: %d", c)
	}
	// посилання на теку поза ціллю — ні
	os.Symlink(d, filepath.Join(share, "full", "out"))
	if c, _ := get("/mirror/share/full/out/secret.txt", "token read-token-123"); c == 200 {
		t.Fatal("followed a symlinked folder out of the target")
	}
	for _, p := range []string{"/mirror/share/../secret.txt", "/mirror/share/%2e%2e/secret.txt", "/mirror/share/full/.x.tmp", "/mirror/share/full/missing", "/mirror/share/../../secret.txt"} {
		if c, _ := get(p, "token read-token-123"); c == 200 {
			t.Fatalf("%s served", p)
		}
	}
	// журнал безпеки: невдалі токени — події mirror.denied (сам токен — ніколи)
	if lg, _ := os.ReadFile(seclogFile); !strings.Contains(string(lg), `"hive_event":"mirror.denied"`) || strings.Contains(string(lg), "read-token-123") || strings.Contains(string(lg), "wrong\"") {
		t.Fatalf("security log: %s", lg)
	}
	// стан дзеркал: тека є і не порожня, токен читається -> /healthz 200; тека зникла -> mirror.unhealthy і 503
	s.checkMirrors(time.Now())
	if c, b := get("/healthz", ""); c != 200 || strings.TrimSpace(b) != "ok" {
		t.Fatalf("healthz: %d %q", c, b)
	}
	os.Rename(share, share+".gone")
	s.checkMirrors(time.Now())
	if c, _ := get("/healthz", ""); c != 503 {
		t.Fatalf("healthz with a broken mirror: %d", c)
	}
	if lg, _ := os.ReadFile(seclogFile); !strings.Contains(string(lg), `"hive_event":"mirror.unhealthy"`) {
		t.Fatalf("no mirror.unhealthy: %s", lg)
	}
	os.Rename(share+".gone", share)
	s.checkMirrors(time.Now())
	if lg, _ := os.ReadFile(seclogFile); !strings.Contains(string(lg), `"hive_event":"mirror.recovered"`) {
		t.Fatalf("no mirror.recovered: %s", lg)
	}
	// перебір токена: після 20 невдалих спроб — 429 навіть для правильного
	for i := 0; i < 20; i++ {
		get(f, "token wrong")
	}
	if c, _ := get(f, "token read-token-123"); c != http.StatusTooManyRequests {
		t.Fatalf("after 20 wrong tokens: %d", c)
	}
}

// Дії — лише POST (з роллю і CSRF): GET-запит на дію відхиляється, нічого не змінюється.
func TestActionsNeedPOST(t *testing.T) {
	s, ts, _ := setup(t)
	users := func() int { l, _ := s.app.Auth.List(); return len(l) }
	before := users()
	for _, p := range []string{
		"/users/add?name=evil&role=admin&password=evil-password-123",
		"/users/role?name=admin&role=viewer",
		"/keys/token?name=x&value=y&use=read:share",
		"/keys/allow?name=x", "/lists/add?kind=white&path=C:%5Cx.exe", "/build", "/logout",
	} {
		resp, err := sessions[ts.URL].c.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: %d, want 405", p, resp.StatusCode)
		}
	}
	if got := users(); got != before {
		t.Fatalf("users %d -> %d", before, got)
	}
}

func TestWorkspaceTransfer(t *testing.T) {
	s, ts, d := setup(t)
	// тест із файлом у сховищі — має переїхати разом з файлом
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	postForm(t, s, ts, "/own/save", url.Values{"new": {"1"}, "kind": {"org"}, "name": {"inc"}, "text": {"rule ORG_X { strings: $a = \"inc-marker\" condition: $a }"}, "action": {"save"}})
	for k, v := range map[string]string{"csrf": sessions[ts.URL].csrf, "ws": "org", "kind": "org", "name": "inc.yar", "rule": "ORG_X", "expect": "match", "sample_kind": "document"} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "doc.txt")
	fw.Write([]byte("hello inc-marker"))
	mw.Close()
	if resp, err := sessions[ts.URL].c.Post(ts.URL+"/own/test/add", mw.FormDataContentType(), &buf); err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("test add: %v", err)
	}
	postForm(t, s, ts, "/lists/add", url.Values{"kind": {"white"}, "path": {`C:\Program Files\App\app.exe`}, "comment": {"app"}})
	// стрічки: накопичені хеші й кеш CIRCL — теж переїжджають
	org, _ := s.app.WS("org")
	org.Cfg.Feeds = &workspace.Feeds{Enabled: true}
	org.SaveConfig()
	sha := strings.Repeat("ab", 32)
	s.app.DB.PutFeedSamples([]store.FeedSample{{SHA256: sha, Source: "malwarebazaar", Family: "x", FirstSeen: time.Now()}})
	s.app.DB.PutKnownVerdicts(map[string]bool{strings.Repeat("cd", 32): true})
	// експорт
	v := url.Values{"csrf": {sessions[ts.URL].csrf}, "ws": {"org"}}
	resp, err := sessions[ts.URL].c.PostForm(ts.URL+"/ws/export", v)
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("export: %v %d", err, resp.StatusCode)
	}
	arch, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// новий простір і імпорт
	if _, err := s.app.CreateWS(workspace.Config{Name: "copy", Visibility: "private"}, "t"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(get(t, ts, "/vendor?ws=copy"), "Перенести простір") {
		t.Fatal("empty workspace offers no import")
	}
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	mw.WriteField("csrf", sessions[ts.URL].csrf)
	mw.WriteField("ws", "copy")
	fw, _ = mw.CreateFormFile("archive", "ws.tar.gz")
	fw.Write(arch)
	mw.Close()
	resp, err = sessions[ts.URL].c.Post(ts.URL+"/ws/import", mw.FormDataContentType(), &buf)
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("import: %v %d %s", err, resp.StatusCode, b)
	}
	dst := filepath.Join(d, "data", "workspaces", "copy")
	for _, f := range []string{"lists/whitelist.json", "rules/org/inc.yar", "tests.yaml"} {
		a, _ := os.ReadFile(filepath.Join(d, "data", "workspaces", "org", f))
		b, err := os.ReadFile(filepath.Join(dst, f))
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("%s not transferred: %v", f, err)
		}
	}
	// хеші стрічок — у базі (тут та сама база: перевіряємо, що імпорт їх прийняв і простір отримав налаштування)
	ws, _ := s.app.WS("copy")
	if ws.Cfg.Feeds == nil || !ws.Cfg.Feeds.Enabled {
		t.Fatal("feeds config not transferred")
	}
	if xs, _ := s.app.DB.FeedSamples(time.Time{}, []string{"malwarebazaar"}); len(xs) != 1 || xs[0].SHA256 != sha {
		t.Fatalf("feed samples: %v", xs)
	}
	if ws.Cfg.RulesKey.Public != "" || len(ws.Cfg.Targets) != 0 {
		t.Fatal("keys or targets transferred")
	}
	// підроблений архів (шлях поза простором) — ні
	var bad bytes.Buffer
	gz := gzip.NewWriter(&bad)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "ws/../../evil", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
	tw.Write([]byte("x"))
	tw.Close()
	gz.Close()
	p := filepath.Join(d, "bad.tar.gz")
	os.WriteFile(p, bad.Bytes(), 0o600)
	if _, _, err := s.app.ImportWS(ws, p, "t"); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func TestCreateWithTemplate(t *testing.T) {
	s, ts, d := setup(t)
	if code, _, _ := postForm(t, s, ts, "/ws/create", url.Values{"name": {"neworg"}, "visibility": {"private"}, "floor": {"v1.0.9"}}); code != http.StatusSeeOther {
		t.Fatalf("create: %d", code)
	}
	dir := filepath.Join(d, "data", "workspaces", "neworg")
	for _, f := range []string{"base/docscan-policy.yar", "vendor/config.yaml", "vendor/selection.txt", "decisions.yaml", "sources/base.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("template file %s: %v", f, err)
		}
	}
	for _, f := range []string{"lists/whitelist.json", "critical/zsu.yar", "tests.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("organisation data in the template: %s", f)
		}
	}
	if body := get(t, ts, "/vendor?ws=neworg"); strings.Contains(body, "Перенести простір") || !strings.Contains(body, "signature-base") {
		t.Fatal("vendor page of a templated workspace")
	}
}
