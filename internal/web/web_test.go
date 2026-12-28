package web

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/gitx"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/controllers"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/views"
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
		if ck.Name == controllers.SessionCookie {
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
	for _, p := range []string{"/", "/sources", "/report", "/rules", "/rules?kind=detection", "/rules?kind=policy", "/rules?kind=critical",
		"/lists", "/settings", "/ws/create"} {
		body := get(t, ts, p)
		if strings.Contains(body, "template:") || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: broken page\n%s", p, body)
		}
	}
	// меню — лише п'ять пунктів, документація в кутку
	home := get(t, ts, "/?ws=org")
	for _, gone := range []string{"/library", "/dupes", "/editions", "/releases", "/vendor"} {
		if strings.Contains(home, `href="`+gone) {
			t.Errorf("menu still links %s", gone)
		}
	}
	for _, m := range []string{"Стан", "Джерела", "Правила", "Винятки", "Налаштування", "документація"} {
		if !strings.Contains(home, m) {
			t.Errorf("menu without %s", m)
		}
	}
	for _, gone := range []string{"/library", "/rule", "/dupes", "/editions", "/releases", "/vendor"} {
		resp, _ := sessions[ts.URL].c.Get(ts.URL + gone + "?ws=org")
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Errorf("%s still served", gone)
		}
	}
	// без токена форми
	code, _, _ := postAs(t, &client{c: sessions[ts.URL].c, csrf: "wrong"}, ts, "/lists/add", url.Values{})
	if code != http.StatusForbidden {
		t.Fatalf("POST without csrf: %d", code)
	}
	// без входу
	anon := newClient()
	resp, _ := anon.Get(ts.URL + "/rules")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("anonymous GET: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = anon.PostForm(ts.URL+"/lists/add", url.Values{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous POST: %d", resp.StatusCode)
	}
}

func TestFlowThroughForms(t *testing.T) {
	s, ts, d := setup(t)
	// критичні правила з тестовим документом (імпорт теки, як docscan-critical)
	importCritical(t, s, d)
	// зразок не в git простору
	ws := filepath.Join(d, "data", "workspaces", "org")
	out, _ := (&gitx.Repo{Dir: ws}).Run("grep", "-l", "inc-marker", "HEAD", "--", "tests.yaml")
	if out != "" {
		t.Fatal("sample content in git")
	}
	// винятки
	code, _, _ := postForm(t, s, ts, "/lists/add", url.Values{"sha256": {strings.Repeat("2", 64)}, "comment": {"our tool"}})
	if code != http.StatusSeeOther {
		t.Fatalf("lists add %d", code)
	}
	code, _, _ = postForm(t, s, ts, "/lists/add", url.Values{"comment": {"no hash"}})
	if code != http.StatusBadRequest {
		t.Fatalf("exception without sha256 accepted: %d", code)
	}
	if page := get(t, ts, "/lists?ws=org"); strings.Contains(page, `name="path"`) || strings.Contains(page, `name="lnk_target"`) {
		t.Fatal("exception form still asks for path / lnk_target")
	}
	_, body, _ := postForm(t, s, ts, "/lists/publish", url.Values{"target": {"lists"}, "confirm": {"no"}})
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
	code, body, loc := postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}})
	if code != http.StatusSeeOther {
		t.Fatalf("build %d %s", code, body)
	}
	page := get(t, ts, loc)
	if !regexp.MustCompile(`v1\.0\.1`).MatchString(page) || !strings.Contains(page, "r-pass") {
		t.Fatalf("release page:\n%s", page)
	}
	_, body, _ = postForm(t, s, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"share"}, "confirm": {"v1.0.0"}})
	if !strings.Contains(body, "Опублікувати") || strings.Contains(body, "Введіть версію") {
		t.Fatal("wrong version sent, but no confirmation page (or it still asks to type the version)")
	}
	if code, body, _ = postForm(t, s, ts, "/publish", url.Values{"v": {"v1.0.1"}, "target": {"share"}}); code != http.StatusSeeOther {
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

func TestSettingsPages(t *testing.T) {
	s, ts, d := setup(t)
	for _, p := range []string{"/settings", "/keys", "/users"} {
		if body := get(t, ts, p); strings.Contains(body, "template:") || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: broken page\n%s", p, body)
		}
	}
	if !s.app.Tools.Configured() {
		return
	}
	if code, body, _ := postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}}); code != http.StatusSeeOther {
		t.Fatalf("build %d %s", code, body)
	}
	if page := get(t, ts, "/release?v=v1.0.1"); !strings.Contains(page, ">Опублікувати в share") || strings.Contains(page, "disabled>Опублікувати в share") {
		t.Fatalf("built release is not ready to publish:\n%s", page)
	}
	_, body, _ := postForm(t, s, ts, "/verify", url.Values{"path": {filepath.Join(d, "data", "out", "org", "v1.0.1")}})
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

func TestSourcesPageWithoutGenerator(t *testing.T) {
	_, ts, _ := setup(t)
	body := get(t, ts, "/sources")
	if !strings.Contains(body, "ще немає генератора") || strings.Contains(body, "template:") {
		t.Fatalf("sources page:\n%s", body)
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
	resp, _ := viewer.c.Get(ts.URL + "/rules?ws=org")
	if resp.StatusCode != 200 {
		t.Fatalf("viewer GET %d", resp.StatusCode)
	}
	if code, _, _ := postAs(t, viewer, ts, "/lists/add", url.Values{"sha256": {strings.Repeat("3", 64)}}); code != http.StatusForbidden {
		t.Fatalf("viewer changed the exceptions: %d", code)
	}
	if code, _, _ := postAs(t, editor, ts, "/cycle/run", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("editor ran the cycle (it publishes): %d", code)
	}
	if code, _, _ := postAs(t, editor, ts, "/settings/auto", url.Values{"enabled": {"on"}}); code != http.StatusForbidden {
		t.Fatalf("editor changed the automation: %d", code)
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
	// новий ключ дозволено розкладу: поля пароля сховища у формах немає; далі — шлях з паролем (дозвіл відкликано)
	if home := get(t, ts, "/?ws=org"); strings.Contains(home, `name="keystore_password"`) {
		t.Fatal("the passphrase field is shown although the signing key is allowed for the schedule")
	}
	if err := s.app.DenySecret("org-rules", "admin"); err != nil {
		t.Fatal(err)
	}
	if home := get(t, ts, "/?ws=org"); !strings.Contains(home, `name="keystore_password"`) {
		t.Fatal("no passphrase field for a key that needs it")
	}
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

// Регресія: посилання зі сторінок мають відкриватися (раніше шлях з «/» кодувався двічі: critical%252Fclassified.yar).
func TestLinksFromPagesOpen(t *testing.T) {
	s, ts, _ := setup(t)
	importCritical(t, s, t.TempDir())
	hrefRe := regexp.MustCompile(`href="(/rules\?[^"]+)"`)
	seen := 0
	for _, page := range []string{"/rules?ws=org", "/rules?ws=org&kind=critical"} {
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
	if body := get(t, ts, "/rules?ws=org&kind=critical&name=classified.yar"); !strings.Contains(body, "службов") {
		t.Fatalf("critical rule page:\n%s", body)
	}
}

// importCritical — критичне правило crit_x (critical/classified.yar) і документ tests/match/doc.txt («inc-marker»), як з
// репозиторію docscan-critical.
func importCritical(t *testing.T, s *Server, dir string) {
	t.Helper()
	repo := filepath.Join(dir, "docscan-critical")
	os.MkdirAll(filepath.Join(repo, "critical"), 0o755)
	os.MkdirAll(filepath.Join(repo, "tests", "match"), 0o755)
	os.WriteFile(filepath.Join(repo, "critical", "classified.yar"), []byte("rule crit_x {\n meta:\n  description = \"x\"\n  category = \"x\"\n  owner = \"x\"\n strings:\n  $a = \"службов\"\n  $b = \"inc-marker\"\n condition:\n  any of them\n}\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "tests", "match", "doc.txt"), []byte("hello inc-marker"), 0o644)
	if _, _, err := s.app.ImportCritical(mustWS(t, s), repo, "admin"); err != nil {
		t.Fatal(err)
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
	for _, p := range []string{"/", "/sources", "/report", "/rules", "/lists", "/settings", "/keys", "/profile", "/users"} {
		a := views.DocAnchor(p)
		if !strings.Contains(body, `id="`+a+`"`) {
			t.Errorf("%s: no section #%s in the docs", p, a)
		}
		if page := get(t, ts, p+"?ws=org"); !strings.Contains(page, "#"+a+`"`) {
			t.Errorf("%s: no help link to #%s", p, a)
		}
	}
}

// Редакції у веб: сторінка, збереження набору, ціль, збирання, сторінка релізу, публікація в публічну ціль лише
// з окремою позначкою, завантаження пакета редакції.
func TestEditionsWeb(t *testing.T) {
	s, ts, d := setup(t)
	bare := filepath.Join(d, "pollen.git")
	if _, err := (&gitx.Repo{}).Run("init", "-q", "--bare", bare); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := postForm(t, s, ts, "/target/add", url.Values{"id": {"pollen"}, "kind": {"editions-branch"}, "repo": {bare}, "branch": {"main"}, "public": {"on"}, "editions": {"full, vendor, lists"}}); code != http.StatusSeeOther {
		t.Fatalf("target %d %s", code, body)
	}
	if !s.app.Tools.Configured() {
		return
	}
	if code, body, _ := postForm(t, s, ts, "/build", url.Values{"bump": {"patch"}}); code != http.StatusSeeOther {
		t.Fatalf("build %d %s", code, body)
	}
	page := get(t, ts, "/release?ws=org&v=v1.0.1")
	if !strings.Contains(page, "Лише правила джерел") || !strings.Contains(page, "edition=vendor&amp;file=mirror") {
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
	for _, p := range []string{"README.md", "full/rules-manifest.json", "lists/whitelist.json", "vendor/rules-manifest.json"} {
		if b, _ := r.Show("main", p); b == nil {
			t.Fatalf("%s not published", p)
		}
	}
	for _, p := range []string{"vendor/whitelist.json", "full/whitelist.json"} {
		if b, _ := r.Show("main", p); b != nil {
			t.Fatalf("%s: a rules edition got the exceptions", p)
		}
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
	if home := get(t, ts, "/settings?ws=org"); !strings.Contains(home, "<option>hive:pollen-push</option>") || strings.Contains(home, "ghp_secret_value") {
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

// Ключ одним кроком (сховище + дозвіл розкладу) і щоденна перевірка YARA-Forge за розкладом — раз на добу.
func TestScheduleAndKeys(t *testing.T) {
	s, ts, _ := setup(t)
	s.app.ForgeEndpoint = "http://127.0.0.1:1"
	today := time.Now().UTC()
	if s.sched.Tick(time.Date(today.Year(), today.Month(), today.Day(), 1, 0, 0, 0, time.UTC)) {
		t.Fatal("forge checked before its hour")
	}
	if !s.sched.Tick(time.Date(today.Year(), today.Month(), today.Day(), 23, 58, 0, 0, time.UTC)) {
		t.Fatal("forge not checked")
	}
	if s.sched.Tick(time.Date(today.Year(), today.Month(), today.Day(), 23, 59, 0, 0, time.UTC)) {
		t.Fatal("forge checked twice a day")
	}
	if strings.Contains(get(t, ts, "/keys?ws=org"), "abuse.ch") {
		t.Fatal("abuse.ch still offered")
	}
	pass := "correct horse battery staple"
	if err := s.app.Keys.Init([]byte(pass)); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := postForm(t, s, ts, "/keys/token", url.Values{"name": {"forge_api"}, "value": {"KEY-1"}, "auto": {"on"}, "keystore_password": {pass}}); code != http.StatusSeeOther {
		t.Fatalf("token %d %s", code, body)
	}
	if body := get(t, ts, "/keys?ws=org"); !strings.Contains(body, "дозволено") {
		t.Fatalf("keys page:\n%s", body)
	}
	if v, err := secrets.Get("hive:forge_api", nil); err != nil || string(v) != "KEY-1" {
		t.Fatalf("schedule cannot open the key: %q %v", v, err)
	}
	if code, _, _ := postForm(t, s, ts, "/keys/deny", url.Values{"name": {"forge_api"}}); code != http.StatusSeeOther {
		t.Fatal("deny")
	}
	if _, err := secrets.Get("hive:forge_api", nil); err == nil {
		t.Fatal("denied key still open to the schedule")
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
	seclogFile := filepath.Join(d, "security.json")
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
	if lg, _ := os.ReadFile(seclogFile); !strings.Contains(string(lg), `"event_type":"mirror.denied"`) || strings.Contains(string(lg), "read-token-123") || strings.Contains(string(lg), "wrong\"") {
		t.Fatalf("security log: %s", lg)
	}
	// стан дзеркал: тека є і не порожня, токен читається -> /healthz 200; тека зникла -> mirror.unhealthy і 503
	s.svc.Mirror.Check(time.Now())
	if c, b := get("/healthz", ""); c != 200 || strings.TrimSpace(b) != "ok" {
		t.Fatalf("healthz: %d %q", c, b)
	}
	os.Rename(share, share+".gone")
	s.svc.Mirror.Check(time.Now())
	if c, _ := get("/healthz", ""); c != 503 {
		t.Fatalf("healthz with a broken mirror: %d", c)
	}
	if lg, _ := os.ReadFile(seclogFile); !strings.Contains(string(lg), `"event_type":"mirror.unhealthy"`) {
		t.Fatalf("no mirror.unhealthy: %s", lg)
	}
	os.Rename(share+".gone", share)
	s.svc.Mirror.Check(time.Now())
	if lg, _ := os.ReadFile(seclogFile); !strings.Contains(string(lg), `"event_type":"mirror.recovered"`) {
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
	// критичне правило з тестовим документом у сховищі — має переїхати разом з файлом
	importCritical(t, s, d)
	var buf bytes.Buffer
	var mw *multipart.Writer
	var fw io.Writer
	postForm(t, s, ts, "/lists/add", url.Values{"sha256": {strings.Repeat("e", 64)}, "comment": {`app (C:\Program Files\App\app.exe)`}})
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
	if !strings.Contains(get(t, ts, "/settings?ws=copy"), "Імпортувати архів простору") {
		t.Fatal("settings offer no import")
	}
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
	for _, f := range []string{"lists/whitelist.json", "critical/classified.yar", "tests.yaml"} {
		a, _ := os.ReadFile(filepath.Join(d, "data", "workspaces", "org", f))
		b, err := os.ReadFile(filepath.Join(dst, f))
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("%s not transferred: %v", f, err)
		}
	}
	ws, _ := s.app.WS("copy")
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
	if _, _, _, err := s.app.ImportWS(ws, p, "t"); err == nil {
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
	for _, f := range []string{"lists/whitelist.json", "critical/classified.yar", "tests.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("organisation data in the template: %s", f)
		}
	}
	if body := get(t, ts, "/sources?ws=neworg"); strings.Contains(body, "ще немає генератора") || !strings.Contains(body, "signature-base") {
		t.Fatal("sources page of a templated workspace")
	}
}

// Заготовки правил на сторінці «Правила» самі проходять контракт DocScan.
func TestRuleTemplatesPassContract(t *testing.T) {
	for _, k := range contract.Kinds {
		name, src := services.RuleTemplate(string(k))
		if src == "" {
			t.Fatalf("%s: no template", k)
		}
		if errs := contract.Errors(contract.CheckFile(k, name, []byte(src))); len(errs) > 0 {
			t.Errorf("%s template: %v", k, errs)
		}
	}
}

// Правила, автоматика і цикл — через форми.
func TestRulesAutomationCycleWeb(t *testing.T) {
	s, ts, _ := setup(t)
	if body := get(t, ts, "/rules?ws=org&kind=detection"); !strings.Contains(body, "ORG_Example_Dropper") || !strings.Contains(body, `formaction="/rules/check"`) {
		t.Fatalf("new detection rule form:\n%s", body)
	}
	if code, _, _ := postForm(t, s, ts, "/settings/auto", url.Values{"enabled": {"on"}, "schedule": {"25:00"}}); code != http.StatusBadRequest {
		t.Fatalf("bad schedule accepted: %d", code)
	}
	if code, body, _ := postForm(t, s, ts, "/settings/auto", url.Values{"enabled": {"on"}, "schedule": {"04:30"}, "max_rule_change": {"50"}}); code != http.StatusSeeOther {
		t.Fatalf("auto %d %s", code, body)
	}
	if w := mustWS(t, s); !w.Cfg.Auto.Enabled || w.Cfg.Auto.At() != "04:30" || w.Cfg.Auto.Limit() != 50 {
		t.Fatalf("auto config %+v", w.Cfg.Auto)
	}
	if home := get(t, ts, "/?ws=org"); !strings.Contains(home, "04:30") || !strings.Contains(home, "немає чистого набору") {
		t.Fatal("state page does not show the schedule / the missing clean set")
	}
	if code, _, _ := postForm(t, s, ts, "/target/autoack", url.Values{"id": {"share"}, "on": {"1"}, "confirm": {"share"}}); code != http.StatusBadRequest {
		t.Fatalf("auto_ack on a folder target: %d", code)
	}
	if code, _, _ := postForm(t, s, ts, "/cycle/accept", url.Values{"v": {"v1.0.1"}, "confirm": {"v1.0.1"}}); code != http.StatusBadRequest {
		t.Fatalf("accept without a stopped cycle: %d", code)
	}
	if !s.app.Tools.Configured() {
		return
	}
	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "letter.txt"), []byte("an ordinary letter about the weather"), 0o644)
	os.WriteFile(filepath.Join(clean, "tool.exe"), []byte("MZ ordinary program"), 0o644)
	if code, body, _ := postForm(t, s, ts, "/settings/auto", url.Values{"enabled": {"on"}, "clean_set": {clean}}); code != http.StatusSeeOther {
		t.Fatalf("clean set %d %s", code, body)
	}
	// правило зберігається лише після перевірки; порушення контракту — сторінка з причиною, файлу немає
	bad := strings.Replace(detectionTemplate(), `date = "`, `severity = "HIGH"`+"\n        date = \"", 1)
	if code, body, _ := postForm(t, s, ts, "/rules/save", url.Values{"kind": {"detection"}, "name": {"org-detection.yar"}, "text": {bad}, "new": {"1"}}); code != http.StatusBadRequest || !strings.Contains(body, "severity") {
		t.Fatalf("rule with meta.severity saved: %d", code)
	}
	if code, body, _ := postForm(t, s, ts, "/rules/save", url.Values{"kind": {"detection"}, "name": {"org-detection.yar"}, "text": {detectionTemplate()}, "new": {"1"}}); code != http.StatusSeeOther {
		t.Fatalf("save %d %s", code, body)
	}
	if _, err := os.Stat(mustWS(t, s).OwnPath("detection", "org-detection.yar")); err != nil {
		t.Fatal("rule not saved")
	}
	// цикл зараз (без чистого набору — стоп і очікування людини, або публікація, якщо нема чого чекати)
	// кнопка не чекає кінця циклу (він довший за таймаут запиту): одразу 303, цикл іде у фоні
	if code, body, loc := postForm(t, s, ts, "/cycle/run", url.Values{}); code != http.StatusSeeOther || !strings.Contains(loc, "flash=") {
		t.Fatalf("cycle %d %s %s", code, loc, body)
	}
	var c *hive.Cycle
	for i := 0; i < 600; i++ {
		if c = s.app.LastCycle("org"); c != nil && !c.Finished.IsZero() && !s.svc.Cycles.Running("org") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c == nil || len(c.Steps) == 0 || c.Finished.IsZero() {
		t.Fatal("no cycle state")
	}
	if home := get(t, ts, "/?ws=org"); !strings.Contains(home, "Останній цикл") {
		t.Fatal("state page without the cycle")
	}
}

func detectionTemplate() string {
	_, src := services.RuleTemplate("detection")
	return src
}

// TestSecurityLimits — межі тіла, методи, заголовки, CORS, частота дій і журнал безпеки (NDJSON) з HTTP-відмовами.
func TestSecurityLimits(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "security.json")
	if err := seclog.Setup(seclog.Config{File: logFile, Host: "test"}); err != nil {
		t.Fatal(err)
	}
	s, ts, _ := setup(t)
	plain := newClient()
	// /login без входу: тіло понад 64 KB — 413, а не розбір у тимчасові файли
	resp, err := plain.Post(ts.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("name=a&password="+strings.Repeat("x", 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("big login body: %d", resp.StatusCode)
	}
	// форма дії після входу: понад 4 MB — 413
	v := url.Values{"csrf": {sessions[ts.URL].csrf}, "ws": {"org"}, "sha256": {strings.Repeat("a", 5<<20)}}
	resp, err = sessions[ts.URL].c.PostForm(ts.URL+"/lists/add", v)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("big form: %d", resp.StatusCode)
	}
	// заголовки безпеки
	resp, _ = plain.Get(ts.URL + "/login")
	resp.Body.Close()
	h := resp.Header
	for k, want := range map[string]string{"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin", "Cache-Control": "no-store"} {
		if h.Get(k) != want {
			t.Errorf("%s = %q", k, h.Get(k))
		}
	}
	if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'none'") {
		t.Errorf("CSP: %s", csp)
	}
	// CORS: preflight без дозволів, інші методи — 405
	req, _ := http.NewRequest("OPTIONS", ts.URL+"/users/add", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	resp, _ = plain.Do(req)
	resp.Body.Close()
	if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight: %d %q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}
	req, _ = http.NewRequest("PUT", ts.URL+"/", nil)
	resp, _ = plain.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	// частота дій одного користувача
	s.posts.Max = 3
	codes := []int{}
	for i := 0; i < 5; i++ {
		c, _, _ := postForm(t, s, ts, "/lists/remove", url.Values{"sha256": {strings.Repeat("0", 64)}})
		codes = append(codes, c)
	}
	if codes[4] != http.StatusTooManyRequests {
		t.Fatalf("rate limit: %v", codes)
	}
	// журнал: чистий JSON у кожному рядку, відмови HTTP і без секретів
	b, _ := os.ReadFile(logFile)
	types := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("not NDJSON: %q", line)
		}
		types[e["event_type"].(string)] = true
		if e["app_name"] != "anthophila-hive" {
			t.Fatalf("app_name: %v", e)
		}
	}
	for _, want := range []string{"http.too_large", "http.rate_limited", "auth.rate_limited"} {
		if !types[want] {
			t.Errorf("no %s in the log: %v", want, types)
		}
	}
	for _, leak := range []string{"the admin password", sessions[ts.URL].csrf, "xxxxxxxxxxxxxxxx"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("the log has %q", leak)
		}
	}
}

func TestSafeError(t *testing.T) {
	r := httptest.NewRequest("POST", "/build", nil)
	e := controllers.SafeError(r, fmt.Errorf("git push https://hive:tok3n-secret@github.com/x.git: open /srv/hive/data/workspaces/org/keys/rules.key: denied\nmore"))
	msg := e.Error()
	if strings.Contains(msg, "tok3n-secret") || strings.Contains(msg, "/srv/hive") || strings.Contains(msg, "more") || !strings.Contains(msg, "rules.key") || !strings.Contains(msg, "error ") {
		t.Fatalf("safe error: %s", msg)
	}
	plainErr := errors.New("the password needs at least 12 characters")
	if controllers.SafeError(r, plainErr) != plainErr {
		t.Fatal("a plain message was changed")
	}
}
