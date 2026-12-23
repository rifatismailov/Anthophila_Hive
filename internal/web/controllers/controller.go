// Package controllers — контролери веб-інтерфейсу: запит → Request DTO (internal/dto) → перевірка → сервіс
// (internal/services, лише через інтерфейси) → View DTO → подання (internal/web/views). Бізнес-логіки і звернень
// до сховища тут немає; тут — лише HTTP: форми, файли запиту, коди відповіді, cookie, редиректи.
package controllers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/middleware"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/views"
)

// SessionCookie — cookie сесії.
const SessionCookie = "hive_session"

// Env — як сервер запущено.
type Env struct {
	DefaultWS   string // простір за замовчуванням
	BehindProxy bool   // HTTPS завершує reverse proxy: довіряти X-Forwarded-Proto / X-Forwarded-For
}

// Controller — усі контролери (спільні сервіси, подання, обмежувачі спроб).
type Controller struct {
	svc  *services.Services
	view *views.Renderer
	env  Env
	lim  *middleware.RateLimiter // спроби входу з адреси
	mir  mirrorGuard
}

// New — контролери над сервісами.
func New(svc *services.Services, view *views.Renderer, env Env) *Controller {
	return &Controller{svc: svc, view: view, env: env, lim: loginLimit()}
}

// Routes — сторінки й дії після входу (шлях → контролер).
func (c *Controller) Routes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		// Стан і релізи
		"/": c.home, "/cycle/run": c.cycleRun, "/cycle/accept": c.cycleAccept, "/build": c.build,
		"/release": c.release, "/release/download": c.releaseDownload, "/publish": c.publish, "/approve": c.approve,
		// Джерела
		"/sources": c.sources, "/sources/add": c.sourcesAdd, "/sources/remove": c.sourcesRemove, "/report": c.report,
		"/forge/check": c.forgeCheck, "/forge/file": c.forgeFile,
		// Правила
		"/rules": c.rules, "/rules/check": c.rulesCheck, "/rules/save": c.rulesSave, "/rules/delete": c.rulesDelete,
		"/rules/test/add": c.testAdd, "/rules/test/remove": c.testRemove,
		"/critical/source": c.criticalSource, "/critical/sync": c.criticalSync, "/import/critical": c.importCritical,
		// Винятки
		"/lists": c.lists, "/lists/add": c.listsAdd, "/lists/remove": c.listsRemove, "/lists/publish": c.listsPublish,
		"/import/list": c.importList,
		// Налаштування
		"/settings": c.settings, "/settings/auto": c.settingsAuto, "/target/autoack": c.targetAutoAck, "/settings/floor": c.settingsFloor,
		"/target/add": c.targetAdd, "/target/delete": c.targetDelete, "/target/token": c.targetToken, "/key/new": c.keyNew,
		"/ws/create": c.wsCreate, "/ws/export": c.wsExport, "/ws/import": c.wsImport, "/reproduce": c.reproduce, "/verify": c.verify,
		// Облікові записи і ключі
		"/users": c.users, "/users/add": c.usersAdd, "/users/role": c.usersRole, "/users/disable": c.usersDisable,
		"/users/password": c.usersPassword,
		"/profile":        c.profile, "/profile/password": c.profilePassword, "/profile/totp": c.profileTOTP,
		"/keys": c.keys, "/keys/init": c.keysInit, "/keys/token": c.keysToken, "/keys/rekey": c.keysRekey, "/keys/delete": c.keysDelete,
		"/keys/allow": c.keysAllow, "/keys/import": c.keysImport, "/keys/deny": c.keysDeny,
		"/logout": c.Logout, "/docs": c.docs,
	}
}

// ---------------------------------------------------------------- сесія запиту

type ctxKey struct{}

// WithSession — запит із сесією (ставить middleware після входу).
func WithSession(r *http.Request, s *dto.Session) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, s))
}

// Sess — сесія запиту (nil — без входу).
func Sess(r *http.Request) *dto.Session {
	s, _ := r.Context().Value(ctxKey{}).(*dto.Session)
	return s
}

// who — хто діє (ім'я користувача сесії).
func who(r *http.Request) string {
	if s := Sess(r); s != nil {
		return s.User.Name
	}
	return ""
}

func post(r *http.Request) bool { return r.Method == http.MethodPost }

// Secure — запит прийшов через HTTPS (напряму або через proxy).
func (c *Controller) Secure(r *http.Request) bool {
	return r.TLS != nil || c.env.BehindProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// ClientIP — адреса клієнта (за proxy — остання адреса X-Forwarded-For: її дописав сам proxy).
func (c *Controller) ClientIP(r *http.Request) string {
	if c.env.BehindProxy {
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if f := strings.TrimSpace(parts[len(parts)-1]); f != "" {
			return f
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// SecEvent — подія журналу безпеки з адресою, методом, шляхом, користувачем і простором запиту.
func (c *Controller) SecEvent(r *http.Request, event, sev, outcome, detail string) {
	c.SecEventMeta(r, event, sev, outcome, detail, nil)
}

// SecEventMeta — те саме з додатковими полями (metadata; секрети журнал прибирає сам).
func (c *Controller) SecEventMeta(r *http.Request, event, sev, outcome, detail string, meta map[string]any) {
	if r == nil {
		middleware.Event(c.svc.Security, nil, "", event, sev, outcome, detail, meta)
		return
	}
	if u := who(r); u != "" {
		middleware.SetUser(r, u)
	}
	middleware.Event(c.svc.Security, r, c.ClientIP(r), event, sev, outcome, detail, meta)
}

// ---------------------------------------------------------------- відповіді

// wsName — простір запиту (поле ws або простір за замовчуванням).
func (c *Controller) wsName(r *http.Request) string {
	if name := r.FormValue("ws"); name != "" {
		return name
	}
	return c.env.DefaultWS
}

// postWS — дія над простором лише через POST і для наявного простору.
func (c *Controller) postWS(w http.ResponseWriter, r *http.Request) (string, bool) {
	ws := c.wsName(r)
	if _, err := c.svc.Workspaces.View(ws); err != nil || !post(r) {
		c.Fail(w, r, fmt.Errorf("POST with a workspace"))
		return "", false
	}
	return ws, true
}

// render — сторінка з рамкою (простір, користувач, права, стан сервера).
func (c *Controller) render(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	sys := c.svc.System
	p := views.Page{Title: title, All: c.svc.Workspaces.Names(), Tools: sys.ToolsConfigured(), Data: data,
		Flash: r.FormValue("flash"), Can: map[string]bool{}, Path: r.URL.Path, KeysOK: sys.KeystoreInitialized(), Now: time.Now(),
		Version: sys.Version(), Keystore: true} // поле пароля сховища — лише якщо ключ підпису його потребує (нижче)
	if ss := Sess(r); ss != nil {
		u := ss.User
		p.CSRF, p.User = ss.CSRF, &u
		for _, x := range auth.Roles() {
			p.Can[x.String()] = ss.Role >= x
		}
	}
	ws := c.wsName(r)
	if v, err := c.svc.Workspaces.View(ws); err == nil {
		p.WS, p.KeePass, p.Keystore = v, sys.KeePassNeeded(ws), sys.KeystoreNeeded(ws)
	}
	if e, ok := data.(error); ok {
		p.Error, p.Data = e.Error(), nil
	}
	c.view.Render(w, name, p)
}

// Fail — сторінка помилки (400; тіло понад межу — 413). Людина бачить безпечний текст (без секретів і шляхів
// сервера) і номер помилки; повний текст — у журналі процесу під тим самим номером.
func (c *Controller) Fail(w http.ResponseWriter, r *http.Request, e error) {
	status := http.StatusBadRequest
	var big *http.MaxBytesError
	switch {
	case errors.Is(e, secrets.ErrWrongPassphrase):
		c.SecEvent(r, "keystore.unlock_failed", seclog.Critical, "failure", "wrong keystore passphrase")
	case errors.As(e, &big):
		status, e = http.StatusRequestEntityTooLarge, fmt.Errorf("the request is over %d MB", big.Limit>>20)
	}
	w.WriteHeader(status)
	c.render(w, r, "error", "Помилка", SafeError(r, e))
}

// SafeError — помилка для сторінки: без паролів / токенів (seclog.Redact), абсолютні шляхи — лише ім'я файлу,
// один рядок, до 400 символів, з номером; повний текст — у журнал процесу (log) з тим самим номером.
func SafeError(r *http.Request, e error) error {
	if e == nil {
		return nil
	}
	full := e.Error()
	msg := seclog.Redact(full)
	msg = absPath.ReplaceAllStringFunc(msg, func(m string) string {
		g := absPath.FindStringSubmatch(m)
		return g[1] + "…/" + path.Base(g[2])
	})
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i] + " …"
	}
	if len([]rune(msg)) > 400 {
		msg = string([]rune(msg)[:400]) + "…"
	}
	if msg == full {
		return e // нічого не прибрано — та сама помилка (errors.Is далі працює)
	}
	ref := make([]byte, 4)
	rand.Read(ref)
	id := hex.EncodeToString(ref)
	where := ""
	if r != nil {
		where = r.Method + " " + r.URL.Path + ": "
	}
	log.Printf("error %s: %s%s", id, where, seclog.Redact(full))
	return fmt.Errorf("%s (error %s - details in the server log)", msg, id)
}

// absPath — абсолютний шлях з двох і більше частин (/srv/hive/data/…, /Users/…/x.yar).
var absPath = regexp.MustCompile(`(^|[\s"'(=:])((?:/[\w.@+-]+){2,})/?`)

// Forbidden — сторінка «немає прав» (403).
func (c *Controller) Forbidden(w http.ResponseWriter, r *http.Request, e error) {
	w.WriteHeader(http.StatusForbidden)
	c.render(w, r, "error", "Немає прав", e)
}

// back — редирект на сторінку з повідомленням (і простором запиту).
func (c *Controller) back(w http.ResponseWriter, r *http.Request, path, flash string, kv ...string) {
	v := url.Values{}
	if ws := c.wsName(r); ws != "" {
		if _, err := c.svc.Workspaces.View(ws); err == nil {
			v.Set("ws", ws)
		}
	}
	if flash != "" {
		v.Set("flash", flash)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	http.Redirect(w, r, path+"?"+v.Encode(), http.StatusSeeOther)
}

// docs — сторінка документації.
func (c *Controller) docs(w http.ResponseWriter, r *http.Request) {
	c.render(w, r, "docs", "Документація", nil)
}
