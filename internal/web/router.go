package web

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/controllers"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/middleware"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/views"
)

// getPages — що можна відкрити GET-запитом (сторінки без дій; дія через GET обійшла б роль і CSRF).
var getPages = map[string]bool{
	"/": true, "/docs": true, "/rules": true, "/lists": true, "/sources": true, "/report": true,
	"/release": true, "/release/download": true, "/publish": true, "/lists/publish": true,
	"/forge/file": true, "/settings": true, "/keys": true,
	"/users": true, "/profile": true, "/ws/create": true,
}

// postRole — мінімальна роль для дії (POST); переглядати (GET) може будь-хто з входом.
var postRole = map[string]auth.Role{
	"/lists/add": auth.Editor, "/lists/remove": auth.Editor,
	"/sources/add": auth.Admin, "/sources/remove": auth.Admin, "/import/critical": auth.Admin, "/import/list": auth.Editor,
	"/build": auth.Editor, "/rules/check": auth.Editor, "/rules/save": auth.Editor, "/rules/delete": auth.Editor,
	"/rules/test/add": auth.Editor, "/rules/test/remove": auth.Editor,
	"/cycle/run": auth.Publisher, "/cycle/accept": auth.Publisher,
	"/settings/auto": auth.Admin, "/target/autoack": auth.Admin,
	"/ws/export": auth.Admin, "/ws/import": auth.Admin, "/critical/source": auth.Admin, "/critical/sync": auth.Editor, "/reproduce": auth.Editor, "/verify": auth.Admin,
	"/approve": auth.Reviewer,
	"/publish": auth.Publisher, "/lists/publish": auth.Publisher,
	"/forge/check": auth.Editor,
	"/keys/allow":  auth.Admin, "/keys/deny": auth.Admin,
	"/ws/create": auth.Admin, "/key/new": auth.Admin, "/target/add": auth.Admin, "/target/delete": auth.Admin, "/target/token": auth.Admin,
	"/settings/floor": auth.Admin,
	"/users/add":      auth.Admin, "/users/role": auth.Admin, "/users/disable": auth.Admin, "/users/password": auth.Admin,
	"/keys/init": auth.Admin, "/keys/token": auth.Admin, "/keys/rekey": auth.Admin, "/keys/delete": auth.Admin, "/keys/import": auth.Admin,
	"/profile/password": auth.Viewer, "/profile/totp": auth.Viewer, "/logout": auth.Viewer,
}

// Межі запитів (middleware.Limits): тіло і час. Форми — малі й швидкі; файли — лише там, де їх завантажують;
// довгі дії (збирання, публікація, цикл) і завантаження файлів з сервера — з довшим записом відповіді.
const (
	formBody   = 4 << 20   // форма (текст правила — найбільше поле)
	fileBody   = 64 << 20  // документ або файл списку
	archBody   = 512 << 20 // архів простору
	pageTime   = 2 * time.Minute
	actionTime = 60 * time.Minute
)

// uploads — дії з файлом (тіло й час читання більші).
var uploads = map[string]int64{"/rules/test/add": fileBody, "/lists/add": fileBody, "/import/list": fileBody, "/ws/import": archBody, "/keys/import": fileBody}

// downloads — сторінки, що віддають файли (повільний ПК або мережа — довше).
var downloads = map[string]bool{"/release/download": true, "/forge/file": true}

// policy — межі запиту за шляхом і методом.
func policy(r *http.Request) middleware.Policy {
	switch {
	case r.URL.Path == "/login":
		return middleware.Policy{Body: 64 << 10, Read: 30 * time.Second, Write: 30 * time.Second}
	case r.Method == http.MethodPost:
		if n, ok := uploads[r.URL.Path]; ok {
			return middleware.Policy{Body: n, Read: 30 * time.Minute, Write: actionTime}
		}
		return middleware.Policy{Body: formBody, Read: time.Minute, Write: actionTime}
	case strings.HasPrefix(r.URL.Path, "/mirror/") || downloads[r.URL.Path]:
		return middleware.Policy{Read: 30 * time.Second, Write: actionTime}
	}
	return middleware.Policy{Read: 30 * time.Second, Write: pageTime}
}

// handler — повний ланцюг: журнал відмов → межі запиту → заголовки, вхід, ролі, CSRF, маршрути.
func (s *Server) handler() http.Handler {
	audit := middleware.Audit{Log: s.svc.Security, ClientIP: s.ctrl.ClientIP, Repeats: &middleware.RateLimiter{Max: 10, Window: time.Minute},
		Quiet: func(r *http.Request) bool { return r.URL.Path == "/healthz" }}
	return audit.Wrap(middleware.Limits(http.HandlerFunc(s.route), policy))
}

// ServeHTTP — вхід у ланцюг (handler).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.chain.ServeHTTP(w, r) }

// headers — заголовки безпеки кожної відповіді. CORS не вмикається: інтерфейс і дзеркало — лише з того самого
// походження (немає Access-Control-Allow-Origin — браузер не віддасть відповідь чужій сторінці).
func (s *Server) headers(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cache-Control", "no-store")
	if s.ctrl.Secure(r) { // HTTPS напряму або через proxy
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

// route — заголовки безпеки, вхід, ролі, CSRF, маршрути.
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	s.headers(w, r)
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	case http.MethodOptions: // preflight CORS — без дозволів (інших походжень немає)
		w.Header().Set("Allow", "GET, HEAD, POST")
		w.WriteHeader(http.StatusNoContent)
		return
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/static/"):
		w.Header().Set("Cache-Control", "max-age=3600")
		views.Static().ServeHTTP(w, r)
		return
	case r.URL.Path == "/login":
		s.ctrl.Login(w, r)
		return
	case r.URL.Path == "/healthz":
		s.ctrl.Healthz(w, r)
		return
	case r.URL.Path == "/mirror": // дзеркало для ПК — без входу, лише читання
		http.Redirect(w, r, "/mirror/", http.StatusMovedPermanently)
		return
	case strings.HasPrefix(r.URL.Path, "/mirror/"):
		s.ctrl.Mirror(w, r)
		return
	}
	ss := s.session(r)
	if ss == nil {
		if r.Method == http.MethodPost {
			http.Error(w, "the session has ended - sign in again", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	middleware.SetUser(r, ss.User.Name)
	r = controllers.WithSession(r, ss)
	// GET — лише сторінки з переліку; усе інше (дії) — тільки POST: перевірка ролі, CSRF і s.mu нижче
	if r.Method != http.MethodPost && !getPages[r.URL.Path] {
		w.Header().Set("Allow", "POST")
		http.Error(w, "this action needs a form (POST)", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if !s.posts.Allow(ss.User.Name, time.Now()) { // людина стільки не натискає; скрипт з чужою сесією — так
			s.ctrl.SecEvent(r, "auth.rate_limited", seclog.High, "failure", "too many actions from this user")
			http.Error(w, "too many actions - wait a minute", http.StatusTooManyRequests)
			return
		}
		if err := r.ParseMultipartForm(32 << 20); err != nil && err != http.ErrNotMultipart {
			s.ctrl.Fail(w, r, err)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(ss.CSRF)) != 1 {
			s.ctrl.SecEvent(r, "auth.csrf_failed", seclog.High, "failure", "form token mismatch")
			http.Error(w, "bad form token (reload the page)", http.StatusForbidden)
			return
		}
		need, ok := postRole[r.URL.Path]
		if !ok {
			need = auth.Admin // нова дія без запису в таблиці — лише адміністратор
		}
		if ss.Role < need {
			s.ctrl.SecEvent(r, "auth.forbidden", seclog.Medium, "failure", fmt.Sprintf("needs %s, has %s", need, ss.Role))
			s.ctrl.Forbidden(w, r, fmt.Errorf("this action needs the role %s (you are %s)", need, ss.Role))
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		defer s.svc.System.WithPassphrases(r.FormValue("keystore_password"), r.FormValue("kdbx_password"))()
	}
	f, ok := s.routes[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	f(w, r)
}

// session — сесія з cookie (nil — без входу або сесія скінчилася).
func (s *Server) session(r *http.Request) *dto.Session {
	c, err := r.Cookie(controllers.SessionCookie)
	if err != nil {
		return nil
	}
	return s.svc.Accounts.Session(c.Value)
}
