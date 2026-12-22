package web

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/controllers"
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
	"/keys/init": auth.Admin, "/keys/token": auth.Admin, "/keys/rekey": auth.Admin, "/keys/delete": auth.Admin,
	"/profile/password": auth.Viewer, "/profile/totp": auth.Viewer, "/logout": auth.Viewer,
}

// ServeHTTP — заголовки безпеки, вхід, ролі, CSRF, маршрути.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'none'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS != nil {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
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
	r = controllers.WithSession(r, ss)
	// GET — лише сторінки з переліку; усе інше (дії) — тільки POST: перевірка ролі, CSRF і s.mu нижче
	if r.Method != http.MethodPost && !getPages[r.URL.Path] {
		w.Header().Set("Allow", "POST")
		http.Error(w, "this action needs a form (POST)", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
		if err := r.ParseMultipartForm(64 << 20); err != nil && err != http.ErrNotMultipart {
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
