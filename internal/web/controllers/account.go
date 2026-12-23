package controllers

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/middleware"
)

// loginLimit — спроби входу з однієї адреси: не більше 20 за 15 хвилин (поверх блокування облікового запису).
func loginLimit() *middleware.RateLimiter {
	return &middleware.RateLimiter{Max: 20, Window: 15 * time.Minute}
}

const preCookie = "hive_login"

func randomToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Login — GET: форма; POST: пароль (+ TOTP). Токен форми — у cookie до входу (подвійна відправка).
func (c *Controller) Login(w http.ResponseWriter, r *http.Request) {
	if post(r) {
		var big *http.MaxBytesError
		if err := r.ParseForm(); errors.As(err, &big) { // форма входу — кілька полів; більше — не вхід
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
	}
	next := dto.SafeNext(r.FormValue("next"))
	render := func(d dto.LoginView, e error, code ...int) {
		// один токен на браузер: якщо cookie вже є — та сама форма в усіх вкладках (інакше кожне відкриття
		// сторінки входу перезаписувало cookie, і форма з іншої вкладки «застарівала»; знайдено у Firefox)
		if ck, err := r.Cookie(preCookie); d.Pre == "" && err == nil && len(ck.Value) >= 32 {
			d.Pre = ck.Value
		}
		if d.Pre == "" {
			d.Pre = randomToken()
			http.SetCookie(w, &http.Cookie{Name: preCookie, Value: d.Pre, Path: "/login", HttpOnly: true, Secure: c.Secure(r), SameSite: http.SameSiteStrictMode, MaxAge: 900})
		}
		if e != nil {
			d.Err = e.Error()
			status := http.StatusUnauthorized
			if len(code) > 0 {
				status = code[0]
			}
			w.WriteHeader(status)
		}
		c.render(w, r, "login", "Вхід", d)
	}
	if r.Method != http.MethodPost {
		render(dto.LoginView{Next: next}, nil)
		return
	}
	r.ParseForm()
	req := dto.LoginFrom(r)
	ck, err := r.Cookie(preCookie)
	if err != nil || ck.Value == "" || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(req.Pre)) != 1 {
		log.Printf("login: form token mismatch from %s (cookie present: %v, form token present: %v, user agent %q)",
			c.ClientIP(r), err == nil, req.Pre != "", r.UserAgent())
		render(dto.LoginView{Next: next}, errors.New("the form expired - try again"))
		return
	}
	if !c.lim.Allow(c.ClientIP(r), time.Now()) {
		c.SecEvent(r, "auth.ip_blocked", seclog.High, "failure", "too many login attempts from this address")
		render(dto.LoginView{Next: next}, auth.ErrLocked, http.StatusTooManyRequests)
		return
	}
	tok, err := c.svc.Accounts.Login(req, c.ClientIP(r))
	if errors.Is(err, auth.ErrNeedTOTP) {
		// пароль правильний — просимо код (пароль передається знову з формою, на сервері не зберігається)
		render(dto.LoginView{Next: next, Name: req.Name, Pre: ck.Value, NeedTOTP: true}, nil)
		return
	}
	if err != nil {
		render(dto.LoginView{Next: next, Name: req.Name}, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: preCookie, Value: "", Path: "/login", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: c.Secure(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionTTL / time.Second)})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// Logout — завершити сесію.
func (c *Controller) Logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(SessionCookie); err == nil {
		c.svc.Accounts.Logout(ck.Value)
	}
	c.SecEvent(r, "auth.logout", seclog.Info, "success", "")
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------------------------------------------------------------- користувачі (адміністратор)

func (c *Controller) users(w http.ResponseWriter, r *http.Request) {
	if Sess(r).Role < auth.Admin {
		c.Fail(w, r, fmt.Errorf("only an admin manages users"))
		return
	}
	c.render(w, r, "users", "Користувачі", c.svc.Accounts.Users())
}

func (c *Controller) usersAdd(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Accounts.AddUser(dto.UserFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/users", "користувача додано: тимчасовий пароль передайте особисто, він змінить його в профілі")
}

func (c *Controller) usersRole(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Accounts.SetRole(dto.UserFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/users", "роль змінено")
}

func (c *Controller) usersDisable(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Accounts.SetDisabled(dto.UserDisableFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/users", "збережено")
}

func (c *Controller) usersPassword(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Accounts.ResetPassword(dto.UserFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/users", "пароль скинуто, сесії користувача завершено")
}

// ---------------------------------------------------------------- профіль

func (c *Controller) profile(w http.ResponseWriter, r *http.Request) {
	c.render(w, r, "profile", "Профіль", c.svc.Accounts.Profile(Sess(r)))
}

func (c *Controller) profilePassword(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Accounts.ChangePassword(who(r), dto.PasswordChangeFrom(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/login?next=/profile", http.StatusSeeOther)
}

func (c *Controller) profileTOTP(w http.ResponseWriter, r *http.Request) {
	req := dto.TOTPFrom(r)
	if err := c.svc.Accounts.SetTOTP(who(r), req); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/profile", map[bool]string{true: "одноразові коди ввімкнено", false: "одноразові коди вимкнено"}[req.Secret != ""])
}

// ---------------------------------------------------------------- сховище ключів

func (c *Controller) keys(w http.ResponseWriter, r *http.Request) {
	c.render(w, r, "keys", "Ключі", c.svc.Keystore.Page())
}

func (c *Controller) keysInit(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Keystore.Init(dto.KeystoreInitFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/keys", "пароль сховища задано: запишіть його в сейф організації — без нього ключі не розшифрувати")
}

func (c *Controller) keysToken(w http.ResponseWriter, r *http.Request) {
	req := dto.TokenFrom(r)
	if err := c.svc.Keystore.AddToken(c.wsName(r), req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	msg := "збережено як hive:" + req.Name
	if strings.HasPrefix(req.Use, "target:") {
		msg += "; токен запису цілі " + strings.TrimPrefix(req.Use, "target:")
	}
	if req.Auto {
		msg += "; дозволено щоденним задачам"
	}
	c.back(w, r, "/keys", msg)
}

// keysImport — файл перенесення ключів з іншого Hive.
func (c *Controller) keysImport(w http.ResponseWriter, r *http.Request) {
	f, _, err := r.FormFile("file")
	if err != nil {
		c.Fail(w, r, fmt.Errorf("choose the transfer file (hive key export)"))
		return
	}
	defer f.Close()
	report, err := c.svc.Keystore.Import(c.wsName(r), f, dto.KeysImportFrom(r), who(r))
	if err != nil {
		if len(report) > 0 {
			err = fmt.Errorf("%w (done before the error: %s)", err, strings.Join(report, "; "))
		}
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/keys", "імпортовано: "+strings.Join(report, "; "))
}

func (c *Controller) keysRekey(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Keystore.Rekey(dto.RekeyFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/keys", "пароль сховища змінено")
}

func (c *Controller) keysDelete(w http.ResponseWriter, r *http.Request) {
	if err := c.svc.Keystore.Delete(dto.SecretFrom(r), who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/keys", "секрет прибрано")
}

// keysAllow — дозволити щоденним задачам секрет сховища (пароль сховища — підтвердження).
func (c *Controller) keysAllow(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		c.Fail(w, r, fmt.Errorf("POST"))
		return
	}
	req := dto.SecretFrom(r)
	if err := c.svc.Keystore.Allow(req, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/keys", "hive:"+req.Name+" дозволено щоденним задачам (без пароля, і після перезапуску)")
}

// keysDeny — більше не дозволяти щоденним задачам.
func (c *Controller) keysDeny(w http.ResponseWriter, r *http.Request) {
	if !post(r) {
		c.Fail(w, r, fmt.Errorf("POST"))
		return
	}
	name := dto.IDFrom(r, "name").ID
	if err := c.svc.Keystore.Deny(name, who(r)); err != nil {
		c.Fail(w, r, err)
		return
	}
	c.back(w, r, "/keys", "hive:"+name+": щоденним задачам більше не дозволено")
}
