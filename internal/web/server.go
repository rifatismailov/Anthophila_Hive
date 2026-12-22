// Package web — веб-інтерфейс Hive: складання шарів (сервіси → контролери → подання), маршрути з ролями і
// middleware безпеки. Шари:
//
//	internal/dto            — Request DTO (форми) і View DTO (сторінки), маппери
//	internal/services       — бізнес-логіка за інтерфейсами (над hive.App)
//	internal/web/controllers — HTTP: форма → DTO → сервіс → подання
//	internal/web/views      — шаблони, рамка сторінки, статичні файли
//	internal/scheduler      — розклад (цикл, дзеркала, YARA-Forge)
//
// Безпека: вхід (сесія), ролі на кожну дію, CSRF-токен у кожній формі POST, дії по одній (м'ютекс), GET — лише
// сторінки; публікація — лише зі сторінки підтвердження, де людина вводить версію.
package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/scheduler"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/controllers"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/middleware"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/views"
)

// Options — як слухати (PLAN.md, розділ 11: сервер організації).
type Options struct {
	Listen      string // адреса, напр. 0.0.0.0:8740 (у Docker) або 127.0.0.1:8740
	TLSCert     string // сертифікат і ключ HTTPS (PEM)
	TLSKey      string
	BehindProxy bool   // HTTPS завершує reverse proxy: довіряти X-Forwarded-Proto / X-Forwarded-For
	Workspace   string // простір за замовчуванням
}

// Server — веб-інтерфейс: зібрані шари і маршрути.
type Server struct {
	app    *hive.App // лише для складання (і тестів): контролери бачать сервіси, не App
	svc    *services.Services
	ctrl   *controllers.Controller
	sched  *scheduler.Scheduler
	routes map[string]http.HandlerFunc
	chain  http.Handler            // middleware + маршрути (router.go)
	posts  *middleware.RateLimiter // дії (POST) одного користувача
	mu     sync.Mutex              // дії (POST) — по одній
}

// New — сервер (для тестів — без прослуховування).
func New(a *hive.App, ws string) (*Server, error) { return build(a, Options{Workspace: ws}) }

func build(a *hive.App, o Options) (*Server, error) {
	v, err := views.New()
	if err != nil {
		return nil, err
	}
	svc := services.New(a)
	ctrl := controllers.New(svc, v, controllers.Env{DefaultWS: o.Workspace, BehindProxy: o.BehindProxy})
	s := &Server{app: a, svc: svc, ctrl: ctrl, sched: scheduler.New(svc), routes: ctrl.Routes(),
		posts: &middleware.RateLimiter{Max: 60, Window: time.Minute}}
	s.chain = s.handler()
	return s, nil
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// Serve — запустити веб-інтерфейс.
func Serve(a *hive.App, o Options) error {
	s, err := build(a, o)
	if err != nil {
		return err
	}
	if s.svc.Accounts.Count() == 0 {
		return fmt.Errorf("no users yet - create the first admin: hive user add --name admin --role admin")
	}
	tls := o.TLSCert != "" && o.TLSKey != ""
	if !tls && !o.BehindProxy && !loopback(o.Listen) {
		return fmt.Errorf("%s: plain HTTP on the network leaks passwords and the keystore passphrase - give --tls-cert/--tls-key, or --behind-proxy when an HTTPS reverse proxy is in front", o.Listen)
	}
	go s.sched.Run(nil) // цикл, стан дзеркал і YARA-Forge
	// строки за замовчуванням — короткі; довгим діям і файлам їх продовжує middleware.Limits (router.go: policy)
	srv := &http.Server{Addr: o.Listen, Handler: s, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: pageTime,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	seclog.Log(seclog.Event{Event: "service.start", Severity: seclog.Medium, Outcome: "success", Detail: "listen " + o.Listen})
	s.svc.Mirror.Check(time.Now())
	go func() { // зупинка (docker stop, systemctl stop) — подія і акуратне завершення
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		got := <-sig
		seclog.Log(seclog.Event{Event: "service.stop", Severity: seclog.High, Outcome: "success", Detail: "signal " + got.String()})
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	if tls {
		fmt.Printf("Anthophila_Hive: https://%s/\n", o.Listen)
		return served(srv.ListenAndServeTLS(o.TLSCert, o.TLSKey))
	}
	fmt.Printf("Anthophila_Hive: http://%s/%s\n", o.Listen, map[bool]string{true: " (HTTPS at the reverse proxy)", false: ""}[o.BehindProxy])
	return served(srv.ListenAndServe())
}

// served — після Shutdown сервер повертає ErrServerClosed: це звичайна зупинка, не помилка.
func served(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	seclog.Log(seclog.Event{Event: "service.failed", Severity: seclog.Critical, Outcome: "failure", Detail: err.Error()})
	return err
}
