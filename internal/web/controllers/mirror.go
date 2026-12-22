package controllers

import (
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/web/views"
)

// Дзеркало для ПК: rules.mirror.url = lists.url = https://<Hive>/mirror/<ціль>/<редакція>. Токен читання —
// "Authorization: token <T>" (як шле DocScanUpdater), "Bearer <T>" або Basic (браузер: будь-яке ім'я, пароль — токен).
// Що віддавати і чи пускати — сервіс Mirror; тут — HTTP: заголовки, перебір токенів, журнал.

// mirrorGuard — невдалі токени за адресою (перебір — ні: 20 за 10 хвилин, далі 429) і коли востаннє писали подію.
type mirrorGuard struct {
	mu    sync.Mutex
	fails map[string][]time.Time
	logMu sync.Mutex
	log   map[string]time.Time
}

// Mirror — /mirror/<ціль>/<шлях>: лише читання, лише з токеном читання цілі.
func (c *Controller) Mirror(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/mirror/")
	id, sub, _ := strings.Cut(rest, "/")
	given := mirrorToken(r)
	if id == "" {
		c.mirrorIndex(w, r, given)
		return
	}
	root, tokenRef := c.svc.Mirror.Lookup(id)
	if root == "" { // невідома ціль або ціль без токена — не роздається (не кажемо, яка саме)
		c.mirrorLog(r, "mirror.not_found", seclog.Low, id, "unknown mirror")
		http.NotFound(w, r)
		return
	}
	if c.mirrorBlocked(r) {
		c.mirrorLog(r, "mirror.blocked", seclog.Critical, id, "20 wrong tokens in 10 minutes - refused for now")
		http.Error(w, "too many wrong tokens - wait", http.StatusTooManyRequests)
		return
	}
	if !c.svc.Mirror.Allowed(tokenRef, given) {
		c.mirrorLog(r, "mirror.denied", seclog.Medium, id, map[bool]string{true: "no token", false: "wrong token"}[given == ""])
		c.mirrorFailed(r)
		mirrorDenied(w)
		return
	}
	full, fi, names, err := c.svc.Mirror.Resolve(root, sub)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	if fi.IsDir() {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
			return
		}
		views.MirrorListing(w, id, path.Clean("/"+sub), names)
		return
	}
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
}

// mirrorToken — токен із запиту: "token <T>", "Bearer <T>" або Basic (пароль).
func mirrorToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	switch {
	case strings.HasPrefix(h, "token "):
		return strings.TrimSpace(h[6:])
	case strings.HasPrefix(h, "Bearer "):
		return strings.TrimSpace(h[7:])
	}
	if _, p, ok := r.BasicAuth(); ok {
		return p
	}
	return ""
}

func mirrorDenied(w http.ResponseWriter) {
	time.Sleep(300 * time.Millisecond) // перебір токенів — повільно
	w.Header().Set("WWW-Authenticate", `Basic realm="Anthophila Hive mirror (password: the read token)"`)
	http.Error(w, "the read token is needed", http.StatusUnauthorized)
}

func (c *Controller) mirrorIndex(w http.ResponseWriter, r *http.Request, given string) {
	ids := c.svc.Mirror.IDs(given)
	if len(ids) == 0 {
		c.mirrorLog(r, "mirror.denied", seclog.Medium, "", map[bool]string{true: "no token", false: "wrong token"}[given == ""])
		mirrorDenied(w)
		return
	}
	views.MirrorIndex(w, ids)
}

// remoteIP — адреса з'єднання (для лічильника перебору — без довіри до заголовків proxy).
func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (c *Controller) mirrorBlocked(r *http.Request) bool {
	g := &c.mir
	g.mu.Lock()
	defer g.mu.Unlock()
	ip, cut := remoteIP(r), time.Now().Add(-10*time.Minute)
	var keep []time.Time
	for _, t := range g.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if g.fails == nil {
		g.fails = map[string][]time.Time{}
	}
	if len(keep) == 0 {
		delete(g.fails, ip)
	} else {
		g.fails[ip] = keep
	}
	return len(keep) >= 20
}

func (c *Controller) mirrorFailed(r *http.Request) {
	g := &c.mir
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fails == nil || len(g.fails) > 10000 { // пам'ять не росте без меж
		g.fails = map[string][]time.Time{}
	}
	ip := remoteIP(r)
	g.fails[ip] = append(g.fails[ip], time.Now())
}

// mirrorLog — подія дзеркала не частіше разу на хвилину з адреси (перебір не засмічує журнал; Wazuh рахує частоту
// за подіями mirror.denied, яких досить).
func (c *Controller) mirrorLog(r *http.Request, event, sev, target, detail string) {
	ip := c.ClientIP(r)
	g := &c.mir
	g.logMu.Lock()
	if g.log == nil || len(g.log) > 10000 {
		g.log = map[string]time.Time{}
	}
	k := event + "|" + ip
	last := g.log[k]
	now := time.Now()
	if event != "mirror.denied" && now.Sub(last) < time.Minute {
		g.logMu.Unlock()
		return
	}
	g.log[k] = now
	g.logMu.Unlock()
	c.svc.Security.Log(seclog.Event{Event: event, Severity: sev, Outcome: "failure", SrcIP: ip, Method: r.Method, Path: r.URL.Path,
		Target: target, Detail: detail})
}

// Healthz — без входу, для моніторингу (агент Wazuh, Docker healthcheck): 200 ok | 503 degraded. Подробиць немає —
// вони в журналі безпеки.
func (c *Controller) Healthz(w http.ResponseWriter, r *http.Request) {
	if !c.svc.Mirror.Healthy() {
		views.Text(w, http.StatusServiceUnavailable, "degraded")
		return
	}
	views.Text(w, http.StatusOK, "ok")
}
