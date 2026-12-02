package web

import (
	"crypto/subtle"
	"net"
	"sync"
	"time"

	"fmt"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"html"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Дзеркало: опубліковані теки цілей-тек (folder / editions-folder / lists-folder) — лише читання, лише файли з теки
// цілі і ЛИШЕ з токеном читання цілі (pcs_token — секрет у сховищі Hive): "Authorization: token <T>" (як шле
// DocScanUpdater), "Bearer <T>" або Basic (браузер: будь-яке ім'я, пароль — токен). Ціль без токена не роздається.
// ПК: rules.mirror.url = lists.url = https://<Hive>/mirror/<ціль>/<редакція>.

func mirrorKind(k string) bool { return k == "folder" || k == "editions-folder" || k == "lists-folder" }

func (s *Server) mirror(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/mirror/")
	id, sub, _ := strings.Cut(rest, "/")
	given := mirrorToken(r)
	if id == "" {
		s.mirrorIndex(w, r, given)
		return
	}
	root, tokenRef := "", ""
	for _, name := range s.app.Workspaces() {
		ws, err := s.app.WS(name)
		if err != nil {
			continue
		}
		for _, t := range ws.Cfg.Targets {
			if t.ID == id && mirrorKind(t.Kind) && t.Path != "" {
				root, tokenRef = t.Path, t.PCsToken
			}
		}
	}
	if root == "" || tokenRef == "" { // невідома ціль або ціль без токена — не роздається (не кажемо, яка саме)
		s.mirrorLog(r, "mirror.not_found", seclog.Low, id, "unknown mirror")
		http.NotFound(w, r)
		return
	}
	if s.mirrorBlocked(r) {
		s.mirrorLog(r, "mirror.blocked", seclog.Critical, id, "20 wrong tokens in 10 minutes - refused for now")
		http.Error(w, "too many wrong tokens - wait", http.StatusTooManyRequests)
		return
	}
	if !s.mirrorAllowed(tokenRef, given) {
		s.mirrorLog(r, "mirror.denied", seclog.Medium, id, map[bool]string{true: "no token", false: "wrong token"}[given == ""])
		s.mirrorFailed(r)
		s.mirrorDenied(w, r)
		return
	}
	clean := path.Clean("/" + sub)
	for _, p := range strings.Split(clean, "/") {
		if strings.HasPrefix(p, ".") && p != "" {
			http.NotFound(w, r) // приховані й тимчасові файли (.tmp) — ні
			return
		}
	}
	full := filepath.Join(root, filepath.FromSlash(clean))
	if rel, err := filepath.Rel(root, full); err != nil || strings.HasPrefix(rel, "..") {
		http.NotFound(w, r)
		return
	}
	// посилання посередині шляху теж: справжній шлях має лишатися в теці цілі
	realRoot, err1 := filepath.EvalSymlinks(root)
	realFull, err2 := filepath.EvalSymlinks(full)
	if err1 != nil || err2 != nil {
		http.NotFound(w, r)
		return
	}
	if rel, err := filepath.Rel(realRoot, realFull); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		http.NotFound(w, r)
		return
	}
	fi, err := os.Lstat(full)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	if fi.IsDir() {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
			return
		}
		ents, err := os.ReadDir(full)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var names []string
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".") || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			n := e.Name()
			if e.IsDir() {
				n += "/"
			}
			names = append(names, n)
		}
		sort.Strings(names)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>mirror %s</title><h1>/mirror/%s%s</h1><ul>", html.EscapeString(id), html.EscapeString(id), html.EscapeString(clean))
		if clean != "/" {
			fmt.Fprint(w, `<li><a href="../">../</a></li>`)
		}
		for _, n := range names {
			fmt.Fprintf(w, `<li><a href="%s">%s</a></li>`, html.EscapeString(n), html.EscapeString(n))
		}
		fmt.Fprint(w, "</ul>")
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

// mirrorAllowed — токен збігається з секретом цілі (порівняння за сталий час).
func (s *Server) mirrorAllowed(ref, given string) bool {
	if given == "" || ref == "" {
		return false
	}
	want, err := s.app.SecretForMirror(ref)
	if err != nil || len(want) == 0 {
		return false
	}
	defer secrets.Wipe(want)
	return subtle.ConstantTimeCompare(want, []byte(given)) == 1
}

func (s *Server) mirrorDenied(w http.ResponseWriter, r *http.Request) {
	time.Sleep(300 * time.Millisecond) // перебір токенів — повільно
	w.Header().Set("WWW-Authenticate", `Basic realm="Anthophila Hive mirror (password: the read token)"`)
	http.Error(w, "the read token is needed", http.StatusUnauthorized)
}

func (s *Server) mirrorIndex(w http.ResponseWriter, r *http.Request, given string) {
	var ids []string
	for _, name := range s.app.Workspaces() {
		ws, err := s.app.WS(name)
		if err != nil {
			continue
		}
		for _, t := range ws.Cfg.Targets {
			if mirrorKind(t.Kind) && t.Path != "" && t.PCsToken != "" && s.mirrorAllowed(t.PCsToken, given) {
				ids = append(ids, t.ID)
			}
		}
	}
	if len(ids) == 0 {
		s.mirrorLog(r, "mirror.denied", seclog.Medium, "", map[bool]string{true: "no token", false: "wrong token"}[given == ""])
		s.mirrorDenied(w, r)
		return
	}
	sort.Strings(ids)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><meta charset=utf-8><title>mirror</title><h1>/mirror/</h1><ul>")
	for _, id := range ids {
		fmt.Fprintf(w, `<li><a href="%s/">%s/</a></li>`, html.EscapeString(id), html.EscapeString(id))
	}
	fmt.Fprint(w, "</ul>")
}

// mirrorFails — невдалі токени за адресою (перебір токена — ні): 20 за 10 хвилин, далі 429.
type mirrorFails struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) mirrorBlocked(r *http.Request) bool {
	s.mfails.mu.Lock()
	defer s.mfails.mu.Unlock()
	ip, cut := clientIP(r), time.Now().Add(-10*time.Minute)
	var keep []time.Time
	for _, t := range s.mfails.m[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if s.mfails.m == nil {
		s.mfails.m = map[string][]time.Time{}
	}
	if len(keep) == 0 {
		delete(s.mfails.m, ip)
	} else {
		s.mfails.m[ip] = keep
	}
	return len(keep) >= 20
}

func (s *Server) mirrorFailed(r *http.Request) {
	s.mfails.mu.Lock()
	defer s.mfails.mu.Unlock()
	if s.mfails.m == nil {
		s.mfails.m = map[string][]time.Time{}
	}
	ip := clientIP(r)
	if len(s.mfails.m) > 10000 { // пам'ять не росте без меж
		s.mfails.m = map[string][]time.Time{}
	}
	s.mfails.m[ip] = append(s.mfails.m[ip], time.Now())
}
