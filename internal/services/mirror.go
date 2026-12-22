package services

import (
	"crypto/subtle"
	"errors"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
)

// Дзеркало: опубліковані теки цілей-тек (folder / editions-folder / lists-folder) — лише читання, лише файли з теки
// цілі і ЛИШЕ з токеном читання цілі (pcs_token — секрет у сховищі Hive). Ціль без токена не роздається.

// ErrNotFound — немає такого файлу в дзеркалі (або його не можна віддати).
var ErrNotFound = errors.New("not found")

// MirrorKind — вид цілі, яку роздає дзеркало.
func MirrorKind(k string) bool { return k == "folder" || k == "editions-folder" || k == "lists-folder" }

type mirrorSvc struct{ *core }

func (s mirrorSvc) Lookup(id string) (root, tokenRef string) {
	for _, name := range s.a.Workspaces() {
		ws, err := s.ws(name)
		if err != nil {
			continue
		}
		for _, t := range ws.Cfg.Targets {
			if t.ID == id && MirrorKind(t.Kind) && t.Path != "" {
				root, tokenRef = t.Path, t.PCsToken
			}
		}
	}
	if root == "" || tokenRef == "" {
		return "", ""
	}
	return root, tokenRef
}

// Allowed — токен збігається з секретом цілі (порівняння за сталий час).
func (s mirrorSvc) Allowed(ref, given string) bool {
	if given == "" || ref == "" {
		return false
	}
	want, err := s.a.SecretForMirror(ref)
	if err != nil || len(want) == 0 {
		return false
	}
	defer secrets.Wipe(want)
	return subtle.ConstantTimeCompare(want, []byte(given)) == 1
}

func (s mirrorSvc) IDs(given string) []string {
	var ids []string
	for _, name := range s.a.Workspaces() {
		ws, err := s.ws(name)
		if err != nil {
			continue
		}
		for _, t := range ws.Cfg.Targets {
			if MirrorKind(t.Kind) && t.Path != "" && t.PCsToken != "" && s.Allowed(t.PCsToken, given) {
				ids = append(ids, t.ID)
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// Resolve — шлях у межах root: без прихованих і тимчасових файлів, без виходу за теку (і через посилання).
func (s mirrorSvc) Resolve(root, sub string) (string, os.FileInfo, []string, error) {
	clean := path.Clean("/" + sub)
	for _, p := range strings.Split(clean, "/") {
		if strings.HasPrefix(p, ".") && p != "" {
			return "", nil, nil, ErrNotFound // приховані й тимчасові файли (.tmp) — ні
		}
	}
	full := filepath.Join(root, filepath.FromSlash(clean))
	if rel, err := filepath.Rel(root, full); err != nil || strings.HasPrefix(rel, "..") {
		return "", nil, nil, ErrNotFound
	}
	// посилання посередині шляху теж: справжній шлях має лишатися в теці цілі
	realRoot, err1 := filepath.EvalSymlinks(root)
	realFull, err2 := filepath.EvalSymlinks(full)
	if err1 != nil || err2 != nil {
		return "", nil, nil, ErrNotFound
	}
	if rel, err := filepath.Rel(realRoot, realFull); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", nil, nil, ErrNotFound
	}
	fi, err := os.Lstat(full)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return "", nil, nil, ErrNotFound
	}
	if !fi.IsDir() {
		return full, fi, nil, nil
	}
	ents, err := os.ReadDir(full)
	if err != nil {
		return "", nil, nil, ErrNotFound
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
	return full, fi, names, nil
}

// mirrorHealth — стан дзеркал (ціль -> проблема; "" — гаразд) і коли востаннє повідомляли про проблему.
type mirrorHealth struct {
	mu       sync.Mutex
	problem  map[string]string
	reported map[string]time.Time
	checked  time.Time
}

// Check — кожна ціль-тека з токеном читання: тека є і не порожня, токен читається. Подія — при зміні стану
// і щогодини, поки проблема лишається.
func (s mirrorSvc) Check(now time.Time) {
	cur := map[string]string{}
	for _, name := range s.a.Workspaces() {
		ws, err := s.ws(name)
		if err != nil {
			continue
		}
		for _, t := range ws.Cfg.Targets {
			if !MirrorKind(t.Kind) || t.Path == "" || t.PCsToken == "" {
				continue
			}
			key := name + "/" + t.ID
			ents, err := os.ReadDir(t.Path)
			switch {
			case err != nil:
				cur[key] = "folder not readable: " + errClass(err)
			case len(ents) == 0:
				cur[key] = "folder is empty (nothing published)"
			default:
				if b, err := s.a.SecretForMirror(t.PCsToken); err != nil || len(b) == 0 {
					cur[key] = "read token not available (" + t.PCsToken + ")"
				} else {
					secrets.Wipe(b)
					cur[key] = ""
				}
			}
		}
	}
	h := &s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.problem == nil {
		h.problem, h.reported = map[string]string{}, map[string]time.Time{}
	}
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, was := cur[k], h.problem[k]
		ws, id, _ := strings.Cut(k, "/")
		switch {
		case p != "" && (p != was || now.Sub(h.reported[k]) >= time.Hour):
			seclog.Log(seclog.Event{Event: "mirror.unhealthy", Severity: seclog.Critical, Outcome: "failure", Workspace: ws, Target: id, Detail: p})
			h.reported[k] = now
		case p == "" && was != "":
			seclog.Log(seclog.Event{Event: "mirror.recovered", Severity: seclog.Low, Outcome: "success", Workspace: ws, Target: id})
			delete(h.reported, k)
		}
	}
	h.problem, h.checked = cur, now
}

func (s mirrorSvc) Checked() time.Time {
	s.health.mu.Lock()
	defer s.health.mu.Unlock()
	return s.health.checked
}

// Healthy — усі дзеркала гаразд (за останньою перевіркою).
func (s mirrorSvc) Healthy() bool {
	s.health.mu.Lock()
	defer s.health.mu.Unlock()
	for _, p := range s.health.problem {
		if p != "" {
			return false
		}
	}
	return true
}

func errClass(err error) string {
	switch {
	case os.IsNotExist(err):
		return "does not exist"
	case os.IsPermission(err):
		return "permission denied"
	}
	return "error"
}
