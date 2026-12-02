package hive

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Критичні правила з приватного git-репозиторію (напр. docscan-critical на Forgejo) за токеном: critical/*.yar — у
// простір (приватний git простору; у пакет — лише всередині підписаного zip), tests/match і tests/no-match — у
// сховище Hive (у git — лише sha256). Синхронізація — повна заміна: чого в репозиторії більше немає, прибирається.
// Сирі файли не потрапляють у журнал, а токен — лише посилання на секрет.

// SetCriticalSource — звідки брати критичні правила (nil — лише ручний імпорт).
func (a *App) SetCriticalSource(w *workspace.WS, cs *workspace.CriticalSource, who string) error {
	if cs != nil {
		cs.URL, cs.Ref = strings.TrimSpace(cs.URL), strings.TrimSpace(cs.Ref)
		if cs.URL == "" {
			return fmt.Errorf("critical source: the repository URL is needed")
		}
		if strings.Contains(cs.URL, "@") && strings.HasPrefix(cs.URL, "http") {
			return fmt.Errorf("critical source: no credentials in the URL - the token goes as a secret reference")
		}
		if cs.Ref == "" {
			cs.Ref = "main"
		}
		if cs.Token != "" && !strings.Contains(cs.Token, ":") {
			cs.Token = "hive:" + cs.Token
		}
	}
	w.Cfg.CriticalSource = cs
	if err := w.SaveConfig(); err != nil {
		return err
	}
	what := "manual import only"
	if cs != nil {
		what = cs.URL + " " + cs.Ref
	}
	a.DB.Audit(w.Cfg.Name, who, "critical", "source: "+what)
	return a.commit(w, "critical rules source: "+what, who)
}

// SyncCritical — забрати критичні правила й тести з репозиторію; changed — щось змінилося (закомічено).
func (a *App) SyncCritical(w *workspace.WS, who string) (changed bool, nRules, nTests int, err error) {
	cs := w.Cfg.CriticalSource
	if cs == nil {
		return false, 0, 0, fmt.Errorf("no critical rules source (Правила джерел → критичні правила)")
	}
	auth, err := a.auth(cs.Token)
	if err != nil {
		return false, 0, 0, err
	}
	src := workspace.Source{ID: "critical-" + w.Cfg.Name, Kind: "git", URL: cs.URL, Ref: cs.Ref}
	r, err := a.Cache.Fetch(src, auth)
	if err != nil {
		return false, 0, 0, fmt.Errorf("critical source: %w", err)
	}
	c, err := r.Resolve(cs.Ref)
	if err != nil || c == "" {
		return false, 0, 0, fmt.Errorf("critical source: %q is not a commit there", cs.Ref)
	}
	src.Commit = c
	tmp, err := os.MkdirTemp("", "hive-critical-")
	if err != nil {
		return false, 0, 0, err
	}
	defer os.RemoveAll(tmp)
	if err := a.Cache.Extract(src, tmp); err != nil {
		return false, 0, 0, err
	}
	// правила: повна заміна critical/*.yar
	up := map[string][]byte{}
	names, _ := filepath.Glob(filepath.Join(tmp, "critical", "*"))
	for _, p := range names {
		n := filepath.Base(p)
		if strings.HasPrefix(n, ".") {
			continue
		}
		if !contract.CriticalNameRe.MatchString(n) {
			return false, 0, 0, fmt.Errorf("critical/%s: not NAME.yar", n)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return false, 0, 0, err
		}
		up[n] = b
	}
	if len(up) == 0 {
		return false, 0, 0, fmt.Errorf("critical source %s @ %s has no critical/*.yar - nothing changed", cs.URL, c[:8])
	}
	for _, n := range w.OwnFiles("critical") {
		if _, ok := up[n]; !ok {
			os.Remove(w.OwnPath("critical", n))
		}
	}
	for n, b := range up {
		if err := os.WriteFile(w.OwnPath("critical", n), b, 0o644); err != nil {
			return false, 0, 0, err
		}
	}
	// тести: усі тести scope critical — з репозиторію (документи — у сховище, у git — sha256)
	old, _ := w.Tests()
	var tests []workspace.TestCase
	for _, t := range old {
		if t.Scope != "critical" {
			tests = append(tests, t)
		}
	}
	seen := map[string]bool{}
	for _, exp := range []string{"match", "no-match"} {
		root := filepath.Join(tmp, "tests", exp)
		err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() || strings.HasPrefix(fi.Name(), ".") {
				return nil
			}
			sha, _, err := a.Blobs.PutFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			if seen[exp+sha] {
				return nil
			}
			seen[exp+sha] = true
			added := time.Now().UTC().Format("2006-01-02")
			for _, t := range old { // той самий документ — та сама дата / автор
				if t.Scope == "critical" && t.Blob == sha && t.Expect == exp {
					added, who = t.Added, t.By
				}
			}
			tests = append(tests, workspace.TestCase{Scope: "critical", Expect: exp, Blob: sha, Name: filepath.ToSlash(rel), Kind: "document", Added: added, By: who})
			nTests++
			return nil
		})
		if err != nil {
			return false, 0, 0, err
		}
	}
	if err := w.SaveTests(tests); err != nil {
		return false, 0, 0, err
	}
	nRules = len(up)
	if st, _ := w.Repo.Line("status", "--porcelain"); st != "" {
		changed = true
		if err := a.commit(w, fmt.Sprintf("critical rules from %s @ %s: %d file(s), %d test document(s)", cs.Ref, c[:12], nRules, nTests), who); err != nil {
			return false, 0, 0, err
		}
		a.DB.Audit(w.Cfg.Name, who, "critical", fmt.Sprintf("synced @ %s: %d file(s), %d test(s)", c[:12], nRules, nTests))
	}
	w.Cfg.CriticalSource.Commit = c
	return changed, nRules, nTests, a.ReindexOwn(w)
}
