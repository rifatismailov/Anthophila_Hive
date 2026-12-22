package publish

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// EditionLists — нові підписані списки однієї редакції.
type EditionLists struct {
	ID    string
	Lists []*lists.Signed
}

// ListsUpdate — оновлення лише винятків у цілі редакцій: пакети правил, README і решта файлів лишаються як є;
// Root — додаткові файли в корені.
type ListsUpdate struct {
	Workspace string
	ListsKey  string
	MaxBytes  int64
	Editions  []EditionLists
	Root      map[string][]byte
	Message   string
	PublicAck bool // людина дозволила списки організації в цю публічну ціль (Target.ListsPublic)
}

// EditionsLists — опублікувати лише списки редакцій і перевірити записане так, як перевіряє updater.
// Теки редакції на цілі ще немає — лише для редакції без правил (інакше спершу реліз правил).
func EditionsLists(ws workspace.Config, t workspace.Target, in ListsUpdate, cur map[string]EditionState, e Env) (*Result, error) {
	if len(in.Editions) == 0 {
		return nil, fmt.Errorf("no editions with lists on target %s", t.ID)
	}
	if t.Public && ws.Visibility != "public" && !in.PublicAck {
		return nil, fmt.Errorf("target %s is public, workspace %s is private: the organisation's lists go there only after a person allows it once (Списки → Опублікувати → «дозволити публічно»)", t.ID, ws.Name)
	}
	for _, ed := range in.Editions {
		for _, l := range ed.Lists {
			if l == nil {
				return nil, fmt.Errorf("edition %s: list not signed", ed.ID)
			}
			if l.Serial <= cur[ed.ID].Serials[l.Kind] {
				return nil, fmt.Errorf("edition %s on %s already has %s serial %d - sign again", ed.ID, t.ID, l.File, cur[ed.ID].Serials[l.Kind])
			}
		}
	}
	for n := range in.Root {
		if strings.ContainsAny(n, "/\\") || editionFiles[n] {
			return nil, fmt.Errorf("root file %q not allowed", n)
		}
	}
	written := map[string][]byte{} // шлях -> вміст: списки, що публікуються зараз
	for _, ed := range in.Editions {
		for _, l := range ed.Lists {
			written[ed.ID+"/"+l.File] = l.Data
			written[ed.ID+"/"+l.File+".sig"] = l.Sig
		}
	}
	res := &Result{}
	var readBack func(p string) ([]byte, error)
	switch t.Kind {
	case "editions-folder":
		for _, ed := range in.Editions {
			d := filepath.Join(t.Path, ed.ID)
			if err := os.MkdirAll(d, 0o755); err != nil {
				return nil, err
			}
			for _, l := range ed.Lists { // підпис, потім файл — як ставить updater
				if err := writeReplace(filepath.Join(d, l.File+".sig"), l.Sig); err != nil {
					return nil, err
				}
				if err := writeReplace(filepath.Join(d, l.File), l.Data); err != nil {
					return nil, err
				}
			}
		}
		// списки в інших теках (редакції з правилами від старого Hive) — прибрати: винятки лише в редакціях без правил
		if ents, err := os.ReadDir(t.Path); err == nil {
			for _, x := range ents {
				if x.IsDir() && !strings.HasPrefix(x.Name(), ".") {
					for _, n := range listFiles {
						if _, ok := written[x.Name()+"/"+n]; !ok {
							os.Remove(filepath.Join(t.Path, x.Name(), n))
						}
					}
				}
			}
		}
		for n, b := range in.Root {
			if err := writeReplace(filepath.Join(t.Path, n), b); err != nil {
				return nil, err
			}
		}
		res.Location = t.Path
		readBack = func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(t.Path, filepath.FromSlash(p))) }
	case "editions-branch":
		r, err := e.repo(t)
		if err != nil {
			return nil, err
		}
		expected, err := r.RemoteHead(t.Repo, t.Branch)
		if err != nil {
			return nil, err
		}
		files := map[string][]byte{}
		if expected != "" {
			c, err := r.FetchBranch(t.Repo, t.Branch)
			if err != nil {
				return nil, err
			}
			names, err := r.Files(c)
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				b, err := r.Show(c, n)
				if err != nil {
					return nil, err
				}
				files[n] = b
			}
		}
		for n := range files { // списки в теках редакцій — лише ті, що публікуються зараз
			for _, o := range listFiles {
				if strings.HasSuffix(n, "/"+o) && strings.Count(n, "/") == 1 {
					delete(files, n)
				}
			}
		}
		for n, b := range written {
			files[n] = b
		}
		for n, b := range in.Root {
			files[n] = b
		}
		msg := in.Message
		if msg == "" {
			msg = "DocScan lists (Anthophila_Hive, " + ws.Name + ")"
		}
		c, err := r.OrphanTreeCommit(files, msg)
		if err != nil {
			return nil, err
		}
		if err := r.ForcePushBranch(t.Repo, c, t.Branch, expected); err != nil {
			return nil, err
		}
		got, err := r.FetchBranch(t.Repo, t.Branch)
		if err != nil {
			return nil, err
		}
		if got != c {
			return nil, fmt.Errorf("branch %s is %s after the push, expected %s", t.Branch, got, c)
		}
		res.Location, res.Commit = t.Repo+" "+t.Branch, c
		e.say("pushed %s to %s %s (lists only, one commit, no history)", c[:8], t.Repo, t.Branch)
		readBack = func(p string) ([]byte, error) {
			b, err := r.Show(got, p)
			if err == nil && b == nil {
				return nil, fmt.Errorf("published branch has no %s", p)
			}
			return b, err
		}
	default:
		return nil, fmt.Errorf("target %s is %s, not an editions target", t.ID, t.Kind)
	}
	var ids []string
	for _, ed := range in.Editions {
		ids = append(ids, ed.ID)
		for _, l := range ed.Lists {
			data, err := readBack(ed.ID + "/" + l.File)
			if err != nil {
				return res, err
			}
			sig, err := readBack(ed.ID + "/" + l.File + ".sig")
			if err != nil {
				return res, err
			}
			if _, _, err := lists.VerifySignedMax(data, sig, l.Kind, []string{in.ListsKey}, cur[ed.ID].Serials[l.Kind], lists.Limit(in.MaxBytes)); err != nil {
				return res, fmt.Errorf("edition %s: published %s does not pass the updater check: %w", ed.ID, l.File, err)
			}
		}
	}
	sort.Strings(ids)
	e.say("lists checked as the updater checks them: %s", strings.Join(ids, ", "))
	return res, nil
}
