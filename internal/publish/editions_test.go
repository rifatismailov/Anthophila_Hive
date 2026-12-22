package publish

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func signedWhite(t *testing.T, prev int64) (white *lists.Signed, pub string) {
	t.Helper()
	seed, pub, _ := manifest.NewSeed()
	l := &orglists.List{Schema: 1, Entries: []orglists.Entry{{SHA256: strings.Repeat("b", 64), Comment: "our tool"}}}
	white, err := lists.Sign(l, "white", seed, pub, prev, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return
}

func editionsInput(t *testing.T, version, seed, pub string, prev int64) EditionsInput {
	dir := release(t, seed, pub, version)
	white, lpub := signedWhite(t, prev)
	return EditionsInput{Workspace: "org", Version: version, Created: time.Now(), RulesKey: pub, ListsKey: lpub, Hive: "test",
		Editions: []EditionFiles{
			{ID: "full", Title: "Повна", Description: "усе", Contents: "правила, критичні", RulesDir: dir, Files: 3, Critical: 1},
			{ID: "nocrit", Title: "Лише виявлення", Contents: "правила", RulesDir: dir, Files: 3},
			{ID: "lists", Title: "Винятки", Contents: "винятки", Lists: []*lists.Signed{white}},
		}}
}

func TestEditionsFolderAndBranch(t *testing.T) {
	seed, pub, _ := manifest.NewSeed()
	bare := filepath.Join(t.TempDir(), "pollen.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", bare).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, tg := range []workspace.Target{
		{ID: "pollen-dir", Kind: "editions-folder", Path: filepath.Join(t.TempDir(), "pollen")},
		{ID: "pollen", Kind: "editions-branch", Repo: bare, Branch: "main", Public: true},
	} {
		ws := workspace.Config{Name: "org", Visibility: "private"}
		e := env(t, pub)
		cur, err := CurrentEditions(tg, e)
		if err != nil || len(cur) != 0 {
			t.Fatalf("%s: empty target %v %v", tg.ID, cur, err)
		}
		if tg.Kind == "editions-branch" {
			closed := tg
			closed.Public = false
			if _, err := Editions(ws, closed, editionsInput(t, "v1.0.1", seed, pub, 0), cur, e); err == nil || !strings.Contains(err.Error(), "rules.mirror.token") {
				t.Fatalf("closed branch for rules: %v", err)
			}
		}
		in := editionsInput(t, "v1.0.1", seed, pub, 0)
		if tg.Public {
			// публічна ціль, приватний простір, у редакціях дані організації — лише з явним підтвердженням
			if _, err := Editions(ws, tg, in, cur, e); err == nil || !strings.Contains(err.Error(), "explicit confirmation") {
				t.Fatalf("public without ack: %v", err)
			}
			in.PublicAck = true
		}
		res, err := Editions(ws, tg, in, cur, e)
		if err != nil {
			t.Fatalf("%s: %v", tg.ID, err)
		}
		for id, rep := range res.Editions {
			if failed(rep) {
				t.Fatalf("%s/%s: %v", tg.ID, id, rep)
			}
		}
		if len(res.Editions) != 2 {
			t.Fatalf("%s: checked %d rules editions", tg.ID, len(res.Editions))
		}
		cur, err = CurrentEditions(tg, e)
		if err != nil {
			t.Fatal(err)
		}
		if cur["full"].Version != "v1.0.1" || cur["lists"].Version != "" || cur["lists"].Serials["white"] == 0 || cur["nocrit"].Serials["white"] != 0 {
			t.Fatalf("%s: state %+v", tg.ID, cur)
		}
		// README: корінь з таблицею, редакція з updater.json
		get := func(p string) string {
			if tg.Kind == "editions-folder" {
				b, _ := os.ReadFile(filepath.Join(tg.Path, p))
				return string(b)
			}
			b, _ := exec.Command("git", "--git-dir", bare, "show", "main:"+p).Output()
			return string(b)
		}
		if r := get("README.md"); !strings.Contains(r, "| [Повна](full/)") || !strings.Contains(r, `"mode": "github"`) || strings.Contains(r, `"mirror": { "url": "http`) ||
			!strings.Contains(r, `"extra_public_keys"`) || !strings.Contains(r, `/lists", "public_keys"`) {
			t.Fatalf("%s: root README:\n%s", tg.ID, r)
		}
		if r := get("lists/README.md"); strings.Contains(r, `"rules"`) || !strings.Contains(r, `"lists": { "url"`) {
			t.Fatalf("%s: lists README:\n%s", tg.ID, r)
		}
		if get("nocrit/whitelist.json") != "" || get("full/whitelist.json") != "" || get("nocrit/DocScan-rules-bundle.zip") == "" {
			t.Fatalf("%s: nocrit content", tg.ID)
		}
		// та сама версія ще раз — ні (ПК не ставлять рівну)
		in2 := editionsInput(t, "v1.0.1", seed, pub, cur["full"].Serials["white"])
		in2.PublicAck = true
		if _, err := Editions(ws, tg, in2, cur, e); err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("%s: same version again: %v", tg.ID, err)
		}
		// новіша; списки, що лишилися в теці редакції з правилами від старого Hive, прибираються
		if tg.Kind == "editions-folder" {
			os.WriteFile(filepath.Join(tg.Path, "full", "blacklist.json"), []byte("{}"), 0o644)
			os.WriteFile(filepath.Join(tg.Path, "full", "whitelist.json"), []byte("{}"), 0o644)
		}
		in3 := editionsInput(t, "v1.0.2", seed, pub, cur["lists"].Serials["white"])
		in3.PublicAck = true
		if _, err := Editions(ws, tg, in3, cur, e); err != nil {
			t.Fatalf("%s: v1.0.2: %v", tg.ID, err)
		}
		if get("full/whitelist.json") != "" || get("full/blacklist.json") != "" {
			t.Fatalf("%s: removed whitelist still there", tg.ID)
		}
	}
}

// Публікація лише винятків: списки, що лишились у теках редакцій з правилами від старого Hive, прибираються;
// пакети правил не чіпаються.
func TestEditionsListsDropsOldLists(t *testing.T) {
	seed, pub, _ := manifest.NewSeed()
	bare := filepath.Join(t.TempDir(), "pollen.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", bare).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, tg := range []workspace.Target{
		{ID: "dir", Kind: "editions-folder", Path: filepath.Join(t.TempDir(), "pollen")},
		{ID: "branch", Kind: "editions-branch", Repo: bare, Branch: "main", Public: true},
	} {
		ws := workspace.Config{Name: "org", Visibility: "public"}
		e := env(t, pub)
		// стара публікація: винятки і в full
		in := editionsInput(t, "v1.0.1", seed, pub, 0)
		in.Editions[0].Lists = in.Editions[2].Lists // той самий підписаний список, що й у lists
		if _, err := Editions(ws, tg, in, map[string]EditionState{}, e); err != nil {
			t.Fatal(err)
		}
		cur, _ := CurrentEditions(tg, e)
		if cur["full"].Serials["white"] == 0 {
			t.Fatalf("%s: setup: no whitelist in full", tg.ID)
		}
		white, lpub := signedWhite(t, cur["lists"].Serials["white"])
		if _, err := EditionsLists(ws, tg, ListsUpdate{Workspace: "org", ListsKey: lpub, Editions: []EditionLists{{ID: "lists", Lists: []*lists.Signed{white}}}}, cur, e); err != nil {
			t.Fatal(err)
		}
		cur, _ = CurrentEditions(tg, e)
		if cur["full"].Serials["white"] != 0 || cur["lists"].Serials["white"] != white.Serial || cur["full"].Version != "v1.0.1" {
			t.Fatalf("%s: after the lists publish %+v", tg.ID, cur)
		}
	}
}
