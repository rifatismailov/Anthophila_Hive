package lists

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
)

func TestSignLikeDocScan(t *testing.T) {
	seed, pub, _ := manifest.NewSeed()
	l := &orglists.List{Schema: 1, Serial: 5, Entries: []orglists.Entry{
		{SHA256: "  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ", Comment: "x"},
		{SHA256: strings.Repeat("b", 64), Comment: "app"},
	}}
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	s, err := Sign(l, "white", seed, pub, 20261122120000, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Serial != 20261122120001 {
		t.Fatalf("serial %d (must exceed the published one)", s.Serial)
	}
	// підписано нормалізовані байти
	if !strings.Contains(string(s.Data), strings.Repeat("a", 64)) {
		t.Fatalf("not normalized:\n%s", s.Data)
	}
	if _, _, err := VerifySigned(s.Data, s.Sig, "white", []string{pub}, 20261122120000); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySigned(s.Data, s.Sig, "white", []string{pub}, s.Serial); err == nil {
		t.Fatal("same serial accepted")
	}
	tampered := []byte(strings.Replace(string(s.Data), "app", "evil", 1))
	if _, _, err := VerifySigned(tampered, s.Sig, "white", []string{pub}, 0); err == nil {
		t.Fatal("tampered list accepted")
	}
	_, other, _ := manifest.NewSeed()
	if _, err := Sign(l, "white", seed, other, 0, now); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestCanonicalRejectsWhatPCsReject(t *testing.T) {
	bad := &orglists.List{Schema: 1, Entries: []orglists.Entry{{SHA256: "abc", Comment: "x"}}}
	if _, _, err := Canonical(bad, "white"); err == nil || !strings.Contains(err.Error(), "64 hex") {
		t.Fatalf("got %v", err)
	}
	none := &orglists.List{Schema: 1, Entries: []orglists.Entry{{Comment: "no hash"}}}
	if _, _, err := Canonical(none, "white"); err == nil {
		t.Fatal("entry without sha256 accepted")
	}
}

// Старий список (path / lnk_target, DocScan до bfd03c3d): читається, такі записи не діють, Warnings їх показує,
// а збережений / підписаний список їх уже не має.
func TestOldPathEntries(t *testing.T) {
	dir := t.TempDir()
	old := `{"schema":1,"serial":20261201155143,"entries":[
{"path":"C:\\Tools\\setup.exe","comment":"setup"},
{"lnk_target":"\\\\fileserver\\BIN\\","comment":"bin"},
{"sha256":"` + strings.Repeat("C", 64) + `","path":"C:\\Apps\\app.exe","comment":"app"}
]}`
	if err := os.WriteFile(filepath.Join(dir, "whitelist.json"), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Load(dir, "white")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 1 || l.Entries[0].SHA256 != strings.Repeat("c", 64) || len(l.Ignored) != 3 {
		t.Fatalf("entries %+v ignored %q", l.Entries, l.Ignored)
	}
	var n int
	for _, w := range Warnings(l) {
		if strings.Contains(w.Text, "лише за sha256") {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d warnings about old entries: %+v", n, Warnings(l))
	}
	if err := Save(dir, "white", l); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "whitelist.json"))
	if strings.Contains(string(b), "path") || strings.Contains(string(b), "lnk_target") {
		t.Fatalf("saved:\n%s", b)
	}
	if _, err := orglists.ParseNew(b); err != nil {
		t.Fatal(err)
	}
}

func TestWarnings(t *testing.T) {
	white := &orglists.List{Schema: 1, Entries: []orglists.Entry{
		{SHA256: strings.Repeat("1", 64)},
		{SHA256: strings.Repeat("1", 64), Comment: "again"},
	}}
	var all []string
	for _, w := range Warnings(white) {
		all = append(all, w.Text)
	}
	s := strings.Join(all, "\n")
	for _, want := range []string{"немає comment", "повтор запису 0"} {
		if !strings.Contains(s, want) {
			t.Errorf("no warning %q in:\n%s", want, s)
		}
	}
}

func TestNextSerial(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if s := NextSerial(now); s != 20260102030405 {
		t.Fatal(s)
	}
	if s := NextSerial(now, 20270000000000); s != 20270000000001 {
		t.Fatal(s)
	}
}
