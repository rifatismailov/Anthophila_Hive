package dto

import (
	"testing"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func TestRequestsBindAndValidate(t *testing.T) {
	tr := TargetFrom(FormValues{"id": "pollen", "kind": "editions-branch", "token": "hive:a", "token_other": " env:B ", "editions": "full, nocrit vendor", "public": "on"})
	m := tr.ToModel()
	if m.Token != "env:B" || !m.Public || len(m.Editions) != 3 || m.Editions[2] != "vendor" {
		t.Fatalf("target: %+v", m)
	}
	if err := (TargetTokenRequest{ID: "x", Token: "nonsense"}).Validate(); err == nil {
		t.Fatal("bad secret reference accepted")
	}
	if err := (TargetTokenRequest{ID: "x"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := AutoAckFrom(FormValues{"id": "pollen", "on": "1", "confirm": "polen"}).Validate(); err == nil {
		t.Fatal("auto_ack without the typed id")
	}
	if err := AutoAckFrom(FormValues{"id": "pollen", "on": "0"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := CycleAcceptFrom(FormValues{"v": "v1.0.2", "confirm": " v1.0.2 "}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (RuleDeleteRequest{Name: "a.yar", Confirm: "b.yar"}).Validate(); err == nil {
		t.Fatal("delete without the typed name")
	}
	if err := (ConfirmedNameRequest{Name: "src", Confirm: "x"}).Validate("source name"); err == nil || err.Error() != "type the source name src to remove it" {
		t.Fatalf("remove source: %v", err)
	}
	a := AutoSettingsFrom(FormValues{"enabled": "on", "schedule": " 04:30 ", "max_rule_change": " 50 ", "clean_set": "/srv/clean"}).ToModel()
	if !a.Enabled || a.Schedule != "04:30" || a.MaxRuleChange != 50 || a.CleanSet != "/srv/clean" {
		t.Fatalf("auto: %+v", a)
	}
	if r := RuleFrom(FormValues{"text": "a\r\nb", "name": " x.yar ", "new": "1"}); r.Text != "a\nb" || r.Name != "x.yar" || !r.New {
		t.Fatalf("rule: %+v", r)
	}
	if s := (SourceAddRequest{Name: "n", URL: "u", Release: "v1", SHA256: "ab"}).ToModel(); s.Pin != "release:v1" || s.SHA256 != "ab" {
		t.Fatalf("source: %+v", s)
	}
	if (CriticalSourceRequest{}).ToModel() != nil {
		t.Fatal("empty critical source is not nil")
	}
	if TOTPFrom(FormValues{"secret": "S", "off": "1"}).Secret != "" {
		t.Fatal("TOTP off keeps the secret")
	}
	if !ListsPublishFrom(FormValues{"confirm": " yes "}).Confirmed || ListsPublishFrom(FormValues{"confirm": "y"}).Confirmed {
		t.Fatal("lists publish confirm")
	}
	if !BuildFrom(FormValues{}).CheckTargets || BuildFrom(FormValues{"offline": "on"}).CheckTargets {
		t.Fatal("build offline")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{"/rules?ws=a": "/rules?ws=a", "//evil": "/", "/\\evil": "/", "https://x/": "/", "": "/", "rules": "/"} {
		if got := SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMappersHideSecrets(t *testing.T) {
	w := &workspace.WS{Cfg: workspace.Config{Name: "org", Targets: []workspace.Target{{ID: "m", Kind: "folder", PCsToken: "hive:read", Token: "hive:push"}},
		Auto: workspace.AutoConfig{Enabled: true}}}
	v := ToWorkspaceView(w)
	if v.Name != "org" || v.Auto.At == "" || v.Auto.Limit != workspace.DefaultMaxRuleChange || v.Targets[0].Token != "hive:push" {
		t.Fatalf("workspace view: %+v", v)
	}
	if ToSession(&auth.Session{User: &auth.User{Name: "a", Role: auth.Publisher}, CSRF: "c"}).User.Role != auth.Publisher.String() {
		t.Fatal("session role")
	}
	if ToCycleView(nil) != nil || ToWorkspaceView(nil) != nil {
		t.Fatal("nil models")
	}
	if r := ToReleaseView(store.Release{Version: "v1", Report: `{"secret":1}`}); r.Version != "v1" {
		t.Fatalf("release: %+v", r)
	}
}
