package seclog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLineFormat(t *testing.T) {
	f := filepath.Join(t.TempDir(), "logs", "security.log")
	if err := Setup(Config{File: f, Host: "hive-1"}); err != nil {
		t.Fatal(err)
	}
	Log(Event{Event: "auth.login_failed", Severity: Medium, User: "eve\nForged line", SrcIP: "10.0.0.5"})
	b, _ := os.ReadFile(f)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("a control character split the line: %q", b)
	}
	m := regexp.MustCompile(`^[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d hive-1 anthophila-hive: (\{.*\})$`).FindStringSubmatch(lines[0])
	if m == nil {
		t.Fatalf("not syslog-shaped: %q", lines[0])
	}
	var e map[string]string
	if err := json.Unmarshal([]byte(m[1]), &e); err != nil {
		t.Fatal(err)
	}
	if e["hive_event"] != "auth.login_failed" || e["srcip"] != "10.0.0.5" || e["srcuser"] != "eve Forged line" || e["ts"] == "" {
		t.Fatalf("fields: %v", e)
	}
}

func TestFromAudit(t *testing.T) {
	for _, c := range []struct{ action, detail, event, sev string }{
		{"login", "10.0.0.1", "auth.login", Low},
		{"login-failed", "10.0.0.1", "auth.login_failed", Medium},
		{"user", "add ivan viewer", "user.created", High},
		{"user", "role ivan admin", "user.role_changed", High},
		{"user", "ivan disabled=true", "user.disabled", High},
		{"user", "TOTP false", "user.totp_disabled", High},
		{"keystore", "passphrase changed", "keystore.changed", High},
		{"secret", "hive:x allowed for the schedule", "secret.changed", High},
		{"publish", "lists -> pollen: error: push refused", "publish", Medium},
		{"publish", "lists -> pollen: ok", "publish", Low},
		{"rule", "save org/x", "audit.rule", Low},
	} {
		e := FromAudit("*", "admin", c.action, c.detail)
		if e.Event != c.event || e.Severity != c.sev || e.Workspace != "" {
			t.Errorf("%s %q: %+v", c.action, c.detail, e)
		}
	}
	if e := FromAudit("org", "a", "login", "10.1.1.1"); e.SrcIP != "10.1.1.1" || e.Detail != "" {
		t.Errorf("login ip: %+v", e)
	}
}
