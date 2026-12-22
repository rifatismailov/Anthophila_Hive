package seclog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLineFormat(t *testing.T) {
	f := filepath.Join(t.TempDir(), "logs", "security.json")
	if err := Setup(Config{File: f, Host: "hive-1"}); err != nil {
		t.Fatal(err)
	}
	Log(Event{Event: "auth.login_failed", Severity: Medium, User: "eve\nForged line", SrcIP: "10.0.0.5", Method: "POST",
		Path: "/login?next=/x", Status: 401, Workspace: "org"})
	Log(Event{Event: "mirror.blocked", Severity: Critical})
	b, _ := os.ReadFile(f)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("a control character split the line: %q", b)
	}
	var e map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil { // NDJSON: рядок — чистий JSON, без префікса
		t.Fatalf("not JSON: %q: %v", lines[0], err)
	}
	for k, want := range map[string]any{"app_name": "anthophila-hive", "level": "WARN", "event_type": "auth.login_failed",
		"user_id": "eve Forged line", "client_ip": "10.0.0.5", "method": "POST", "endpoint": "/login", "status_code": 401.0} {
		if e[k] != want {
			t.Errorf("%s = %v, want %v", k, e[k], want)
		}
	}
	if _, err := time.Parse(time.RFC3339, e["timestamp"].(string)); err != nil {
		t.Errorf("timestamp: %v", err)
	}
	m := e["metadata"].(map[string]any)
	if m["severity"] != "medium" || m["workspace"] != "org" || m["host"] != "hive-1" {
		t.Errorf("metadata: %v", m)
	}
	for _, k := range []string{"timestamp", "app_name", "level", "event_type", "user_id", "client_ip", "method", "endpoint", "status_code", "message", "metadata"} {
		if !strings.Contains(lines[1], `"`+k+`":`) {
			t.Errorf("field %s missing in %s", k, lines[1])
		}
	}
	if !strings.Contains(lines[1], `"level":"CRITICAL"`) {
		t.Errorf("critical: %s", lines[1])
	}
}

func TestLevelOf(t *testing.T) {
	for sev, want := range map[string]string{Info: "INFO", Low: "INFO", Medium: "WARN", High: "WARN", Critical: "CRITICAL", "": "INFO"} {
		if got := LevelOf(sev); got != want {
			t.Errorf("%q: %s", sev, got)
		}
	}
	if r := RecordOf(Event{Severity: Low, Level: LevelCritical}, "h", time.Now()); r.Level != "CRITICAL" {
		t.Errorf("explicit level: %s", r.Level)
	}
	if r := RecordOf(Event{Severity: Low, Level: "debug"}, "h", time.Now()); r.Level != "INFO" {
		t.Errorf("unknown level: %s", r.Level)
	}
}

func TestRedact(t *testing.T) {
	secrets := []string{"hunter2pass", "ghp_abcdefghijklmnopqrstuvwxyz0123", "github_pat_11AAAAAAA0abcdefghijklmnop",
		"s3cr3t-value", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Zm9vOmJhcmJhego=", "tok3n-in-url", "ivan.petrenko@example.org"}
	in := []string{
		"password=hunter2pass", "login failed: Password: hunter2pass", `{"token":"s3cr3t-value"}`,
		"push with ghp_abcdefghijklmnopqrstuvwxyz0123 refused", "github_pat_11AAAAAAA0abcdefghijklmnop",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Basic Zm9vOmJhcmJhego=", "git push https://hive:tok3n-in-url@github.com/x/y.git", "contact ivan.petrenko@example.org",
	}
	for _, s := range in {
		out := Redact(s)
		for _, sec := range secrets {
			if strings.Contains(out, sec) {
				t.Errorf("%q -> %q still has %q", s, out, sec)
			}
		}
	}
	// звичайні повідомлення не псуються
	for _, s := range []string{"form token mismatch", "git@github.com:org/rules.git", "hive:git_token allowed for the schedule",
		"needs admin, has editor", "wrong keystore passphrase"} {
		if got := Redact(s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
}

func TestSanitize(t *testing.T) {
	m := Sanitize(map[string]any{"password": "x1", "keystore_password": "x2", "Authorization": "Bearer abcdefghijk",
		"Cookie": "hive_session=abc", "csrf": "t", "api-key": "k", "key": "k2", "totp": "123456", "files": 3, "ok": true,
		"note": "pass=hunter2pass", "key_id": "f1155e4e", "nested": map[string]any{"token": "deep", "n": 1},
		"list": []string{"secret: abc123def"}})
	for _, k := range []string{"password", "keystore_password", "Authorization", "Cookie", "csrf", "api-key", "key", "totp"} {
		if m[k] != "[REDACTED]" {
			t.Errorf("%s = %v", k, m[k])
		}
	}
	if m["files"] != 3 || m["ok"] != true || m["key_id"] != "f1155e4e" {
		t.Errorf("plain values changed: %v", m)
	}
	if strings.Contains(m["note"].(string), "hunter2pass") || strings.Contains(m["list"].([]string)[0], "abc123def") {
		t.Errorf("value not redacted: %v", m)
	}
	if n := m["nested"].(map[string]any); n["token"] != "[REDACTED]" || n["n"] != 1 {
		t.Errorf("nested: %v", n)
	}
	b, _ := json.Marshal(RecordOf(Event{Event: "x", Detail: "token=abc123xyz", Target: "https://u:pw123456@h/x", Meta: map[string]any{"session": "s"}}, "h", time.Now()))
	for _, sec := range []string{"abc123xyz", "pw123456", `"s"`} {
		if strings.Contains(string(b), sec) {
			t.Errorf("record leaks %s: %s", sec, b)
		}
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
