package secrets

import (
	"os"
	"strings"
)

// childEnvKeep — змінні оточення, які отримують дочірні процеси (git, yara, python, docscan-updater, gh): лише те,
// що їм треба для роботи. Секрети Hive як env:NAME і решта оточення процесу Hive до них не потрапляють.
var childEnvKeep = []string{"PATH", "HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ", "SYSTEMROOT",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
	"GIT_CONFIG_NOSYSTEM", "GIT_SSH_COMMAND", "SSH_AUTH_SOCK"}

// ChildEnv — мінімальне оточення для дочірнього процесу + extra ("K=V").
func ChildEnv(extra ...string) []string {
	var out []string
	for _, k := range childEnvKeep {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	for _, e := range extra {
		if strings.Contains(e, "=") {
			out = append(out, e)
		}
	}
	return out
}
