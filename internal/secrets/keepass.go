package secrets

import (
	"os"
	"os/exec"
)

// KeePassCLI — keepassxc-cli: HIVE_KEEPASSXC_CLI, PATH або всередині KeePassXC.app (macOS).
func KeePassCLI() string {
	if p := os.Getenv("HIVE_KEEPASSXC_CLI"); p != "" {
		return p
	}
	if p, err := exec.LookPath("keepassxc-cli"); err == nil {
		return p
	}
	for _, p := range []string{"/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "/usr/bin/keepassxc-cli"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "keepassxc-cli"
}
