package hive

import (
	"os"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// Образ збирає DocScan yara тієї версії, якої потребує policy шаблону (min_docscan): Dockerfile, docker-compose
// і шаблон кажуть те саме.
func TestDockerYaraMatchesMinDocScan(t *testing.T) {
	var cfg struct {
		MinDocScan string `yaml:"min_docscan"`
	}
	b, err := os.ReadFile("template/default/vendor/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil || cfg.MinDocScan == "" {
		t.Fatalf("template min_docscan: %q %v", cfg.MinDocScan, err)
	}
	for f, re := range map[string]*regexp.Regexp{
		"../../Dockerfile":                regexp.MustCompile(`(?m)^ARG YARA_DOCSCAN_REF=(\S+)`),
		"../../deploy/docker-compose.yml": regexp.MustCompile(`YARA_DOCSCAN_REF:\s*(\S+)`),
	} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := re.FindSubmatch(b)
		if m == nil || string(m[1]) != cfg.MinDocScan {
			t.Errorf("%s: YARA_DOCSCAN_REF %q, the template needs %s", f, m, cfg.MinDocScan)
		}
	}
}
