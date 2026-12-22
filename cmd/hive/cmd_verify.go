package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// ---------------------------------------------------------------- verify (етап 0)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var keys multi
	fs.Var(&keys, "key", "trusted public key ed25519:<base64> (repeat; the extra_public_keys of the target PCs)")
	official := fs.Bool("official", false, "also trust manifest.OfficialKeys (the DocScan CI key); default when no -key is given")
	yara := fs.String("yara", os.Getenv("HIVE_YARA"), "DocScan's yara (with the docscan module); env HIVE_YARA")
	yarac := fs.String("yarac", os.Getenv("HIVE_YARAC"), "DocScan's yarac; env HIVE_YARAC")
	newer := fs.String("newer-than", "", "version on the target now (vX.Y.Z): the package must be newer")
	tokenEnv := fs.String("token-env", "", "name of an environment variable holding the read token of a closed mirror (never the token itself)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usageText); fs.PrintDefaults() }
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	trusted := []string(keys)
	if *official || len(trusted) == 0 {
		trusted = append(trusted, manifest.OfficialKeys...)
	}
	for _, k := range trusted {
		if _, err := manifest.ParseKey(k); err != nil {
			fmt.Fprintf(os.Stderr, "hive verify: %v\n", err)
			return 2
		}
	}
	o := contract.Options{Keys: trusted, NewerThan: *newer}
	if *tokenEnv != "" {
		if o.Token = os.Getenv(*tokenEnv); o.Token == "" {
			fmt.Fprintf(os.Stderr, "hive verify: %s is empty\n", *tokenEnv)
			return 2
		}
	}
	tools := yaraexec.Tools{Yara: *yara, Yarac: *yarac}
	if tools.Configured() {
		inf, err := tools.Probe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "hive verify: %v\n", err)
			return 2
		}
		o.Compiler = tools
		if !*asJSON {
			fmt.Printf("DocScan yara %s: %s, %s\n", inf.Version, *yara, *yarac)
		}
	}
	rep, err := contract.VerifyRules(fs.Arg(0), o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hive verify: %v\n", err)
		return 2
	}
	res := rep.Result()
	if *asJSON {
		out, _ := json.MarshalIndent(struct {
			*contract.Report
			Result string `json:"result"`
		}{rep, res}, "", "  ")
		fmt.Println(string(out))
	} else {
		printReport(rep)
	}
	switch res {
	case "PASS":
		return 0
	case "FAIL":
		return 1
	}
	return 2
}

func printReport(rep *contract.Report) {
	fmt.Printf("%s\n", rep.Source)
	if rep.Version != "" {
		fmt.Printf("rules %s, signed by key %s, %d files\n", rep.Version, rep.KeyID, rep.Files)
	}
	for _, c := range rep.Checks {
		fmt.Printf("  %-4s %s  %-38s %s\n", c.Status, c.ID, c.Title, c.Detail)
	}
	fmt.Println(rep.Result())
}

// cmdHealth — веб-інтерфейс на цьому сервері відповідає (сторінка входу): спершу HTTPS, потім HTTP.
func cmdHealth() int {
	_, port, err := net.SplitHostPort(envOr("HIVE_LISTEN", "127.0.0.1:8740"))
	if err != nil {
		port = "8740"
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // лише локальна перевірка
	for _, scheme := range []string{"https", "http"} {
		resp, err := c.Get(scheme + "://127.0.0.1:" + port + "/login")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return 0
			}
		}
	}
	fmt.Fprintln(os.Stderr, "hive health: the web interface does not answer")
	return 1
}
