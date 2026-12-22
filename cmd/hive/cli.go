package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/publish"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
)

// Спільне для команд: прапорці, App і сервіси, підтвердження людини, паролі з терміналу, друк звітів.

type common struct {
	fs          *flag.FlagSet
	data, ws    *string
	yara, yarac *string
}

func newFlags(name string) common {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usageText) }
	return common{fs: fs, data: fs.String("data", hive.DefaultData(), "data folder"), ws: fs.String("ws", "", "workspace"),
		yara: fs.String("yara", os.Getenv("HIVE_YARA"), "DocScan yara"), yarac: fs.String("yarac", os.Getenv("HIVE_YARAC"), "DocScan yarac")}
}

func (c common) app() (*hive.App, error) {
	tools := yaraexec.Tools{Yara: *c.yara, Yarac: *c.yarac}
	if tools.Configured() {
		if _, err := tools.Probe(); err != nil {
			return nil, err
		}
	}
	a, err := hive.Open(*c.data, tools)
	if err != nil {
		return nil, err
	}
	// журнал безпеки (Wazuh / SIEM): файл <data>/logs/security.log і / або syslog — docs/DEPLOY.md, розділ 8
	if err := seclog.Setup(seclog.FromEnv(*c.data)); err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
	store.OnAudit = func(ws, who, action, detail string) { seclog.Log(seclog.FromAudit(ws, who, action, detail)) }
	a.Unlock = func(db string) ([]byte, error) {
		if db == "hive" {
			return readSecret("keystore passphrase: ")
		}
		return readSecret(fmt.Sprintf("KeePassXC password for %s: ", db))
	}
	return a, nil
}

func printCycle(ws string, c *dto.CycleView) {
	for _, st := range c.Steps {
		fmt.Printf("  %-5s %-9s %s\n", st.Status, st.Name, st.Detail)
	}
	if c.Added+c.Removed > 0 {
		fmt.Printf("  change: +%d / -%d rules\n", c.Added, c.Removed)
	}
	for k, v := range c.Clean {
		fmt.Printf("  clean set: %s %d\n", k, v)
	}
	for _, r := range c.Regressions {
		fmt.Printf("  REGRESSION %s (%s): %s -> %s  %s\n", r.Path, r.SHA256[:12], r.Was, r.Now, strings.Join(r.Reasons, "; "))
	}
	fmt.Printf("%s %s: %s", ws, c.Version, c.Outcome)
	if c.Reason != "" {
		fmt.Printf(" - %s", c.Reason)
	}
	if c.Pending {
		fmt.Printf("\n  waits for a person: hive cycle accept --version %s", c.Version)
	}
	fmt.Println()
}

func say(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) }

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// openSvc — сервіси (ті самі, що й у веб-інтерфейсу) і простір команди.
func openSvc(c common) (*services.Services, string, error) {
	a, w, err := open(c)
	if err != nil {
		return nil, "", err
	}
	return services.New(a), w.Cfg.Name, nil
}

func open(c common) (*hive.App, *workspace.WS, error) {
	a, err := c.app()
	if err != nil {
		return nil, nil, err
	}
	w, err := a.WS(*c.ws)
	if w != nil {
		for _, x := range w.Warnings {
			fmt.Fprintln(os.Stderr, "warning:", x)
		}
	}
	return a, w, err
}

func baseName(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	return p[i+1:]
}

func printReports(res *publish.Result) {
	if res == nil {
		return
	}
	for _, r := range []*contract.Report{res.Report, res.PCs} {
		if r != nil {
			printReport(r)
		}
	}
	ids := make([]string, 0, len(res.Editions))
	for id := range res.Editions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Printf("edition %s: %s\n", id, res.Editions[id].Result())
	}
	for _, w := range res.Warnings {
		fmt.Println("warning:", w)
	}
}

// confirm — явна дія людини: лише з терміналу, людина вводить want.
func confirm(prompt, want string) bool {
	if st, err := os.Stdin.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
		fmt.Fprintln(os.Stderr, "confirmation needs a terminal (publishing is never automatic)")
		return false
	}
	fmt.Print(prompt)
	line, _ := stdin.ReadString('\n')
	return strings.TrimSpace(line) == want
}

// stdin — один читач на процес: кілька паролів поспіль (автоматичне встановлення, deploy/install.sh) не губляться в
// буфері.
var stdin = bufio.NewReader(os.Stdin)

// readSecret — пароль з терміналу без відлуння; HIVE_STDIN_SECRETS=1 або без терміналу — рядок зі stdin
// (deploy/install.sh передає згенеровані паролі конвеєром: їх немає ні в аргументах, ні в оточенні процесу).
func readSecret(prompt string) ([]byte, error) {
	tty, err := os.Open("/dev/tty")
	if err != nil || os.Getenv("HIVE_STDIN_SECRETS") == "1" {
		if tty != nil {
			tty.Close()
		}
		line, err := stdin.ReadString('\n')
		if err != nil && line == "" {
			return nil, fmt.Errorf("a password is needed: no terminal and nothing on stdin")
		}
		return []byte(strings.TrimRight(line, "\r\n")), nil
	}
	defer tty.Close()
	fmt.Fprint(os.Stderr, prompt)
	off := exec.Command("stty", "-echo")
	off.Stdin = tty
	off.Run()
	line, err := bufio.NewReader(tty).ReadBytes('\n')
	on := exec.Command("stty", "echo")
	on.Stdin = tty
	on.Run()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(line), "\r\n")), nil
}
