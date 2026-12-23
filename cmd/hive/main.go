// hive — Anthophila_Hive: фабрика правил для DocScan (docs/PLAN.md).
package main

import (
	"fmt"
	"os"
	"strings"
)

const usageText = `usage: hive <command> [options]

  verify   <bundle.zip | release folder | https://.../folder>   check that DocScan PCs would accept a rules package
  init     --name NAME [--visibility private|public] [--floor vX.Y.Z]   new workspace
  ws       export --ws NAME --out FILE.tar.gz   |  ws import --ws NAME --from FILE.tar.gz
           move a workspace to another Hive: base, vendors, decisions, critical rules, exceptions, tests, editions
  key      new --kind rules|lists --ref env:NAME|keychain:SVC/ACCT|keepassxc:DB#ENTRY
  source   add --id ID --url URL [--ref main] [--commit SHA] [--token REF]
  source   pin --id ID --ref REF            show what changes and pin the source at REF
  import   critical --repo <docscan-critical checkout>
  critical source --url URL [--ref main] [--token hive:NAME]  |  critical sync   critical rules from a private repository (each build syncs first)
  import   list --file <whitelist.json>
  target   add --id ID --kind folder|mirror-branch|lists-folder|lists-branch [--path P] [--repo URL --branch B]
           [--token REF] [--pcs-url URL] [--pcs-token REF] [--pcs-token-supported] [--public]
           release: --forge github|forgejo --project owner/repo [--api https://forgejo] [--commit-tree --repo URL --branch main]
  vendor   import --script tools/build_vendor_rules.py --selection tools/vendor-selection.txt [--from vendor-sources/]
  vendor   fetch [--from DIR]  |  vendor regenerate  |  vendor report
  vendor   candidates [--out DIR]                    files not in the selection, platform-filtered, compiled: cand.yarc for tools/fp_scan.ps1
  vendor   update --source NAME [--ref main]          rule-level diff, then pin (asks to confirm)
  vendor   history [--import --repo DIR --path tools/vendor-report.md] [--rule NAME]
  target   rm --id ID
  settings --floor vX.Y.Z                            version already on the PCs
  dupes    [--level L0|L1|L4]                         duplicate rules of the library
  dupes    drop-in --pattern general/yara-rules-core.yar   drop the copies from those files (one is kept)
  dupes    keep --level L1 --key KEY --member ORIGIN|FILE|NAME
  build    [--bump patch|minor|major] [--offline]    candidate release: package, signature, contract, critical tests
  cycle    [accept --version vX.Y.Z]                 the daily cycle now (sources, generate, build, change limit, clean set,
           publish to every target); accept - publish a release the cycle stopped on
  publish  --version vX.Y.Z --target ID              publish a built release (asks you to type the version; editions target: per-edition folders)
  lists    publish --target ID                       sign the exceptions (whitelist.json) and publish them (asks to confirm)
  releases                                           releases of the workspace
  keystore allow|deny --name N                       let daily jobs use hive:N without the passphrase (after restarts too)
  forge    check  |  forge list                      mirror of YARA-Forge releases (input for vendor rules, not for PCs)
  reproduce --version vX.Y.Z                         rebuild a published release, compare every file
  serve    [--listen 0.0.0.0:8740] [--tls-cert C --tls-key K | --behind-proxy]   web interface of the organisation
  user     add --name N --role viewer|editor|reviewer|publisher|admin   (password asked in the terminal)
  user     passwd --name N  |  user role --name N --role R  |  user disable|enable --name N  |  user list
  keystore init   (keystore passphrase asked in the terminal)  |  keystore list
  keystore token --name N [--ws W --use target:ID|read:ID] [--allow]   store a token (value, then passphrase)
  health                                                     the local web interface answers (Docker HEALTHCHECK)
  backup   --out FILE.tar.gz [--no-blobs]                    consistent copy of the data folder (keys stay encrypted)
  restore  --from FILE.tar.gz --data NEW_DIR

common options: --data DIR (HIVE_DATA, ~/.anthophila-hive)  --ws NAME  --yara PATH (HIVE_YARA)  --yarac PATH (HIVE_YARAC)
`

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "verify" {
		os.Exit(cmdVerify(args))
	}
	if cmd == "health" {
		os.Exit(cmdHealth())
	}
	sub := ""
	if (cmd == "ws" || cmd == "key" || cmd == "source" || cmd == "import" || cmd == "target" || cmd == "lists" || cmd == "vendor" || cmd == "user" || cmd == "keystore" || cmd == "forge" || cmd == "critical") && len(args) > 0 {
		sub, args = args[0], args[1:]
	} else if (cmd == "dupes" || cmd == "cycle") && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := run(cmd, sub, args); err != nil {
		fmt.Fprintf(os.Stderr, "hive %s: %v\n", strings.TrimSpace(cmd+" "+sub), err)
		os.Exit(1)
	}
}

// commands — команда (і підкоманда) → функція; кожна функція — у cmd_<область>.go.
var commands = map[string]func(c common, sub string, args []string) error{
	"init ":             cmdInit,
	"key new":           cmdKeyNew,
	"key export":        cmdKeyExport,
	"key import":        cmdKeyImport,
	"source add":        cmdSourceAdd,
	"source pin":        cmdSourcePin,
	"import critical":   cmdImportCritical,
	"import list":       cmdImportList,
	"target add":        cmdTargetAdd,
	"vendor import":     cmdVendorImport,
	"vendor fetch":      cmdVendorFetch,
	"vendor candidates": cmdVendorCandidates,
	"vendor regenerate": cmdVendorRegenerate,
	"vendor report":     cmdVendorReport,
	"vendor update":     cmdVendorUpdate,
	"vendor history":    cmdVendorHistory,
	"target rm":         cmdTargetRm,
	"settings ":         cmdSettings,
	"dupes ":            cmdDupes,
	"dupes drop-in":     cmdDupes,
	"dupes keep":        cmdDupes,
	"build ":            cmdBuild,
	"cycle ":            cmdCycle,
	"cycle accept":      cmdCycle,
	"publish ":          cmdPublish,
	"lists publish":     cmdListsPublish,
	"critical source":   cmdCriticalSource,
	"critical sync":     cmdCriticalSync,
	"forge check":       cmdForge,
	"forge list":        cmdForge,
	"releases ":         cmdReleases,
	"reproduce ":        cmdReproduce,
	"serve ":            cmdServe,
	"user add":          cmdUser,
	"user passwd":       cmdUser,
	"user role":         cmdUser,
	"user disable":      cmdUser,
	"user enable":       cmdUser,
	"user list":         cmdUser,
	"keystore allow":    cmdKeystoreAllow,
	"keystore deny":     cmdKeystoreAllow,
	"keystore token":    cmdKeystoreToken,
	"keystore init":     cmdKeystoreInit,
	"keystore list":     cmdKeystoreInit,
	"ws export":         cmdWS,
	"ws import":         cmdWS,
	"backup ":           cmdBackup,
	"restore ":          cmdRestore,
}

func run(cmd, sub string, args []string) error {
	f, ok := commands[cmd+" "+sub]
	if !ok {
		fmt.Fprint(os.Stderr, usageText)
		return fmt.Errorf("unknown command")
	}
	return f(newFlags(cmd), sub, args)
}
