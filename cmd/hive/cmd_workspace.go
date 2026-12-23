package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Команди: простори, ключі, цілі, налаштування, перенесення, резервні копії.

func cmdInit(c common, sub string, args []string) error {
	who := hive.Who()
	name := c.fs.String("name", "", "workspace name")
	vis := c.fs.String("visibility", "private", "public | private")
	floor := c.fs.String("floor", "", "version already on the PCs (the official one): the first own version is greater")
	empty := c.fs.Bool("empty", false, "no default template (DocScan base, vendor sources, selection, decisions)")
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	w, err := a.CreateWS(workspace.Config{Name: *name, Visibility: *vis, VersionFloor: *floor}, who)
	if err != nil {
		return err
	}
	if !*empty {
		n, err := a.SeedDefault(w, who)
		if err != nil {
			return err
		}
		fmt.Printf("default template: %d files (DocScan base, vendor sources, selection, decisions)\n", n)
	}
	fmt.Printf("workspace %s (%s): %s\nnext: hive key new --kind rules --ref keychain:anthophila-hive/%s-rules\n", *name, *vis, w.Dir, *name)
	return nil
}

func cmdKeyNew(c common, sub string, args []string) error {
	who := hive.Who()
	kind := c.fs.String("kind", "rules", "rules | lists")
	ref := c.fs.String("ref", "", "where the secret lives: env:NAME | keychain:SERVICE/ACCOUNT | keepassxc:DB#ENTRY")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	pub, seedOnce, err := a.NewKey(w, *kind, *ref, who)
	if err != nil {
		return err
	}
	pk, _ := manifest.ParseKey(pub)
	fmt.Printf("%s key %s, public part (for the PCs):\n  %s\n", *kind, manifest.KeyID(pk), pub)
	if *kind == "rules" {
		fmt.Println("  PCs: updater.json \"extra_public_keys\": [this key]")
	} else {
		fmt.Println("  PCs: updater.json \"lists\": {\"public_keys\": [this key]}  (DocScan-Install.ps1 -ListsKey)")
	}
	if seedOnce != "" {
		fmt.Printf("\nSECRET (shown once, not stored by Hive) - put it into %s now:\n%s\n", *ref, seedOnce)
	} else {
		fmt.Printf("secret stored in %s\n", *ref)
	}
	return nil
}

// cmdKeyExport — зашифрований файл перенесення ключів, токенів і git-цілей простору на інший сервер Hive.
func cmdKeyExport(c common, sub string, args []string) error {
	out := c.fs.String("out", "", "the transfer file (created, 0600)")
	c.fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("--out: the transfer file")
	}
	a, w, err := open(c)
	if err != nil {
		return err
	}
	pw := make([]byte, 18)
	rand.Read(pw)
	pass := base64.RawURLEncoding.EncodeToString(pw)
	data, b, err := a.ExportKeys(w, []byte(pass), hive.Who())
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("%s: %s\n", *out, b.Summary())
	fmt.Printf("\nFILE PASSWORD (shown once, not stored): %s\n", pass)
	fmt.Println("On the new Hive: Keys -> Import keys from another Hive (file + this password + the keystore passphrase),")
	fmt.Println("or: hive key import --ws <workspace> --from <file>. Delete the file after the import.")
	return nil
}

// cmdKeyImport — імпорт файлу перенесення (hive key export) у простір.
func cmdKeyImport(c common, sub string, args []string) error {
	from := c.fs.String("from", "", "the transfer file from hive key export")
	c.fs.Parse(args)
	data, err := os.ReadFile(*from)
	if err != nil {
		return err
	}
	a, w, err := open(c)
	if err != nil {
		return err
	}
	pass, err := readSecret("file password: ")
	if err != nil {
		return err
	}
	defer secrets.Wipe(pass)
	report, err := a.ImportKeys(w, data, pass, hive.Who())
	for _, l := range report {
		fmt.Println(" ", l)
	}
	return err
}

func cmdTargetAdd(c common, sub string, args []string) error {
	who := hive.Who()
	var t dto.TargetRequest // те саме, що форма «Додати ціль» у веб
	c.fs.StringVar(&t.ID, "id", "", "target id")
	c.fs.StringVar(&t.Kind, "kind", "", "folder | mirror-branch | release | lists-folder | lists-branch | editions-branch | editions-folder")
	c.fs.StringVar(&t.Path, "path", "", "folder / UNC (folder, lists-folder)")
	c.fs.StringVar(&t.Repo, "repo", "", "git URL of the mirror (mirror-branch, lists-branch)")
	c.fs.StringVar(&t.Branch, "branch", "", "branch (docscan-rules / docscan-lists)")
	c.fs.StringVar(&t.Token, "token", "", "secret ref of the push token")
	c.fs.StringVar(&t.PCsURL, "pcs-url", "", "address the PCs read (rules.mirror.url / lists.url) - checked after publishing")
	c.fs.StringVar(&t.PCsToken, "pcs-token", "", "secret ref of the READ token the PCs use")
	c.fs.BoolVar(&t.PCsTokenSupported, "pcs-token-supported", false, "the PCs run a DocScan with rules.mirror.token")
	c.fs.BoolVar(&t.Public, "public", false, "a public target")
	c.fs.StringVar(&t.Forge, "forge", "", "release: github | forgejo")
	c.fs.StringVar(&t.Project, "project", "", "release: owner/repo")
	c.fs.StringVar(&t.API, "api", "", "release (forgejo): https://host")
	c.fs.BoolVar(&t.CommitTree, "commit-tree", false, "release: commit the rules tree into --repo / --branch before tagging")
	c.fs.StringVar(&t.DownloadURL, "download-url", "", "release: base of the release file URLs (default: the forge's)")
	editions := c.fs.String("editions", "", "editions-branch / editions-folder: comma-separated edition ids (default: all)")
	c.fs.Parse(args)
	for _, id := range strings.Split(*editions, ",") {
		if id = strings.TrimSpace(id); id != "" {
			t.Editions = append(t.Editions, id)
		}
	}
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	return svc.Settings.SaveTarget(ws, t, who)
}

func cmdTargetRm(c common, sub string, args []string) error {
	who := hive.Who()
	id := c.fs.String("id", "", "target id")
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	return svc.Settings.DeleteTarget(ws, *id, who)
}

func cmdSettings(c common, sub string, args []string) error {
	who := hive.Who()
	floor := c.fs.String("floor", "", "version already on the PCs (vX.Y.Z)")
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	return svc.Settings.SetFloor(ws, dto.FloorRequest{Floor: *floor}, who)
}

func cmdWS(c common, sub string, args []string) error {
	who := hive.Who()
	out := c.fs.String("out", "", "ws export: archive file (.tar.gz), must not exist")
	from := c.fs.String("from", "", "ws import: archive made by hive ws export")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	if sub == "export" {
		n, b, err := a.ExportWS(w, *out)
		if err != nil {
			os.Remove(*out)
			return err
		}
		fmt.Printf("%s: workspace %s, %d files + %d test files. It holds the organisation's data (share addresses, critical rules, test documents): copy it directly (scp), not through git; delete it after the import.\n", *out, w.Cfg.Name, n, b)
		return nil
	}
	n, b, skipped, err := a.ImportWS(w, *from, who)
	if err != nil {
		return err
	}
	for _, x := range skipped {
		fmt.Println("  not imported:", x)
	}
	fmt.Printf("imported into %s: %d files, %d test files. Not imported: keys, secrets, targets - set them up on this server.\n", w.Cfg.Name, n, b)
	return nil
}

func cmdBackup(c common, sub string, args []string) error {
	out := c.fs.String("out", "", "backup file (.tar.gz), must not exist")
	noBlobs := c.fs.Bool("no-blobs", false, "leave out the blob store (test documents, release assets)")
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	n, err := a.Backup(*out, !*noBlobs)
	if err != nil {
		return err
	}
	fmt.Printf("backup %s: %d files (keys stay encrypted with the keystore passphrase; secrets allowed for the schedule are not in it - allow them again after a restore)\n", *out, n)
	return nil
}

func cmdRestore(c common, sub string, args []string) error {
	from := c.fs.String("from", "", "backup file")
	c.fs.Parse(args)
	n, err := hive.Restore(*from, *c.data)
	if err != nil {
		return err
	}
	fmt.Printf("restored %d files into %s\n", n, *c.data)
	return nil
}
