package main

import (
	"fmt"

	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Команди: джерела правил виявлення: git-джерела, генератор (vendor), дублікати, YARA-Forge.

func cmdSourceAdd(c common, sub string, args []string) error {
	who := hive.Who()
	var s workspace.Source
	c.fs.StringVar(&s.ID, "id", "docscan-rules", "source id")
	c.fs.StringVar(&s.URL, "url", "", "git URL or path")
	c.fs.StringVar(&s.Ref, "ref", "main", "branch / tag to pin")
	c.fs.StringVar(&s.Commit, "commit", "", "exact commit (instead of the head of --ref)")
	c.fs.StringVar(&s.Token, "token", "", "secret ref of a read token (closed repository)")
	c.fs.StringVar(&s.License, "license", "", "licence note")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	if err := a.AddSource(w, s, who); err != nil {
		return err
	}
	srcs, _ := w.Sources()
	for _, x := range srcs {
		if x.ID == s.ID {
			fmt.Printf("source %s pinned at %s\n", s.ID, x.Commit)
		}
	}
	_, n, _ := a.DB.FindRules(store.RuleQuery{WS: w.Cfg.Name, Origin: s.ID, Limit: 1})
	fmt.Printf("library: %d rules from %s\n", n, s.ID)
	return nil
}

func cmdSourcePin(c common, sub string, args []string) error {
	who := hive.Who()
	id := c.fs.String("id", "docscan-rules", "source id")
	ref := c.fs.String("ref", "", "branch / tag / commit")
	yes := c.fs.Bool("yes", false, "pin without asking")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	commit, ch, err := a.PinPreview(w, *id, *ref)
	if err != nil {
		return err
	}
	fmt.Printf("%s -> %s: %d rule files changed\n", *id, commit[:8], len(ch))
	for i, x := range ch {
		if i == 40 {
			fmt.Printf("  … %d more\n", len(ch)-40)
			break
		}
		fmt.Printf("  %s %s\n", x.Status, x.Path)
	}
	if !*yes && !confirm("pin it? [y/N] ", "y") {
		return fmt.Errorf("not pinned")
	}
	return a.Pin(w, *id, commit, who)
}

func cmdVendorImport(c common, sub string, args []string) error {
	who := hive.Who()
	script := c.fs.String("script", "", "build_vendor_rules.py (its constants: sources, DROP, INFO …)")
	selection := c.fs.String("selection", "", "vendor-selection.txt")
	from := c.fs.String("from", "", "folder with the sources already downloaded (vendor-sources); empty - download")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	rep, err := a.ImportVendor(w, *script, *selection, *from, who, say)
	if err != nil {
		return err
	}
	fmt.Printf("vendor generator: %d files, %d rules kept, %d dropped, %d duplicates, %d info, %d doc\n", rep.Files, rep.Rules, len(rep.Dropped), len(rep.Duplicates), len(rep.Info), len(rep.Doc))
	return nil
}

func cmdVendorFetch(c common, sub string, args []string) error {
	from := c.fs.String("from", "", "folder with the sources already downloaded")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	return a.FetchVendor(w, *from, say)
}

func cmdVendorCandidates(c common, sub string, args []string) error {
	out := c.fs.String("out", "candidates", "output folder (cand/, cand.list, bad.list, cand.yarc)")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	r, err := a.VendorCandidates(w, *out)
	if r != nil {
		fmt.Printf("candidates %d, good files %d, rules %d, bad %d; %s\n", r.Looked, r.Good, r.Rules, r.Bad, r.Yarc)
		fmt.Println("next: copy cand.yarc to a clean Windows and run tools/fp_scan.ps1 -Rules cand.yarc")
	}
	return err
}

func cmdVendorRegenerate(c common, sub string, args []string) error {
	who := hive.Who()
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	rep, err := a.VendorRegenerate(w, "manual", who)
	if err != nil {
		return err
	}
	fmt.Printf("%d files, %d rules kept, %d dropped\n", rep.Files, rep.Rules, len(rep.Dropped))
	return nil
}

func cmdVendorReport(c common, sub string, args []string) error {
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	r, err := a.VendorReport(w)
	if err != nil {
		return err
	}
	fmt.Print(r)
	return nil
}

func cmdVendorUpdate(c common, sub string, args []string) error {
	who := hive.Who()
	name := c.fs.String("source", "", "vendor source name (signature-base …)")
	ref := c.fs.String("ref", "HEAD", "branch / tag / commit to move to")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	u, err := a.VendorUpdatePreview(w, *name, *ref)
	if err != nil {
		return err
	}
	fmt.Printf("%s: %s -> %s\n", u.Source, u.From[:12], u.To[:12])
	n := map[string]int{}
	for _, ch := range u.Changes {
		n[ch.Status]++
	}
	fmt.Printf("selected files: %d rules added, %d changed, %d removed\n", n["added"], n["changed"], n["removed"])
	for i, ch := range u.Changes {
		if i == 30 {
			fmt.Printf("  … %d more\n", len(u.Changes)-30)
			break
		}
		fmt.Printf("  %-8s %s: %s\n", ch.Status, ch.File, ch.Rule)
	}
	fmt.Printf("files of the source not in vendor-selection.txt: %d (candidates)\n", len(u.NewFiles))
	fmt.Printf("generated set: %d -> %d rules (+%d / -%d)\n", u.KeptBefore, u.KeptAfter, len(u.Added), len(u.Removed))
	for i, x := range u.Added {
		if i == 15 {
			break
		}
		fmt.Println("  + " + x)
	}
	for i, x := range u.Removed {
		if i == 15 {
			break
		}
		fmt.Println("  - " + x)
	}
	if u.From == u.To {
		fmt.Println("already pinned there")
		return nil
	}
	if !confirm("pin it? [y/N] ", "y") {
		return fmt.Errorf("not pinned")
	}
	rep, err := a.VendorPin(w, *name, u.To, who)
	if err != nil {
		return err
	}
	fmt.Printf("pinned; generated: %d files, %d rules kept\n", rep.Files, rep.Rules)
	return nil
}

func cmdVendorHistory(c common, sub string, args []string) error {
	who := hive.Who()
	imp := c.fs.Bool("import", false, "import the versions of a report from a git repository")
	repo := c.fs.String("repo", "", "git repository (e.g. ~/yara or ~/yara-docscan-rules)")
	path := c.fs.String("path", "tools/vendor-report.md", "path of vendor-report.md in that repository")
	rule := c.fs.String("rule", "", "history of one rule")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	if *imp {
		n, err := a.ImportVendorHistory(w, *repo, *path, who)
		if err != nil {
			return err
		}
		fmt.Printf("imported %d versions\n", n)
	}
	if *rule != "" {
		hs, err := a.RuleHistory(w, *rule)
		if err != nil {
			return err
		}
		for _, h := range hs {
			fmt.Printf("%s %-20s %-9s %-10s %s %s\n", h.Date[:10], h.Origin+" "+h.Rev[:8], h.Status, h.File, h.Detail, map[bool]string{true: "", false: ""}[true])
		}
		return nil
	}
	vs, err := a.DB.ReportVersions(w.Cfg.Name)
	if err != nil {
		return err
	}
	for _, v := range vs {
		fmt.Printf("%s %-22s files %5d kept %5d dropped %5d info %3d doc %3d  %s\n", v.Date[:10], v.Origin+" "+v.Rev[:8], v.Counts["files"], v.Counts["rules kept"], v.Counts["dropped"], v.Counts["info"], v.Counts["doc"], v.Subject)
	}
	return nil
}

func cmdDupes(c common, sub string, args []string) error {
	who := hive.Who()
	level := c.fs.String("level", "", "L0 | L1 | L4 (list: all)")
	pattern := c.fs.String("pattern", "", "drop-in: file path part")
	key := c.fs.String("key", "", "keep: group key")
	member := c.fs.String("member", "", "keep: ORIGIN|FILE|NAME to keep")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	switch sub {
	case "drop-in", "keep":
		var n int
		var skipped []string
		if sub == "drop-in" {
			pn, plan, err := a.PlanDropDupesIn(w, *pattern)
			if err != nil {
				return err
			}
			for _, x := range plan {
				fmt.Println("  " + x)
			}
			fmt.Printf("%d rules would be dropped\n", pn)
			if pn == 0 || !confirm(fmt.Sprintf("type %d to drop them: ", pn), fmt.Sprint(pn)) {
				return fmt.Errorf("nothing dropped")
			}
			n, skipped, err = a.DropDupesIn(w, *pattern, who)
		} else {
			n, skipped, err = a.KeepOne(w, *level, *key, *member, who)
		}
		if err != nil {
			return err
		}
		fmt.Printf("dropped %d duplicate rules\n", n)
		for _, x := range skipped {
			fmt.Printf("  kept %s\n", x)
		}
		return nil
	}
	groups, err := a.Dupes(w)
	if err != nil {
		return err
	}
	n := map[string]int{}
	resolved := 0
	for _, g := range groups {
		if *level != "" && g.Level != *level {
			continue
		}
		n[g.Level]++
		if g.Resolved() {
			resolved++
			continue
		}
		fmt.Printf("%s %s\n", g.Level, g.Key)
		for _, m := range g.Members {
			st := ""
			if r := g.Dropped[m.Origin+"|"+m.File+"|"+m.Name]; r != "" {
				st = "  [dropped: " + r + "]"
			}
			fmt.Printf("    %s|%s|%s%s\n", m.Origin, m.File, m.Name, st)
		}
	}
	fmt.Printf("groups: L0 %d, L1 %d, L2 %d, L3 %d, L4 %d; resolved (one rule kept): %d\n", n["L0"], n["L1"], n["L2"], n["L3"], n["L4"], resolved)
	return nil
}

func cmdForge(c common, sub string, args []string) error {
	who := hive.Who()
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	if sub == "check" {
		rel, isNew, err := a.ForgeCheck(who)
		if err != nil {
			return err
		}
		fmt.Printf("YARA-Forge %s (published %s): new=%v\n", rel.Tag, rel.Published, isNew)
	}
	rels, err := a.ForgeMirror().Releases()
	if err != nil {
		return err
	}
	for _, r := range rels {
		fmt.Printf("%s  published %s  mirrored %s\n", r.Tag, r.Published, r.Mirrored)
		for _, x := range r.Assets {
			fmt.Printf("    %-34s %10d  %s\n", x.Name, x.Size, x.SHA256)
		}
	}
	return nil
}
