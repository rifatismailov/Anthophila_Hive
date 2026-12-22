package main

import (
	"fmt"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/publish"
)

// Команди: збирання, цикл, публікація, релізи.

func cmdBuild(c common, sub string, args []string) error {
	who := hive.Who()
	bump := c.fs.String("bump", "patch", "patch | minor | major")
	offline := c.fs.Bool("offline", false, "do not read the versions on the targets")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	r, err := a.Build(w, *bump, !*offline, who)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s: %d files, key %s, package sha256 %s\n  %s\n", w.Cfg.Name, r.Version, r.Files, r.KeyID, r.PkgSHA[:16], r.Dir)
	for _, n := range r.Notes {
		fmt.Printf("  note: %s\n", n)
	}
	for _, ch := range r.Contract.Checks {
		fmt.Printf("  %-4s %s  %-38s %s\n", ch.Status, ch.ID, ch.Title, ch.Detail)
	}
	if r.Critical != nil {
		fmt.Printf("  critical tests: %d match / %d no-match\n", r.Critical.Match, r.Critical.NoMatch)
		for _, m := range r.Critical.Missed {
			fmt.Printf("        NOT FOUND   %s\n", m)
		}
		for _, m := range r.Critical.Unwanted {
			fmt.Printf("        FALSE ALARM %s\n", m)
		}
	}
	if !r.OK() {
		return fmt.Errorf("%s is not releasable", r.Version)
	}
	fmt.Printf("PASS - publish: hive publish --version %s --target <id>\n", r.Version)
	return nil
}

func cmdCycle(c common, sub string, args []string) error {
	who := hive.Who()
	version := c.fs.String("version", "", "cycle accept: the stopped release")
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	var cy *dto.CycleView
	if sub == "accept" {
		if *version == "" || !confirm("type the version to accept and publish it to every target: ", *version) {
			return fmt.Errorf("not accepted")
		}
		cy, err = svc.Cycles.Accept(ws, dto.CycleAcceptRequest{Version: *version, Confirm: *version}, who)
	} else {
		cy, err = svc.Cycles.Run(ws, who)
	}
	if cy != nil {
		printCycle(ws, cy)
	}
	if err != nil {
		return err
	}
	if cy.Outcome != "published" && cy.Outcome != "unchanged" {
		return fmt.Errorf("cycle: %s", cy.Outcome)
	}
	return nil
}

func cmdPublish(c common, sub string, args []string) error {
	who := hive.Who()
	version := c.fs.String("version", "", "built release")
	target := c.fs.String("target", "", "target id")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	t, err := w.Target(*target)
	if err != nil {
		return err
	}
	where := t.Path
	if where == "" {
		where = t.Repo + " " + t.Branch
	}
	fmt.Printf("publish rules %s of %s to %s (%s%s): %s\n", *version, w.Cfg.Name, t.ID, t.Kind, map[bool]string{true: ", PUBLIC", false: ""}[t.Public], where)
	ack := false
	if hive.IsEditionsTarget(*t) {
		rel, err := a.DB.Release(w.Cfg.Name, *version)
		if err != nil {
			return err
		}
		plan, err := a.PlanEditions(w, rel, t.ID)
		if err != nil {
			return err
		}
		for _, e := range plan.Editions {
			fmt.Printf("  %-14s %s\n", e.ID+"/", e.Contents())
			if s := plan.Sensitive[e.ID]; plan.NeedsAck && len(s) > 0 {
				fmt.Printf("  %-14s ! PUBLIC: %s\n", "", strings.Join(s, "; "))
			}
		}
		if plan.NeedsAck {
			fmt.Println("the target is PUBLIC and the workspace is private: the data marked ! becomes readable by anyone")
			if !confirm("type PUBLIC to agree: ", "PUBLIC") {
				return fmt.Errorf("not published")
			}
			ack = true
		}
	}
	if !confirm("type the version to confirm: ", *version) {
		return fmt.Errorf("not published")
	}
	var res *publish.Result
	if hive.IsEditionsTarget(*t) {
		res, err = a.PublishEditions(w, *version, *target, who, ack, say)
	} else {
		res, err = a.Publish(w, *version, *target, who, say)
	}
	printReports(res)
	if err != nil {
		return err
	}
	fmt.Printf("published %s -> %s\n", *version, *target)
	return nil
}

func cmdReleases(c common, sub string, args []string) error {
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	rs, _ := a.DB.Releases(w.Cfg.Name)
	for _, r := range rs {
		fmt.Printf("%-9s %-10s %-10s %s  %d files  key %s  %s\n", r.Version, r.Status, r.Result, r.Created.Format("2006-01-02 15:04"), r.Files, r.KeyID, r.WSCommit[:8])
	}
	ps, _ := a.DB.Publications(w.Cfg.Name)
	for _, p := range ps {
		fmt.Printf("  %s %-9s %-14s -> %-10s %s  %s\n", p.At.Format("2006-01-02 15:04"), p.What, p.Version, p.Target, p.By, p.Result)
	}
	return nil
}

func cmdReproduce(c common, sub string, args []string) error {
	version := c.fs.String("version", "", "published release")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	n, diff, err := a.Reproduce(w, *version)
	if err != nil {
		return err
	}
	if len(diff) > 0 {
		for _, d := range diff {
			fmt.Println("  " + d)
		}
		return fmt.Errorf("%s does not reproduce: %d of %d files", *version, len(diff), n)
	}
	fmt.Printf("%s reproduces: all %d files have the sha256 of the signed manifest\n", *version, n)
	return nil
}
