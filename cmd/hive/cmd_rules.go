package main

import (
	"fmt"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
)

// Команди: критичні правила.

func cmdImportCritical(c common, sub string, args []string) error {
	who := hive.Who()
	repo := c.fs.String("repo", "", "checkout of docscan-critical (critical/, tests/match, tests/no-match)")
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	nr, nt, err := svc.Rules.ImportCritical(ws, dto.ImportCriticalRequest{Repo: *repo}, who)
	if err != nil {
		return err
	}
	fmt.Printf("critical rules: %d files; test documents: %d (into the blob store, not git)\n", nr, nt)
	return nil
}

func cmdCriticalSource(c common, sub string, args []string) error {
	who := hive.Who()
	url := c.fs.String("url", "", "repository with critical/*.yar and tests/ (empty - manual import only)")
	ref := c.fs.String("ref", "main", "branch / tag")
	token := c.fs.String("token", "", "read token reference (hive:NAME / env:NAME)")
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	return svc.Rules.SetCriticalSource(ws, dto.CriticalSourceRequest{URL: *url, Ref: *ref, Token: *token}, who)
}

func cmdCriticalSync(c common, sub string, args []string) error {
	who := hive.Who()
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	changed, n, nt, err := svc.Rules.SyncCritical(ws, who)
	if err != nil {
		return err
	}
	fmt.Printf("critical rules: %d file(s), %d test document(s), changed=%v\n", n, nt, changed)
	return nil
}
