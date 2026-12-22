package main

import (
	"fmt"
	"os"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
)

// Команди: винятки.

func cmdImportList(c common, sub string, args []string) error {
	who := hive.Who()
	file := c.fs.String("file", "", "whitelist.json")
	c.fs.Parse(args)
	svc, ws, err := openSvc(c)
	if err != nil {
		return err
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	n, ignored, err := svc.Lists.Import(ws, f, who)
	if err != nil {
		return err
	}
	fmt.Printf("exceptions: %d entries\n", n)
	for _, x := range ignored {
		fmt.Printf("  not imported (exceptions are by sha256 only): %s\n", x)
	}
	if d, err := svc.Lists.Page(ws, dto.ListsQuery{}, ""); err == nil {
		for _, x := range d.All {
			fmt.Printf("  warning: %s\n", x)
		}
	}
	return nil
}

func cmdListsPublish(c common, sub string, args []string) error {
	who := hive.Who()
	target := c.fs.String("target", "", "lists target id")
	c.fs.Parse(args)
	a, w, err := open(c)
	if err != nil {
		return err
	}
	white, warns, err := a.Lists(w)
	if err != nil {
		return err
	}
	fmt.Printf("sign and publish whitelist.json (%d exceptions) of %s to %s\n", len(white.Entries), w.Cfg.Name, *target)
	for _, x := range warns {
		fmt.Printf("  warning %s[%d]: %s\n", x.Kind, x.Index, x.Text)
	}
	if !confirm("type yes to confirm: ", "yes") {
		return fmt.Errorf("not published")
	}
	res, err := a.PublishLists(w, *target, who, say)
	if err != nil {
		return err
	}
	fmt.Printf("published to %s\n", res.Location)
	return nil
}
