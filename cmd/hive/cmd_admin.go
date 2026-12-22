package main

import (
	"fmt"
	"os"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
	"github.com/rifatismailov/Anthophila_Hive/internal/web"
)

// Команди: веб-сервер, користувачі, сховище ключів.

func cmdServe(c common, sub string, args []string) error {
	listen := c.fs.String("listen", envOr("HIVE_LISTEN", "127.0.0.1:8740"), "listen address (HIVE_LISTEN)")
	cert := c.fs.String("tls-cert", os.Getenv("HIVE_TLS_CERT"), "HTTPS certificate, PEM (HIVE_TLS_CERT)")
	key := c.fs.String("tls-key", os.Getenv("HIVE_TLS_KEY"), "HTTPS key, PEM (HIVE_TLS_KEY)")
	proxy := c.fs.Bool("behind-proxy", os.Getenv("HIVE_BEHIND_PROXY") == "1", "an HTTPS reverse proxy is in front (HIVE_BEHIND_PROXY=1)")
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	a.Unlock = nil // у веб пароль сховища — з форми кожної дії
	return web.Serve(a, web.Options{Listen: *listen, TLSCert: *cert, TLSKey: *key, BehindProxy: *proxy, Workspace: *c.ws})
}

func cmdUser(c common, sub string, args []string) error {
	who := hive.Who()
	name := c.fs.String("name", "", "user name")
	role := c.fs.String("role", "viewer", "viewer | editor | reviewer | publisher | admin")
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	switch sub {
	case "list":
		us, _ := a.Auth.List()
		for _, u := range us {
			last := ""
			if !u.LastLogin.IsZero() {
				last = u.LastLogin.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("%-20s %-10s totp=%-5v disabled=%-5v last login %s\n", u.Name, u.Role, u.TOTP, u.Disabled, last)
		}
		return nil
	case "add", "passwd":
		p1, err := readSecret("password for " + *name + ": ")
		if err != nil {
			return err
		}
		p2, err := readSecret("again: ")
		if err != nil {
			return err
		}
		if string(p1) != string(p2) {
			return fmt.Errorf("the passwords differ")
		}
		if sub == "add" {
			r, err := auth.ParseRole(*role)
			if err != nil {
				return err
			}
			err = a.Auth.Add(*name, r, string(p1))
			if err == nil {
				a.DB.Audit("*", who, "user", "add "+*name+" "+r.String()+" (cli)")
			}
			return err
		}
		a.DB.Audit("*", who, "user", "password of "+*name+" (cli)")
		return a.Auth.SetPassword(*name, string(p1))
	case "role":
		r, err := auth.ParseRole(*role)
		if err != nil {
			return err
		}
		a.DB.Audit("*", who, "user", "role "+*name+" "+r.String()+" (cli)")
		return a.Auth.SetRole(*name, r)
	default:
		a.DB.Audit("*", who, "user", fmt.Sprintf("%s disabled=%v (cli)", *name, sub == "disable"))
		return a.Auth.SetDisabled(*name, sub == "disable")
	}
}

func cmdKeystoreAllow(c common, sub string, args []string) error {
	who := hive.Who()
	name := c.fs.String("name", "", "secret name (hive:NAME)")
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	svc := services.New(a)
	if sub == "deny" {
		return svc.Keystore.Deny(*name, who)
	}
	pass, err := readSecret("keystore passphrase: ")
	if err != nil {
		return err
	}
	defer secrets.Wipe(pass)
	if err := svc.Keystore.Allow(dto.SecretRequest{Name: *name, Passphrase: string(pass)}, who); err != nil {
		return err
	}
	fmt.Printf("hive:%s: daily jobs may use it without the passphrase (also after restarts)\n", *name)
	return nil
}

func cmdKeystoreToken(c common, sub string, args []string) error {
	who := hive.Who()
	name := c.fs.String("name", "", "token name (hive:NAME)")
	use := c.fs.String("use", "", "target:ID (push token) | read:ID (mirror read token of the PCs); needs --ws")
	allow := c.fs.Bool("allow", false, "let daily jobs / the mirror use it without the passphrase")
	note := c.fs.String("note", "", "what it is for")
	replace := c.fs.Bool("replace", false, "replace a token with that name")
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	in := hive.TokenInput{Name: *name, Use: *use, Auto: *allow, Note: *note, Replace: *replace}
	if *use != "" {
		if in.WS, err = a.WS(*c.ws); err != nil {
			return err
		}
	}
	if in.Value, err = readSecret("token value: "); err != nil {
		return err
	}
	defer secrets.Wipe(in.Value)
	if len(in.Value) == 0 {
		return fmt.Errorf("empty token")
	}
	if err := a.AddToken(in, who); err != nil {
		return err
	}
	fmt.Printf("hive:%s stored%s\n", *name, map[bool]string{true: " (allowed for the schedule)", false: ""}[*allow])
	return nil
}

func cmdKeystoreInit(c common, sub string, args []string) error {
	c.fs.Parse(args)
	a, err := c.app()
	if err != nil {
		return err
	}
	if sub == "list" {
		for _, e := range a.Keys.List() {
			auto := ""
			if e.Auto {
				auto = "schedule"
			}
			fmt.Printf("hive:%-24s %-14s %-9s %s %s %s\n", e.Name, e.Kind, auto, e.Public, e.Created, e.Note)
		}
		return nil
	}
	p1, err := readSecret("new keystore passphrase (16+ characters): ")
	if err != nil {
		return err
	}
	p2, err := readSecret("again: ")
	if err != nil {
		return err
	}
	if string(p1) != string(p2) {
		return fmt.Errorf("the passphrases differ")
	}
	if err := a.Keys.Init(p1); err != nil {
		return err
	}
	fmt.Println("keystore passphrase set - keep it in the organisation's safe: without it the signing keys cannot be decrypted")
	return nil
}
