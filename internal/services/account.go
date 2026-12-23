package services

import (
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
)

// ---------------------------------------------------------------- Accounts

type accountsSvc struct{ *core }

func (s accountsSvc) Count() int { return s.a.Auth.Count() }

func (s accountsSvc) Session(token string) *dto.Session {
	ss, _ := s.a.Auth.Session(token, time.Now())
	return dto.ToSession(ss)
}

func (s accountsSvc) Login(req dto.LoginRequest, ip string) (string, error) {
	u, err := s.a.Auth.Login(req.Name, req.Password, req.TOTP, time.Now())
	if errors.Is(err, auth.ErrNeedTOTP) {
		return "", err
	}
	if err != nil {
		log.Printf("login: %s from %s: %v", req.Name, ip, err)
		s.a.DB.Audit("*", req.Name, "login-failed", ip)
		if errors.Is(err, auth.ErrLocked) {
			seclog.Log(seclog.Event{Event: "auth.locked", Severity: seclog.High, Outcome: "failure", User: req.Name, SrcIP: ip, Detail: "account locked after failed attempts"})
		}
		return "", err
	}
	tok, err := s.a.Auth.NewSession(u.Name, ip, time.Now())
	if err != nil {
		return "", err
	}
	s.a.DB.Audit("*", u.Name, "login", ip)
	return tok, nil
}

func (s accountsSvc) Logout(token string) { s.a.Auth.EndSession(token) }

func (s accountsSvc) Users() *dto.UsersView {
	d := &dto.UsersView{}
	for _, r := range auth.Roles() {
		d.Roles = append(d.Roles, r.String())
	}
	users, _ := s.a.Auth.List()
	for _, u := range users {
		d.Users = append(d.Users, dto.ToUserView(u))
	}
	audit, _ := s.a.DB.AuditLog("*", 40)
	d.Audit = dto.ToAuditViews(audit)
	return d
}

func (s accountsSvc) AddUser(req dto.UserRequest, who string) error {
	role, err := req.ParsedRole()
	if err == nil {
		err = s.a.Auth.Add(req.Name, role, req.Password)
	}
	if err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "user", "add "+req.Name+" "+role.String())
	return nil
}

func (s accountsSvc) SetRole(req dto.UserRequest, who string) error {
	role, err := req.ParsedRole()
	if err == nil {
		err = s.a.Auth.SetRole(req.Name, role)
	}
	if err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "user", "role "+req.Name+" "+role.String())
	return nil
}

func (s accountsSvc) SetDisabled(req dto.UserDisableRequest, who string) error {
	if req.Name == who && req.Disabled {
		return fmt.Errorf("you cannot disable yourself")
	}
	if err := s.a.Auth.SetDisabled(req.Name, req.Disabled); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "user", fmt.Sprintf("%s disabled=%v", req.Name, req.Disabled))
	return nil
}

func (s accountsSvc) ResetPassword(req dto.UserRequest, who string) error {
	if err := s.a.Auth.SetPassword(req.Name, req.Password); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "user", "reset password of "+req.Name)
	return nil
}

func (s accountsSvc) ChangePassword(who string, req dto.PasswordChangeRequest) error {
	if !s.a.Auth.CheckPassword(who, req.Current) {
		return fmt.Errorf("the current password is wrong")
	}
	if err := req.Validate(); err != nil {
		return err
	}
	if err := s.a.Auth.SetPassword(who, req.Password); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "user", "changed own password")
	return nil
}

func (s accountsSvc) SetTOTP(who string, req dto.TOTPRequest) error {
	if !s.a.Auth.CheckPassword(who, req.Current) {
		return fmt.Errorf("the current password is wrong")
	}
	if err := s.a.Auth.SetTOTP(who, req.Secret, req.Code); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "user", fmt.Sprintf("TOTP %v", req.Secret != ""))
	return nil
}

// Profile — новий TOTP-секрет, якщо одноразових кодів ще немає.
func (s accountsSvc) Profile(ss *dto.Session) *dto.ProfileView {
	d := &dto.ProfileView{}
	if ss != nil && !ss.User.TOTP {
		d.TOTPSecret = auth.NewTOTPSecret()
		d.TOTPURI = auth.TOTPURI("Anthophila_Hive", ss.User.Name, d.TOTPSecret)
	}
	return d
}

// ---------------------------------------------------------------- Keystore

type keystoreSvc struct{ *core }

func (s keystoreSvc) Page() *dto.KeysView {
	return &dto.KeysView{Initialized: s.a.Keys.Initialized(), Entries: dto.ToSecretViews(s.a.Keys.List())}
}

func (s keystoreSvc) Init(req dto.KeystoreInitRequest, who string) error {
	if err := req.Validate(); err != nil {
		return err
	}
	if err := s.a.Keys.Init([]byte(req.Passphrase)); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "keystore", "passphrase set")
	return nil
}

func (s keystoreSvc) AddToken(ws string, req dto.TokenRequest, who string) error {
	if err := req.Validate(); err != nil {
		return err
	}
	in := hive.TokenInput{Name: req.Name, Value: []byte(req.Value), Replace: req.Replace, Note: req.Note, Use: req.Use, Auto: req.Auto}
	if in.Use != "" {
		w, err := s.ws(ws)
		if err != nil {
			return err
		}
		in.WS = w
	}
	return s.a.AddToken(in, who)
}

func (s keystoreSvc) Rekey(req dto.RekeyRequest, who string) error {
	if err := req.Validate(); err != nil {
		return err
	}
	if err := s.a.Keys.Rekey([]byte(req.Current), []byte(req.New)); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "keystore", "passphrase changed")
	return nil
}

func (s keystoreSvc) Delete(req dto.SecretRequest, who string) error {
	if err := s.a.Keys.Verify([]byte(req.Passphrase)); err != nil {
		return err
	}
	if err := s.a.Keys.Delete(req.Name); err != nil {
		return err
	}
	s.a.DB.Audit("*", who, "keystore", "delete hive:"+req.Name)
	return nil
}

func (s keystoreSvc) Allow(req dto.SecretRequest, who string) error {
	return s.a.AllowSecret(req.Name, []byte(req.Passphrase), who)
}

func (s keystoreSvc) Deny(name, who string) error { return s.a.DenySecret(name, who) }

func (s keystoreSvc) Import(ws string, file io.Reader, req dto.KeysImportRequest, who string) ([]string, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return nil, err
	}
	return s.a.ImportKeys(w, data, []byte(req.FilePassword), who)
}
