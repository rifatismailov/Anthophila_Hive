package dto

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Назви полів форм — ті самі, що в шаблонах (контракт форм не змінюється).

// ---------------------------------------------------------------- простір, ключі, цілі

// WorkspaceCreateRequest — новий простір.
type WorkspaceCreateRequest struct {
	Name, Visibility, Floor string
	FourEyes                bool
}

func WorkspaceCreateFrom(f Form) WorkspaceCreateRequest {
	return WorkspaceCreateRequest{Name: raw(f, "name"), Visibility: raw(f, "visibility"), Floor: raw(f, "floor"), FourEyes: checked(f, "four_eyes")}
}

// ToModel — конфігурація простору.
func (r WorkspaceCreateRequest) ToModel() workspace.Config {
	return workspace.Config{Name: r.Name, Visibility: r.Visibility, VersionFloor: r.Floor, FourEyes: r.FourEyes}
}

// KeyNewRequest — новий ключ підпису.
type KeyNewRequest struct{ Kind, Ref string }

func KeyNewFrom(f Form) KeyNewRequest { return KeyNewRequest{Kind: raw(f, "kind"), Ref: raw(f, "ref")} }

// TargetRequest — нова ціль публікації (або заміна за id).
type TargetRequest struct {
	ID, Kind, Path, Repo, Branch, Token, PCsURL, PCsToken string
	PCsTokenSupported, Public, CommitTree                 bool
	Forge, Project, API, DownloadURL                      string
	Editions                                              []string
}

func TargetFrom(f Form) TargetRequest {
	r := TargetRequest{ID: raw(f, "id"), Kind: raw(f, "kind"), Path: raw(f, "path"), Repo: raw(f, "repo"), Branch: raw(f, "branch"),
		Token: raw(f, "token"), PCsURL: raw(f, "pcs_url"), PCsToken: raw(f, "pcs_token"), PCsTokenSupported: checked(f, "pcs_token_supported"),
		Public: checked(f, "public"), Forge: raw(f, "forge"), Project: raw(f, "project"), API: raw(f, "api"),
		CommitTree: checked(f, "commit_tree"), DownloadURL: raw(f, "download_url")}
	if o := text(f, "token_other"); o != "" {
		r.Token = o
	}
	r.Editions = strings.FieldsFunc(raw(f, "editions"), func(c rune) bool { return c == ',' || c == ' ' })
	return r
}

// ToModel — ціль простору.
func (r TargetRequest) ToModel() workspace.Target {
	return workspace.Target{ID: r.ID, Kind: r.Kind, Path: r.Path, Repo: r.Repo, Branch: r.Branch, Token: r.Token, PCsURL: r.PCsURL,
		PCsToken: r.PCsToken, PCsTokenSupported: r.PCsTokenSupported, Public: r.Public, Forge: r.Forge, Project: r.Project, API: r.API,
		CommitTree: r.CommitTree, DownloadURL: r.DownloadURL, Editions: r.Editions}
}

// TargetTokenRequest — інший токен запису наявної цілі ("" — без токена).
type TargetTokenRequest struct{ ID, Token string }

func TargetTokenFrom(f Form) TargetTokenRequest {
	r := TargetTokenRequest{ID: raw(f, "id"), Token: raw(f, "token")}
	if o := text(f, "token_other"); o != "" {
		r.Token = o
	}
	return r
}

// Validate — посилання на секрет правильне.
func (r TargetTokenRequest) Validate() error {
	if r.Token == "" {
		return nil
	}
	_, err := secrets.Parse(r.Token)
	return err
}

// IDRequest — дія над об'єктом за id / назвою (ціль, секрет, тестовий документ).
type IDRequest struct{ ID string }

func IDFrom(f Form, field string) IDRequest { return IDRequest{ID: raw(f, field)} }

// FloorRequest — версія, що вже стоїть на ПК.
type FloorRequest struct{ Floor string }

func FloorFrom(f Form) FloorRequest { return FloorRequest{Floor: text(f, "floor")} }

// AutoSettingsRequest — автоматика простору.
type AutoSettingsRequest struct {
	Enabled                                   bool
	Schedule, CleanSet, CleanRepo, CleanToken string
	MaxRuleChange                             int
}

func AutoSettingsFrom(f Form) AutoSettingsRequest {
	n, _ := strconv.Atoi(text(f, "max_rule_change"))
	return AutoSettingsRequest{Enabled: checked(f, "enabled"), Schedule: text(f, "schedule"), CleanSet: text(f, "clean_set"),
		CleanRepo: text(f, "clean_set_repo"), CleanToken: text(f, "clean_set_token"), MaxRuleChange: n}
}

// ToModel — розділ auto hive.yaml (перевірка значень — у сервісі: SetAuto).
func (r AutoSettingsRequest) ToModel() workspace.AutoConfig {
	return workspace.AutoConfig{Enabled: r.Enabled, Schedule: r.Schedule, CleanSet: r.CleanSet, CleanRepo: r.CleanRepo,
		CleanToken: r.CleanToken, MaxRuleChange: r.MaxRuleChange}
}

// AutoAckRequest — публікація циклом у публічну ціль без людини.
type AutoAckRequest struct {
	ID, Confirm string
	On          bool
}

func AutoAckFrom(f Form) AutoAckRequest {
	return AutoAckRequest{ID: raw(f, "id"), On: flag(f, "on"), Confirm: text(f, "confirm")}
}

// Validate — увімкнення підтверджено id цілі.
func (r AutoAckRequest) Validate() error {
	if r.On && r.Confirm != r.ID {
		return fmt.Errorf("type the target id %s: the daily cycle will publish organisation data to this PUBLIC target without asking", r.ID)
	}
	return nil
}

// ReproduceRequest — відтворити реліз.
type ReproduceRequest struct{ Version string }

func ReproduceFrom(f Form) ReproduceRequest { return ReproduceRequest{Version: raw(f, "v")} }

// VerifyRequest — перевірити пакет на диску чи за адресою.
type VerifyRequest struct{ Path, Newer string }

func VerifyFrom(f Form) VerifyRequest {
	return VerifyRequest{Path: text(f, "path"), Newer: raw(f, "newer")}
}

// ---------------------------------------------------------------- цикл і релізи

// BuildRequest — лише зібрати й перевірити.
type BuildRequest struct {
	Bump         string
	CheckTargets bool // перевіряти версії на цілях (не «офлайн»)
}

func BuildFrom(f Form) BuildRequest {
	return BuildRequest{Bump: raw(f, "bump"), CheckTargets: !checked(f, "offline")}
}

// CycleAcceptRequest — людина приймає реліз, на якому цикл зупинився.
type CycleAcceptRequest struct{ Version, Confirm string }

func CycleAcceptFrom(f Form) CycleAcceptRequest {
	return CycleAcceptRequest{Version: raw(f, "v"), Confirm: text(f, "confirm")}
}

// Validate — версію друкувати не треба (кнопка — і є рішення); якщо надіслано — має збігатися.
func (r CycleAcceptRequest) Validate() error {
	if r.Version == "" || (r.Confirm != "" && r.Confirm != r.Version) {
		return fmt.Errorf("type the version %s to accept it", r.Version)
	}
	return nil
}

// ReleaseQuery — сторінка релізу.
type ReleaseQuery struct{ Version string }

func ReleaseQueryFrom(f Form) ReleaseQuery { return ReleaseQuery{Version: raw(f, "v")} }

// PublishRequest — публікація релізу в ціль (сторінка підтвердження, поки версію не надруковано).
type PublishRequest struct {
	Version, Target, Confirm string
	AckPublic                bool
}

func PublishFrom(f Form) PublishRequest {
	return PublishRequest{Version: raw(f, "v"), Target: raw(f, "target"), Confirm: text(f, "confirm"), AckPublic: checked(f, "ack_public")}
}

// Confirmed — POST з форми підтвердження (версію друкувати не треба; якщо надіслано — має збігатися).
func (r PublishRequest) Confirmed() bool { return r.Confirm == "" || r.Confirm == r.Version }

// ApproveRequest — схвалення релізу рецензентом.
type ApproveRequest struct{ Version, Note string }

func ApproveFrom(f Form) ApproveRequest {
	return ApproveRequest{Version: raw(f, "v"), Note: text(f, "note")}
}

// DownloadRequest — файл релізу (file=mirror — zip для теки-дзеркала).
type DownloadRequest struct{ Version, Edition, File string }

func DownloadFrom(f Form) DownloadRequest {
	return DownloadRequest{Version: raw(f, "v"), Edition: raw(f, "edition"), File: raw(f, "file")}
}

// ---------------------------------------------------------------- джерела

// SourceAddRequest — нове джерело правил виявлення.
type SourceAddRequest struct {
	Name, URL, Release, SHA256, Out, License string
	What                                     []string
}

func SourceAddFrom(f Form) SourceAddRequest {
	return SourceAddRequest{Name: text(f, "name"), URL: text(f, "url"), Release: text(f, "release"), SHA256: text(f, "sha256"),
		Out: text(f, "out"), What: strings.Split(raw(f, "what"), "\n"), License: raw(f, "license")}
}

// ToModel — джерело генератора (zip-реліз — з тегом і sha256).
func (r SourceAddRequest) ToModel() vendor.Source {
	s := vendor.Source{Name: r.Name, URL: r.URL}
	if r.Release != "" {
		s.Pin, s.SHA256 = "release:"+r.Release, r.SHA256
	}
	return s
}

// ConfirmedNameRequest — дія, підтверджена надрукованою назвою (прибрати джерело).
type ConfirmedNameRequest struct{ Name, Confirm string }

func ConfirmedNameFrom(f Form) ConfirmedNameRequest {
	return ConfirmedNameRequest{Name: raw(f, "name"), Confirm: text(f, "confirm")}
}

// Validate — назву надруковано.
func (r ConfirmedNameRequest) Validate(what string) error {
	if r.Confirm != r.Name {
		return fmt.Errorf("type the %s %s to remove it", what, r.Name)
	}
	return nil
}

// ForgeFileRequest — файл релізу YARA-Forge з дзеркала.
type ForgeFileRequest struct{ Tag, Name string }

func ForgeFileFrom(f Form) ForgeFileRequest {
	return ForgeFileRequest{Tag: raw(f, "tag"), Name: raw(f, "name")}
}

// ---------------------------------------------------------------- власні правила

// RulesQuery — сторінка правил: вид і файл.
type RulesQuery struct{ Kind, Name string }

func RulesQueryFrom(f Form) RulesQuery { return RulesQuery{Kind: raw(f, "kind"), Name: raw(f, "name")} }

// RuleRequest — текст власного правила (перевірити / зберегти).
type RuleRequest struct {
	Kind, Name, Text string
	New              bool
}

func RuleFrom(f Form) RuleRequest {
	return RuleRequest{Kind: raw(f, "kind"), Name: text(f, "name"), Text: strings.ReplaceAll(raw(f, "text"), "\r\n", "\n"), New: flag(f, "new")}
}

// RuleDeleteRequest — прибрати файл правил.
type RuleDeleteRequest struct{ Kind, Name, Confirm string }

func RuleDeleteFrom(f Form) RuleDeleteRequest {
	return RuleDeleteRequest{Kind: raw(f, "kind"), Name: raw(f, "name"), Confirm: text(f, "confirm")}
}

// Validate — назву файлу надруковано.
func (r RuleDeleteRequest) Validate() error {
	if r.Confirm != r.Name {
		return fmt.Errorf("type the file name %s to delete it", r.Name)
	}
	return nil
}

// TestAddRequest — тестовий документ критичних правил (сам файл — окремо, потоком).
type TestAddRequest struct{ Expect, FileName string }

func TestAddFrom(f Form, fileName string) TestAddRequest {
	return TestAddRequest{Expect: raw(f, "expect"), FileName: fileName}
}

// CriticalSourceRequest — репозиторій критичних правил (порожня адреса — лише ручний імпорт).
type CriticalSourceRequest struct{ URL, Ref, Token string }

func CriticalSourceFrom(f Form) CriticalSourceRequest {
	return CriticalSourceRequest{URL: text(f, "url"), Ref: raw(f, "ref"), Token: raw(f, "token")}
}

// ToModel — nil, якщо адреси немає.
func (r CriticalSourceRequest) ToModel() *workspace.CriticalSource {
	if r.URL == "" {
		return nil
	}
	return &workspace.CriticalSource{URL: r.URL, Ref: r.Ref, Token: r.Token}
}

// ImportCriticalRequest — разовий імпорт критичних правил з теки на сервері.
type ImportCriticalRequest struct{ Repo string }

func ImportCriticalFrom(f Form) ImportCriticalRequest {
	return ImportCriticalRequest{Repo: raw(f, "repo")}
}

// ---------------------------------------------------------------- винятки

// ListsQuery — сторінка винятків: пошук і вкладка.
type ListsQuery struct{ Q, Tab string }

func ListsQueryFrom(f Form) ListsQuery { return ListsQuery{Q: raw(f, "q"), Tab: raw(f, "tab")} }

// ListAddRequest — новий виняток (sha256 або файл, з якого його порахувати).
type ListAddRequest struct{ SHA256, Comment, FileName string }

func ListAddFrom(f Form, fileName string) ListAddRequest {
	return ListAddRequest{SHA256: text(f, "sha256"), Comment: text(f, "comment"), FileName: fileName}
}

// ListRemoveRequest — прибрати виняток за номером у списку.
type ListRemoveRequest struct{ Index int }

func ListRemoveFrom(f Form) ListRemoveRequest {
	i, _ := strconv.Atoi(raw(f, "index"))
	return ListRemoveRequest{Index: i}
}

// ListsPublishRequest — підписати й опублікувати винятки.
type ListsPublishRequest struct {
	Target    string
	Confirmed bool // надруковано yes
	AckPublic bool
}

func ListsPublishFrom(f Form) ListsPublishRequest {
	return ListsPublishRequest{Target: raw(f, "target"), Confirmed: text(f, "confirm") == "yes", AckPublic: checked(f, "ack_public")}
}

// ---------------------------------------------------------------- вхід і облікові записи

// LoginRequest — форма входу.
type LoginRequest struct{ Name, Password, TOTP, Pre, Next string }

func LoginFrom(f Form) LoginRequest {
	return LoginRequest{Name: text(f, "name"), Password: raw(f, "password"), TOTP: raw(f, "totp"), Pre: raw(f, "pre"), Next: SafeNext(raw(f, "next"))}
}

// SafeNext — куди повернутися після входу: лише свої сторінки (не /\evil, не //evil).
func SafeNext(next string) string {
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(next, "/") ||
		strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\t\r\n") {
		return "/"
	}
	return next
}

// UserRequest — новий користувач / нова роль / новий тимчасовий пароль.
type UserRequest struct{ Name, Role, Password string }

func UserFrom(f Form) UserRequest {
	return UserRequest{Name: text(f, "name"), Role: raw(f, "role"), Password: raw(f, "password")}
}

// ParsedRole — роль з форми.
func (r UserRequest) ParsedRole() (auth.Role, error) { return auth.ParseRole(r.Role) }

// UserDisableRequest — вимкнути / увімкнути користувача.
type UserDisableRequest struct {
	Name     string
	Disabled bool
}

func UserDisableFrom(f Form) UserDisableRequest {
	return UserDisableRequest{Name: raw(f, "name"), Disabled: flag(f, "disabled")}
}

// PasswordChangeRequest — свій пароль (поточний + новий двічі).
type PasswordChangeRequest struct{ Current, Password, Password2 string }

func PasswordChangeFrom(f Form) PasswordChangeRequest {
	return PasswordChangeRequest{Current: raw(f, "current"), Password: raw(f, "password"), Password2: raw(f, "password2")}
}

// Validate — нові паролі однакові.
func (r PasswordChangeRequest) Validate() error {
	if r.Password != r.Password2 {
		return fmt.Errorf("the new passwords differ")
	}
	return nil
}

// TOTPRequest — увімкнути (секрет + код) або вимкнути одноразові коди.
type TOTPRequest struct{ Current, Secret, Code string }

func TOTPFrom(f Form) TOTPRequest {
	r := TOTPRequest{Current: raw(f, "current"), Secret: raw(f, "secret"), Code: raw(f, "code")}
	if flag(f, "off") {
		r.Secret = ""
	}
	return r
}

// ---------------------------------------------------------------- сховище ключів

// KeystoreInitRequest — перший пароль сховища.
type KeystoreInitRequest struct{ Passphrase, Passphrase2 string }

func KeystoreInitFrom(f Form) KeystoreInitRequest {
	return KeystoreInitRequest{Passphrase: raw(f, "passphrase"), Passphrase2: raw(f, "passphrase2")}
}

// Validate — паролі однакові.
func (r KeystoreInitRequest) Validate() error {
	if r.Passphrase != r.Passphrase2 {
		return fmt.Errorf("the passphrases differ")
	}
	return nil
}

// TokenRequest — токен у сховище, за потреби прив'язаний до цілі й дозволений розкладу.
type TokenRequest struct {
	Name, Value, Note, Use string
	Replace, Auto          bool
}

func TokenFrom(f Form) TokenRequest {
	return TokenRequest{Name: raw(f, "name"), Value: text(f, "value"), Replace: checked(f, "replace"), Note: raw(f, "note"),
		Use: raw(f, "use"), Auto: checked(f, "auto")}
}

// Validate — токен не порожній.
func (r TokenRequest) Validate() error {
	if r.Value == "" {
		return fmt.Errorf("the token is empty")
	}
	return nil
}

// RekeyRequest — новий пароль сховища.
type RekeyRequest struct{ Current, New, New2 string }

func RekeyFrom(f Form) RekeyRequest {
	return RekeyRequest{Current: raw(f, "keystore_password"), New: raw(f, "new"), New2: raw(f, "new2")}
}

// Validate — нові паролі однакові.
func (r RekeyRequest) Validate() error {
	if r.New != r.New2 {
		return fmt.Errorf("the new passphrases differ")
	}
	return nil
}

// SecretRequest — дія над секретом сховища, підтверджена паролем сховища (дозволити розкладу, прибрати).
type SecretRequest struct{ Name, Passphrase string }

// KeysImportRequest — імпорт файлу перенесення ключів з іншого Hive (файл — окремо, з форми).
type KeysImportRequest struct{ FilePassword string }

func KeysImportFrom(f Form) KeysImportRequest {
	return KeysImportRequest{FilePassword: raw(f, "file_password")}
}

func (r KeysImportRequest) Validate() error {
	if strings.TrimSpace(r.FilePassword) == "" {
		return errors.New("the password of the transfer file is needed (printed by hive key export)")
	}
	return nil
}

func SecretFrom(f Form) SecretRequest {
	return SecretRequest{Name: raw(f, "name"), Passphrase: raw(f, "keystore_password")}
}

// Accepted — публікацію підтверджено: версію надруковано, а для публічної цілі з даними організації — ще й згоду дано.
func (r PublishRequest) Accepted(d *ReleasePageView) bool {
	return r.Confirmed() && !(d != nil && d.Plan != nil && d.Plan.NeedsAck && !r.AckPublic)
}
