// Package services — бізнес-логіка, яку викликають контролери (веб) і CLI: інтерфейси за областями і їхня
// реалізація над hive.App. Сервіси приймають Request DTO і повертають View DTO; моделі сховища й конфігурації
// простору лишаються всередині (контролер їх не бачить). Простір — за назвою.
package services

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// ErrBusy — цикл простору вже йде.
var ErrBusy = errors.New("the cycle is already running")

// System — стан сервера для кожної сторінки і паролі сховища на час однієї дії.
type System interface {
	Version() string
	ToolsConfigured() bool
	KeystoreInitialized() bool
	// KeePassNeeded — ключі простору лежать у KeePassXC (у формах потрібне поле пароля бази).
	KeePassNeeded(ws string) bool
	// KeystoreNeeded — у формах простору потрібне поле пароля сховища: ключ підпису в сховищі Hive не дозволено
	// розкладу (дозволений — підписує сам, без пароля).
	KeystoreNeeded(ws string) bool
	// WithPassphrases — паролі сховища Hive і бази KeePassXC з форми діють до виклику restore.
	WithPassphrases(hivePass, kdbxPass string) (restore func())
}

// Workspaces — простори.
type Workspaces interface {
	Names() []string
	View(ws string) (*dto.WorkspaceView, error)
	// Create — новий простір з базою DocScan і джерелами за замовчуванням; повертає назву.
	Create(req dto.WorkspaceCreateRequest, who string) (string, error)
	// Export — архів простору у тимчасовій теці (cleanup її прибирає); дія — у журнал.
	Export(ws, who string) (path string, cleanup func(), err error)
	Import(ws string, archive io.Reader, who string) (files, blobs int, skipped []string, err error)
}

// Cycles — щоденний цикл: стан, запуск, рішення людини, розклад.
type Cycles interface {
	State(ws string) (*dto.StateView, error)
	Running(ws string) bool
	// Run — цикл зараз, у цьому виклику (ErrBusy — уже йде).
	Run(ws, who string) (*dto.CycleView, error)
	// Accept — опублікувати реліз, на якому цикл зупинився (ErrBusy — цикл іде); цикл — і разом з помилкою публікації.
	Accept(ws string, req dto.CycleAcceptRequest, who string) (*dto.CycleView, error)
	// Start — цикл у фоні (розклад); false — уже йде.
	Start(ws, who string) bool
	Schedules() []dto.ScheduleView
}

// Releases — збирання, сторінка релізу, публікація, схвалення, завантаження.
type Releases interface {
	Build(ws string, req dto.BuildRequest, who string) (version string, err error)
	Page(ws, version string) (*dto.ReleasePageView, error)
	// PublishCheck — сторінка підтвердження: Confirm — ціль, Plan — склад редакцій (Err — план не склався).
	PublishCheck(ws string, req dto.PublishRequest) (*dto.ReleasePageView, error)
	// Publish — опублікувати; сторінка з результатом (і Err, якщо не вдалося).
	Publish(ws string, req dto.PublishRequest, who string) (*dto.ReleasePageView, error)
	Approve(ws string, req dto.ApproveRequest, who string) error
	Download(ws string, req dto.DownloadRequest) (*dto.DownloadView, error)
	RecordDownload(ws, who, detail string)
}

// Sources — джерела правил виявлення і дзеркало YARA-Forge.
type Sources interface {
	Page(ws string) (*dto.SourcesView, error)
	Add(ws string, req dto.SourceAddRequest, who string) (files int, err error)
	Remove(ws, name, who string) error
	Report(ws string) string
	ForgeCheck(who string) (tag string, isNew bool, err error)
	ForgeFile(req dto.ForgeFileRequest) (path string, err error)
}

// Rules — власні правила організації і критичні правила.
type Rules interface {
	Page(ws string, q dto.RulesQuery) (*dto.RulesView, error)
	Check(ws string, req dto.RuleRequest) (*dto.RulesView, error)
	// Save — збережено (saved) або сторінка з причиною (view.Check).
	Save(ws string, req dto.RuleRequest, who string) (view *dto.RulesView, saved bool, err error)
	Delete(ws string, req dto.RuleDeleteRequest, who string) error
	AddTest(ws string, req dto.TestAddRequest, doc io.Reader, who string) error
	RemoveTest(ws, blob, who string) error
	SetCriticalSource(ws string, req dto.CriticalSourceRequest, who string) error
	SyncCritical(ws, who string) (changed bool, files, tests int, err error)
	ImportCritical(ws string, req dto.ImportCriticalRequest, who string) (files, tests int, err error)
}

// Lists — винятки (whitelist.json).
type Lists interface {
	// Page — сторінка; confirmTarget — ціль публікації на підтвердження ("" — немає).
	Page(ws string, q dto.ListsQuery, confirmTarget string) (*dto.ListsView, error)
	// Add — виняток за sha256 або за вмістом doc (файл не зберігається).
	Add(ws string, req dto.ListAddRequest, doc io.Reader, who string) error
	Remove(ws string, req dto.ListRemoveRequest, who string) error
	Publish(ws string, req dto.ListsPublishRequest, who string) (location string, err error)
	Import(ws string, file io.Reader, who string) (n int, ignored []string, err error)
}

// Settings — налаштування простору: автоматика, цілі, ключі, версія на ПК, відтворення і перевірка пакетів.
type Settings interface {
	Page(ws string) (*dto.SettingsView, error)
	SetAuto(ws string, req dto.AutoSettingsRequest, who string) error
	SetAutoAck(ws string, req dto.AutoAckRequest, who string) error
	SetFloor(ws string, req dto.FloorRequest, who string) error
	SaveTarget(ws string, req dto.TargetRequest, who string) error
	SetTargetToken(ws string, req dto.TargetTokenRequest, who string) error
	DeleteTarget(ws, id, who string) error
	NewKey(ws string, req dto.KeyNewRequest, who string) (*dto.KeyCreatedView, error)
	Reproduce(ws string, req dto.ReproduceRequest) *dto.ReproduceView
	Verify(ws string, req dto.VerifyRequest) (*contract.Report, error)
}

// Accounts — вхід, сесії, користувачі, профіль.
type Accounts interface {
	Count() int
	Session(token string) *dto.Session
	// Login — пароль (+ TOTP) і нова сесія; auth.ErrNeedTOTP — пароль правильний, потрібен код.
	Login(req dto.LoginRequest, ip string) (token string, err error)
	Logout(token string)
	Users() *dto.UsersView
	AddUser(req dto.UserRequest, who string) error
	SetRole(req dto.UserRequest, who string) error
	SetDisabled(req dto.UserDisableRequest, who string) error
	ResetPassword(req dto.UserRequest, who string) error
	ChangePassword(who string, req dto.PasswordChangeRequest) error
	SetTOTP(who string, req dto.TOTPRequest) error
	Profile(s *dto.Session) *dto.ProfileView
}

// Keystore — сховище ключів і токенів Hive.
type Keystore interface {
	Page() *dto.KeysView
	Init(req dto.KeystoreInitRequest, who string) error
	// AddToken — токен у сховище; ws — простір прив'язки (req.Use), "" — без прив'язки.
	AddToken(ws string, req dto.TokenRequest, who string) error
	Rekey(req dto.RekeyRequest, who string) error
	Delete(req dto.SecretRequest, who string) error
	Allow(req dto.SecretRequest, who string) error
	Deny(name, who string) error
	// Import — файл перенесення ключів з іншого Hive (hive key export) у простір; звіт для людини.
	Import(ws string, file io.Reader, req dto.KeysImportRequest, who string) ([]string, error)
}

// Mirror — дзеркало для ПК: теки цілей за токеном читання і їхній стан.
type Mirror interface {
	// Lookup — тека цілі і посилання на її токен читання ("" — ціль невідома або без токена).
	Lookup(id string) (root, tokenRef string)
	Allowed(tokenRef, given string) bool
	// IDs — цілі, які відкриває цей токен.
	IDs(given string) []string
	// Resolve — файл або тека в межах root (без прихованих файлів і посилань назовні); names — вміст теки.
	Resolve(root, sub string) (full string, info os.FileInfo, names []string, err error)
	// Check — перевірити теки й токени (події mirror.unhealthy / mirror.recovered).
	Check(now time.Time)
	Checked() time.Time
	Healthy() bool
}

// Services — усі сервіси (інтерфейси: контролери і розклад залежать лише від них).
type Services struct {
	System     System
	Workspaces Workspaces
	Cycles     Cycles
	Releases   Releases
	Sources    Sources
	Rules      Rules
	Lists      Lists
	Settings   Settings
	Accounts   Accounts
	Keystore   Keystore
	Mirror     Mirror
	Security   SecurityLogger
}

// core — спільна реалізація над hive.App.
type core struct {
	a      *hive.App
	cycles sync.Map // простори, чий цикл іде зараз
	health mirrorHealth
}

// New — сервіси над App.
func New(a *hive.App) *Services {
	c := &core{a: a}
	return &Services{System: systemSvc{c}, Workspaces: workspacesSvc{c}, Cycles: cyclesSvc{c}, Releases: releasesSvc{c},
		Sources: sourcesSvc{c}, Rules: rulesSvc{c}, Lists: listsSvc{c}, Settings: settingsSvc{c}, Accounts: accountsSvc{c},
		Keystore: keystoreSvc{c}, Mirror: mirrorSvc{c}, Security: NewSecurityLogger()}
}

func (c *core) ws(name string) (*workspace.WS, error) { return c.a.WS(name) }

// tokens — посилання на токени сховища (hive:<назва>).
func (c *core) tokens() []string {
	var out []string
	for _, e := range c.a.Keys.List() {
		if e.Kind == "token" {
			out = append(out, "hive:"+e.Name)
		}
	}
	return out
}

// keyAuto — секрет доступний розкладу без пароля сховища.
func (c *core) keyAuto(ref string) bool {
	name, ok := strings.CutPrefix(ref, "hive:")
	if !ok {
		return ref != "" // keychain / env / KeePassXC — читаються без пароля сховища Hive
	}
	for _, e := range c.a.Keys.List() {
		if e.Name == name {
			return e.Auto
		}
	}
	return false
}
