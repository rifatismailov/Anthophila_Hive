package dto

import (
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/checks"
	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/forge"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/publish"
)

// Звіти перевірок (contract.Report, checks.SetResult, hive.RuleCheck, hive.EditionBuild / EditionPlan,
// publish.Result, forge.Release) — уже готові результати обчислень лише для читання: шаблони показують їх як є.
// Моделі сховища, конфігурації простору й облікових записів у шаблон не потрапляють — лише …View нижче.

// ---------------------------------------------------------------- спільне

// Session — хто діє: користувач, роль (для перевірки прав) і токен форм.
type Session struct {
	User UserView
	Role auth.Role
	CSRF string
}

// UserView — користувач (без пароля, TOTP-секрету й сесій).
type UserView struct {
	Name      string
	Role      string
	TOTP      bool
	Disabled  bool
	LastLogin time.Time
}

// WorkspaceView — простір для шаблонів: назва, видимість, ключі (публічні + посилання), цілі, автоматика.
type WorkspaceView struct {
	Name, Visibility, VersionFloor string
	FourEyes                       bool
	Warnings                       []string
	Auto                           AutoView
	RulesKey, ListsKey             KeyView
	Targets                        []TargetView
}

// KeyView — ключ підпису: публічна частина і де лежить секрет (посилання, не сам секрет).
type KeyView struct{ Public, Secret string }

// AutoView — автоматика простору.
type AutoView struct {
	Enabled                                   bool
	Schedule, CleanSet, CleanRepo, CleanToken string
	MaxRuleChange                             int
	At                                        string // фактичний час (Schedule або 03:00)
	Limit                                     int    // фактична межа (MaxRuleChange або 200)
}

// TargetView — ціль публікації (посилання на токени — так, самі токени — ні).
type TargetView struct {
	ID, Kind, Path, Repo, Branch, Token, PCsURL string
	Public                                      bool
	ListsPublic, AutoAck                        string // хто і коли дозволив ("" — ні)
	Editions                                    []string
	Forge, Project                              string
}

// ReleaseView — зібраний реліз.
type ReleaseView struct {
	Version, Status, Result string
	Created                 time.Time
	BuiltBy, WSCommit       string
	Files                   int
	KeyID, PkgSHA, Dir      string
}

// PublicationView — одна публікація.
type PublicationView struct {
	At                                time.Time
	What, Version, Target, By, Result string
}

// AuditView — запис журналу дій.
type AuditView struct{ At, Who, Action, Detail string }

// ApprovalView — схвалення релізу.
type ApprovalView struct {
	By, Note string
	At       time.Time
}

// ---------------------------------------------------------------- Стан

// CycleView — останній цикл простору.
type CycleView struct {
	Version, By, Outcome, Reason string
	Started, Finished            time.Time
	Pending                      bool
	Steps                        []CycleStepView
	Added, Removed               int
	AddedNames, RemovedNames     []string
	Clean                        map[string]int
	Regressions                  []RegressionView
	Published                    []string
}

// CycleStepView — крок циклу.
type CycleStepView struct{ Name, Status, Detail string }

// RegressionView — новий HIGH / MEDIUM на чистому файлі.
type RegressionView struct {
	Path, SHA256, Was, Now string
	Reasons                []string
}

// StateView — сторінка «Стан».
type StateView struct {
	Cycle     *CycleView
	Running   bool
	Auto      AutoView
	Releases  []ReleaseView
	Pubs      []PublicationView
	Audit     []AuditView
	Own       map[string]int // власні правила за видом (файлів)
	Sources   int            // джерела правил виявлення
	RulesAuto bool           // ключ правил дозволено розкладу
	ListsAuto bool
	Warn      []string
}

// ScheduleView — коли простору щоденний цикл (для розкладу).
type ScheduleView struct {
	WS          string
	Enabled     bool
	At          string    // HH:MM за часом сервера
	LastStarted time.Time // нуль — циклу ще не було
}

// ---------------------------------------------------------------- релізи

// StepView — крок до публікації релізу.
type StepView struct {
	Title, Detail string
	OK            bool
	Action        string // approve | build
}

// ReleasePageView — сторінка релізу.
type ReleasePageView struct {
	Rel       ReleaseView
	Report    *contract.Report
	Critical  *checks.SetResult
	Notes     []string
	Source    string
	Targets   []TargetView
	Confirm   *TargetView
	Pubs      []PublicationView
	Result    *publish.Result
	Err       string
	Approvals []ApprovalView
	Editions  []hive.EditionBuild
	Plan      *hive.EditionPlan // підтвердження публікації в ціль редакцій
	Steps     []StepView
	Ready     bool
}

// DownloadView — що віддати: файли релізу або редакції.
type DownloadView struct {
	Dir     string // тека пакета
	Label   string // простір[-редакція] — для назви файлу
	Version string
	Files   []string // для file=mirror — три файли теки-дзеркала; інакше — один
	Mirror  bool
}

// ---------------------------------------------------------------- Джерела

// SourceView — джерело правил виявлення.
type SourceView struct {
	Name, Pin, SHA256, URL string
	Files                  int
	OutDirs                []string
}

// VendorSummaryView — переліки генератора.
type VendorSummaryView struct{ Drop, Info, OldYear int }

// SourcesView — сторінка «Джерела».
type SourcesView struct {
	Sources  []SourceView
	Vendor   *VendorSummaryView // nil — генератора в простору немає
	Base     []string
	Forge    []forge.Release
	ForgePin string
	Report   bool
}

// ---------------------------------------------------------------- Правила

// TestView — тестовий документ критичних правил.
type TestView struct{ Expect, Name, Blob, Added, By string }

// CriticalSourceView — репозиторій критичних правил.
type CriticalSourceView struct{ URL, Ref, Token string }

// RulesView — сторінка «Правила».
type RulesView struct {
	Kinds    []contract.Kind
	Files    map[string][]string
	Kind     string
	Name     string
	Text     string
	New      bool
	Check    *hive.RuleCheck
	Tests    []TestView
	Critical *CriticalSourceView
	Keys     []string // токени сховища (hive:…)
	Disarm   []string
	Cats     []string
}

// ---------------------------------------------------------------- Винятки

// ListEntryView — виняток.
type ListEntryView struct{ SHA256, Comment, Added, By string }

// ListRowView — виняток на сторінці (I — номер у списку: його бере «прибрати»).
type ListRowView struct {
	I    int
	E    ListEntryView
	Warn []string
}

// ListsView — сторінка «Винятки».
type ListsView struct {
	Total     int
	Q         string
	Tab       string // white | publish
	WhiteRows []ListRowView
	ListWarn  []string // зауваження до всього списку
	All       []string // усі зауваження
	Targets   []TargetView
	Confirm   *TargetView
}

// ---------------------------------------------------------------- Налаштування

// ReproduceView — відтворення опублікованого релізу.
type ReproduceView struct {
	Version string
	Files   int
	Diff    []string
	Err     string
}

// SettingsView — сторінка «Налаштування».
type SettingsView struct {
	Tokens    []string // hive:<назва> токенів у сховищі ключів
	KeysOK    bool
	RulesAuto bool
	ListsAuto bool
	Reproduce *ReproduceView
	Verify    *contract.Report
	VerifyErr string
	Path      string
}

// KeyCreatedView — новий ключ: публічна частина і (для env / KeePassXC) секрет, показаний один раз.
type KeyCreatedView struct{ Kind, Ref, Pub, SeedOnce string }

// SecretView — запис сховища ключів (без значення).
type SecretView struct {
	Name, Kind, Public, Note, Created, By string
	Auto                                  bool
}

// KeysView — сторінка «Ключі».
type KeysView struct {
	Initialized bool
	Entries     []SecretView
}

// UsersView — сторінка «Користувачі».
type UsersView struct {
	Users []UserView
	Roles []string
	Audit []AuditView
}

// ProfileView — сторінка профілю (новий TOTP-секрет, якщо кодів ще немає).
type ProfileView struct{ TOTPSecret, TOTPURI string }

// LoginView — форма входу.
type LoginView struct {
	Next, Name, Pre string
	NeedTOTP        bool
	Err             string
}
