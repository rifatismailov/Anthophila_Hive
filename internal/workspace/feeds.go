package workspace

import (
	"fmt"
	"regexp"
	"strings"
)

// Feeds — щоденний чорний список зі стрічок відомого ШПЗ (abuse.ch MalwareBazaar / ThreatFox / URLhaus).
// Записи стрічок щоразу замінюються повністю; записи організації (lists/blacklist.json) — незмінні.
type Feeds struct {
	Enabled   bool         `yaml:"enabled"`
	AuthKey   string       `yaml:"auth_key,omitempty"`   // посилання на секрет: Auth-Key abuse.ch (пошта акаунта підтверджена)
	Sources   []FeedSource `yaml:"sources,omitempty"`    // порожньо — DefaultFeedSources
	Days      int          `yaml:"days,omitempty"`       // вікно: зразки за останні N днів (180)
	Max       int          `yaml:"max,omitempty"`        // не більше N хешів стрічок (200000); ще й межа розміру списку
	Types     []string     `yaml:"types,omitempty"`      // типи файлів (file_type_guess); порожньо — DefaultFeedTypes
	KnownGood bool         `yaml:"known_good"`           // викидати відомо чисті (CIRCL hashlookup, у т.ч. NSRL)
	Schedule  string       `yaml:"schedule,omitempty"`   // щодня о ГГ:ХХ UTC ("03:00"); "" — лише вручну
	Targets   []string     `yaml:"targets,omitempty"`    // куди публікувати; порожньо — усі цілі редакцій і списків
	MinRatio  int          `yaml:"min_ratio,omitempty"`  // не публікувати, якщо записів стрічок менше N% від попередньої версії (50)
	NotifyURL string       `yaml:"notify_url,omitempty"` // сповіщення про помилку: POST JSON (вебхук), необов'язково
	MaxBytes  int64        `yaml:"max_bytes,omitempty"`  // найбільший список, який беруть ПК (0 — 8 МіБ, як у DocScan зараз)
	// Exceptions — хибні тривоги: sha256 -> причина (цих хешів немає в списку зі стрічок).
	Exceptions map[string]string `yaml:"exceptions,omitempty"`
}

// ListsMaxBytes — межа розміру списків простору (0 — типова).
func (c Config) ListsMaxBytes() int64 {
	if c.Feeds == nil {
		return 0
	}
	return c.Feeds.MaxBytes
}

// FeedSource — джерело стрічки.
type FeedSource struct {
	ID       string `yaml:"id"`       // malwarebazaar | threatfox | urlhaus
	Required bool   `yaml:"required"` // упало обов'язкове — не публікувати
	Off      bool   `yaml:"off,omitempty"`
}

// FeedSourceIDs — відомі джерела.
var FeedSourceIDs = []string{"malwarebazaar", "threatfox", "urlhaus"}

// DefaultFeedSources — усі три; обов'язкове — MalwareBazaar.
func DefaultFeedSources() []FeedSource {
	return []FeedSource{{ID: "malwarebazaar", Required: true}, {ID: "threatfox", Required: true}, {ID: "urlhaus", Required: true}}
}

// DefaultFeedTypes — типи файлів, що загрожують Windows (як feedTypes у docscan-updater -MergeFeed).
var DefaultFeedTypes = strings.Split("exe,dll,msi,scr,cpl,ocx,sys,com,js,jse,vbs,vbe,wsf,ps1,psm1,hta,bat,cmd,lnk,url,xll,jar,"+
	"doc,docm,docx,dot,dotm,xls,xlsm,xlsx,xlsb,xla,xlam,ppt,pptm,pptx,rtf,pdf,one,iso,img,vhd,vhdx,zip,rar,7z,svg,html,htm", ",")

// SourceList — джерела з типовими значеннями.
func (f *Feeds) SourceList() []FeedSource {
	if len(f.Sources) == 0 {
		return DefaultFeedSources()
	}
	return f.Sources
}

// TypeList — типи з типовими значеннями.
func (f *Feeds) TypeList() []string {
	if len(f.Types) == 0 {
		return DefaultFeedTypes
	}
	return f.Types
}

// DaysOr — вікно в днях.
func (f *Feeds) DaysOr() int {
	if f.Days <= 0 {
		return 180
	}
	return f.Days
}

// MaxOr — найбільше записів стрічок.
func (f *Feeds) MaxOr() int {
	if f.Max <= 0 {
		return 200000
	}
	return f.Max
}

// MinRatioOr — поріг «менше за попередню версію», %.
func (f *Feeds) MinRatioOr() int {
	if f.MinRatio <= 0 {
		return 50
	}
	return f.MinRatio
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

var scheduleRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// Check — налаштування придатні.
func (f *Feeds) Check() error {
	if f.Schedule != "" && !scheduleRe.MatchString(f.Schedule) {
		return fmt.Errorf("feeds.schedule %q: expected HH:MM (UTC)", f.Schedule)
	}
	seen := map[string]bool{}
	for _, s := range f.Sources {
		ok := false
		for _, id := range FeedSourceIDs {
			ok = ok || id == s.ID
		}
		if !ok {
			return fmt.Errorf("feeds.sources: unknown source %q (%s)", s.ID, strings.Join(FeedSourceIDs, ", "))
		}
		if seen[s.ID] {
			return fmt.Errorf("feeds.sources: %s twice", s.ID)
		}
		seen[s.ID] = true
	}
	if f.MinRatio > 100 {
		return fmt.Errorf("feeds.min_ratio: at most 100")
	}
	if f.NotifyURL != "" && !strings.HasPrefix(f.NotifyURL, "https://") {
		return fmt.Errorf("feeds.notify_url: expected an https:// address")
	}
	for h, why := range f.Exceptions {
		if !sha256Re.MatchString(h) {
			return fmt.Errorf("feeds.exceptions: %q is not a sha256 (64 hex, lower case)", h)
		}
		if strings.TrimSpace(why) == "" {
			return fmt.Errorf("feeds.exceptions: %s needs a reason", h)
		}
	}
	if f.MaxBytes < 0 || f.MaxBytes > 64<<20 {
		return fmt.Errorf("feeds.max_bytes: 0..%d", 64<<20)
	}
	if f.Enabled && f.AuthKey == "" {
		return fmt.Errorf("feeds: the abuse.ch Auth-Key is needed (feeds.auth_key: hive:NAME / env:NAME / keychain:...)")
	}
	return nil
}
