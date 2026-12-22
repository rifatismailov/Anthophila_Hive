package contract

// Контракт DocScan для ВЛАСНИХ правил організації (yara-docscan docscan-project/DOCSCAN.md: «Правила і політика»,
// «Файли правил», «Третій прохід»; cli/yara.c, libyara/modules/docscan). Одна перевірка — і при збереженні правила,
// і при збиранні пакета: правило, яке не пройде тут, не потрапить ні в робочу копію, ні на ПК.
//
// Компіляцію (yarac DocScan з модулем docscan, без попереджень «slowing down scanning») і прогін чистого набору
// робить викликач — тут лише те, що видно з тексту.

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/rifatismailov/Anthophila_Hive/internal/checks"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraexec"
	"github.com/rifatismailov/Anthophila_Hive/internal/yaraparse"
)

// Kind — вид власного правила.
type Kind string

const (
	Detection Kind = "detection" // org/*.yar: через file-index.yar, без meta.severity
	Policy    Kind = "policy"    // policy/*.yar: import "docscan" + meta.severity, ORG_*, додаються до docscan-policy.yar
	Critical  Kind = "critical"  // critical/*.yar: третій прохід, звичайна YARA по нормалізованому тексту
)

// Kinds — усі види (порядок — для інтерфейсу).
var Kinds = []Kind{Detection, Policy, Critical}

// Dir — тека виду в просторі і в пакеті (policy — лише в просторі: у пакеті ці правила в docscan-policy.yar).
func (k Kind) Dir() string {
	switch k {
	case Detection:
		return "org"
	case Policy:
		return "policy"
	}
	return "critical"
}

// Finding — порушення контракту (error: правило не береться) або зауваження (warn).
type Finding struct {
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
	Level string `json:"level"` // error | warn
	Text  string `json:"text"`
}

func (f Finding) String() string {
	loc := f.File
	if f.Line > 0 {
		loc += fmt.Sprintf(":%d", f.Line)
	}
	if loc != "" {
		loc += ": "
	}
	return loc + f.Level + ": " + f.Text
}

// Errors — лише помилки.
func Errors(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Level == "error" {
			out = append(out, f)
		}
	}
	return out
}

// PolicyDisarm — дозволені значення meta.disarm правила політики (модуль docscan).
var PolicyDisarm = []string{"macro", "remote_template", "protocol_handler", "dde", "embedded", "rtf_objupdate", "lnk_delete", "quarantine"}

// CriticalCategories — категорії імен критичних правил ORG_<КАТЕГОРІЯ>_….
var CriticalCategories = []string{"BANK", "PERS", "CRED", "KEYS", "TOK", "INFRA", "CLASS", "ORG"}

// detectionModules — модулі, які може імпортувати власне правило виявлення (Windows-файли; docscan — лише політика).
var detectionModules = map[string]bool{"pe": true, "math": true, "hash": true, "dotnet": true, "time": true, "string": true}

var (
	fileNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.yar$`)
	includeRe    = regexp.MustCompile(`(?m)^\s*include\s`)
	critNameRe   = regexp.MustCompile(`^ORG_(` + strings.Join(CriticalCategories, "|") + `)_[A-Z0-9_]+$`)
	identRe      = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	curlyQuoteRe = regexp.MustCompile("[\u2018\u2019\u02bc\u02b9\u0060\u00b4]")
)

// ValidFileName — ім'я файлу власних правил: латиниця, цифри, _ . -, розширення .yar.
func ValidFileName(name string) bool { return fileNameRe.MatchString(name) }

// CheckFile — один файл власних правил виду k.
func CheckFile(k Kind, name string, src []byte) []Finding {
	var out []Finding
	add := func(line int, lvl, f string, a ...any) {
		out = append(out, Finding{File: name, Line: line, Level: lvl, Text: fmt.Sprintf(f, a...)})
	}
	if !ValidFileName(name) {
		add(0, "error", "ім'я файлу %q: латинські літери, цифри, _ . - і розширення .yar", name)
	}
	s := string(src)
	m := yaraparse.Mask(s)
	if includeRe.MatchString(m) {
		add(0, "error", "include не дозволено: файли підключає Hive (file-index.yar / docscan-policy.yar), критичні компілюються кожен окремо")
	}
	f := yaraparse.Parse(s)
	if len(f.Rules) == 0 {
		add(0, "error", "у файлі немає правил")
	}
	switch k {
	case Detection:
		checkDetection(name, f, add)
	case Policy:
		checkPolicy(f, add)
	case Critical:
		checkCriticalSource(s, f, add)
	default:
		add(0, "error", "невідомий вид правил %q", k)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func checkDetection(name string, f yaraparse.File, add func(int, string, string, ...any)) {
	for _, im := range f.Imports {
		switch {
		case im == "docscan":
			add(0, "error", `import "docscan" — лише в правилах політики (вид «політика», meta.severity, ORG_*)`)
		case im == "elf" || im == "macho" || im == "dex":
			add(0, "error", "import %q: не для Windows-станції (DocScan сканує файли Windows)", im)
		case !detectionModules[im]:
			add(0, "error", "import %q: правило виявлення може імпортувати лише %s", im, strings.Join(sortedSet(detectionModules), ", "))
		}
	}
	for _, r := range f.Rules {
		if r.MetaValue("severity") != "" {
			add(r.Line, "error", "правило %s: meta.severity — це правило політики (DS_* / ORG_*), не виявлення; приберіть severity або збережіть як політику", r.Name)
		}
		if strings.HasPrefix(r.Name, "DS_") {
			add(r.Line, "error", "правило %s: префікс DS_ — правила політики DocScan", r.Name)
		}
		if why := vendor.PlatformReason(name, r.Name, r.Strings, yaraparse.Mask(r.Condition)); why != "" {
			add(r.Line, "error", "правило %s: не для Windows-станції (%s)", r.Name, why)
		}
	}
}

func checkPolicy(f yaraparse.File, add func(int, string, string, ...any)) {
	hasDocscan := false
	for _, im := range f.Imports {
		if im == "docscan" {
			hasDocscan = true
		} else {
			add(0, "error", "import %q: правило політики імпортує лише docscan", im)
		}
	}
	if !hasDocscan {
		add(0, "error", `правило політики: потрібен import "docscan" (факти модуля docscan)`)
	}
	disarm := map[string]bool{}
	for _, d := range PolicyDisarm {
		disarm[d] = true
	}
	for _, r := range f.Rules {
		if r.Private {
			add(r.Line, "error", "правило %s: private — політика не бачить private-правил (вони не дають severity)", r.Name)
		}
		if !strings.HasPrefix(r.Name, "ORG_") {
			add(r.Line, "error", "правило %s: власне правило політики — з префіксом ORG_ (DS_ — правила DocScan)", r.Name)
		}
		switch r.MetaValue("severity") {
		case "HIGH", "MEDIUM", "INFO":
		case "":
			add(r.Line, "error", "правило %s: немає meta.severity (HIGH / MEDIUM / INFO) — без неї це правило виявлення", r.Name)
		default:
			add(r.Line, "error", "правило %s: meta.severity %q — лише HIGH, MEDIUM або INFO", r.Name, r.MetaValue("severity"))
		}
		for _, k := range []string{"finding", "text"} {
			if r.MetaValue(k) == "" {
				add(r.Line, "error", "правило %s: немає meta.%s (finding — код знахідки, text — опис для людини)", r.Name, k)
			}
		}
		if d := r.MetaValue("disarm"); d != "" && !disarm[d] {
			add(r.Line, "error", "правило %s: meta.disarm %q — лише %s", r.Name, d, strings.Join(PolicyDisarm, ", "))
		}
	}
}

func checkCriticalSource(src string, f yaraparse.File, add func(int, string, string, ...any)) {
	if len(f.Imports) > 0 {
		add(0, "error", "критичні правила без import: працюють по тексту документа, модулів там немає")
	}
	for _, lf := range checks.LintCritical(src) {
		lvl := lf.Level
		// у контракті це не зауваження, а умова: такі правила не спрацюють або гальмують третій прохід
		for _, hard := range []string{"необмежений квантор", "\\b не працює", "великі літери", "рівно один пробіл", "немає переносів"} {
			if strings.Contains(lf.Text, hard) {
				lvl = "error"
			}
		}
		if strings.Contains(lf.Text, "немає meta") {
			continue // нижче — точніше
		}
		add(lf.Line, lvl, "%s", lf.Text)
	}
	ext := map[string]bool{}
	for _, e := range yaraexec.Externals {
		ext[e] = true
	}
	for _, r := range f.Rules {
		for _, w := range identRe.FindAllString(yaraparse.Mask(r.Condition), -1) {
			if ext[w] {
				add(r.Line, "error", "правило %s: зовнішня змінна %s — у третьому проході зовнішніх змінних немає", r.Name, w)
			}
		}
		cat := r.MetaValue("category")
		if cat == "" && !critNameRe.MatchString(r.Name) {
			add(r.Line, "error", "правило %s: ім'я ORG_<КАТЕГОРІЯ>_… (%s) або meta.category — у записі Wazuh і в черзі стоїть лише назва", r.Name, strings.Join(CriticalCategories, " "))
		}
		if r.MetaValue("description") == "" {
			add(r.Line, "error", "правило %s: немає meta.description", r.Name)
		}
		var miss []string
		for _, k := range []string{"owner", "author", "date"} {
			if r.MetaValue(k) == "" {
				miss = append(miss, k)
			}
		}
		if len(miss) > 0 {
			add(r.Line, "warn", "правило %s: немає meta %s", r.Name, strings.Join(miss, ", "))
		}
		for _, d := range stringDefs(r.Strings) {
			if curlyQuoteRe.MatchString(d.body) {
				add(r.Line, "error", "правило %s, %s: апострофи в нормалізованому тексті — лише ' (U+0027)", r.Name, d.id)
			}
			if d.regex && regexMatchesEmpty(d.body) {
				add(r.Line, "error", "правило %s, %s: вираз збігається з порожнім рядком — спрацює на будь-якому тексті", r.Name, d.id)
			}
		}
	}
}

type stringDef struct {
	id, body string
	regex    bool
}

// stringDefRe — визначення рядка ($x = "..." або /.../), і кілька в одному рядку.
var stringDefRe = regexp.MustCompile(`(?:^|\s)(\$[A-Za-z0-9_]*)\s*=\s*("(?:[^"\\\n]|\\.)*"|/(?:[^/\\\n]|\\.)*/[is]*)`)

func stringDefs(strs string) []stringDef {
	var out []stringDef
	for _, m := range stringDefRe.FindAllStringSubmatch(strs, -1) {
		lit := m[2]
		if lit[0] == '"' {
			out = append(out, stringDef{id: m[1], body: lit[1 : len(lit)-1]})
		} else {
			out = append(out, stringDef{id: m[1], body: lit[1:strings.LastIndex(lit, "/")], regex: true})
		}
	}
	return out
}

// regexMatchesEmpty — вираз може збігтися з порожнім рядком (синтаксис YARA близький до RE2; що Go не розбирає —
// не перевіряється тут, це зробить yarac).
func regexMatchesEmpty(body string) bool {
	re, err := regexp.Compile(`^(?:` + body + `)`)
	if err != nil {
		return false
	}
	return re.MatchString("")
}

// SetInput — увесь набір правил пакета: вендорні (ім'я правила -> файл), правила політики з бази, власні файли.
type SetInput struct {
	Vendor     map[string]string          // правила general/ і maldoc/ (з генератора)
	BasePolicy map[string]string          // правила docscan-policy.yar бази
	Own        map[Kind]map[string][]byte // вид -> ім'я файлу -> текст
	FileIndex  []byte                     // file-index.yar пакета ("" — не перевіряти)
}

// CheckSet — кожен файл власних правил + те, що видно лише на всьому наборі: унікальні імена (виявлення й політика
// компілюються разом через docscan-index.yar; критичні — у своїх namespace, але в записі Wazuh стоїть лише назва),
// межі critical/, шляхи file-index.yar.
func CheckSet(in SetInput) []Finding {
	var out []Finding
	main := map[string]string{} // ім'я правила -> де
	for n, f := range in.Vendor {
		main[n] = f
	}
	for n, f := range in.BasePolicy {
		if g, ok := main[n]; ok {
			out = append(out, Finding{File: f, Level: "error", Text: fmt.Sprintf("правило %s уже є в %s", n, g)})
		}
		main[n] = f
	}
	for _, k := range []Kind{Policy, Detection} {
		for _, name := range sortedFiles(in.Own[k]) {
			src := in.Own[k][name]
			loc := k.Dir() + "/" + name
			out = append(out, prefix(CheckFile(k, name, src), loc)...)
			for _, r := range yaraparse.RuleNames(string(src)) {
				if g, ok := main[r.Name]; ok {
					out = append(out, Finding{File: loc, Line: r.Line, Level: "error",
						Text: fmt.Sprintf("правило %s уже є в %s — імена унікальні в усьому наборі (вендорні + власні), збірка впаде", r.Name, g)})
					continue
				}
				main[r.Name] = loc
			}
		}
	}
	crit := in.Own[Critical]
	if len(crit) > MaxCriticalFiles {
		out = append(out, Finding{File: "critical/", Level: "error", Text: fmt.Sprintf("%d файлів — DocScan бере не більше %d", len(crit), MaxCriticalFiles)})
	}
	size := 0
	critNames := map[string]string{}
	for _, name := range sortedFiles(crit) {
		src := crit[name]
		size += len(src)
		loc := "critical/" + name
		out = append(out, prefix(CheckFile(Critical, name, src), loc)...)
		for _, r := range yaraparse.RuleNames(string(src)) {
			if g, ok := critNames[r.Name]; ok {
				out = append(out, Finding{File: loc, Line: r.Line, Level: "error",
					Text: fmt.Sprintf("правило %s уже є в %s — у записі Wazuh і в черзі стоїть лише назва, імена унікальні в усіх файлах", r.Name, g)})
				continue
			}
			critNames[r.Name] = loc
		}
	}
	if size > MaxCriticalBytes {
		out = append(out, Finding{File: "critical/", Level: "error", Text: fmt.Sprintf("%d байт — DocScan бере не більше %d", size, MaxCriticalBytes)})
	}
	if len(in.FileIndex) > 0 {
		out = append(out, CheckFileIndex(in.FileIndex)...)
	}
	return out
}

var includeLineRe = regexp.MustCompile(`(?m)^\s*include\s+"([^"]*)"`)

// CheckFileIndex — file-index.yar: шляхи відносні, через "/", без "..".
func CheckFileIndex(src []byte) []Finding {
	var out []Finding
	for _, m := range includeLineRe.FindAllStringSubmatch(yaraparseKeepStrings(string(src)), -1) {
		p := m[1]
		bad := ""
		switch {
		case strings.Contains(p, `\`):
			bad = `шлях через "\" — лише "/"`
		case strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':'):
			bad = "абсолютний шлях"
		case path.Clean(p) != p || strings.HasPrefix(p, ".."):
			bad = "шлях не нормалізований або виходить за пакет"
		}
		if bad != "" {
			out = append(out, Finding{File: "file-index.yar", Level: "error", Text: fmt.Sprintf("include %q: %s", p, bad)})
		}
	}
	return out
}

// yaraparseKeepStrings — текст без коментарів (рядки в лапках лишаються: це шляхи include).
func yaraparseKeepStrings(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "//") {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

func prefix(fs []Finding, loc string) []Finding {
	for i := range fs {
		fs[i].File = loc
	}
	return fs
}

func sortedFiles(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
