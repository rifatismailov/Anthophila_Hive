package web

// Мінімальний інтерфейс: Стан (цикл, реліз, що чекає людини), Джерела (звідки правила виявлення),
// Правила (власні правила організації за контрактом DocScan), Винятки, Налаштування.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/forge"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/vendor"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

func (s *Server) opsRoutes() map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		"/cycle/run": s.cycleRun, "/cycle/accept": s.cycleAccept,
		"/sources": s.sourcesPage, "/sources/add": s.sourcesAdd, "/sources/remove": s.sourcesRemove, "/report": s.report,
		"/rules": s.rulesPage, "/rules/check": s.rulesCheck, "/rules/save": s.rulesSave, "/rules/delete": s.rulesDelete,
		"/rules/test/add": s.testAdd, "/rules/test/remove": s.testRemove,
		"/settings/auto": s.settingsAuto, "/target/autoack": s.targetAutoAck,
	}
}

// ---------------------------------------------------------------- Стан

type stateData struct {
	Cycle     *hive.Cycle
	Running   bool
	Auto      workspace.AutoConfig
	Releases  []store.Release
	Pubs      []store.Publication
	Audit     []store.AuditEntry
	Own       map[string]int // власні правила за видом (файлів)
	Sources   int            // джерела правил виявлення
	RulesAuto bool           // ключ правил дозволено розкладу
	ListsAuto bool
	Targets   []workspace.Target
	Warn      []string
}

func (s *Server) keyAuto(ref string) bool {
	name, ok := strings.CutPrefix(ref, "hive:")
	if !ok {
		return ref != "" // keychain / env / KeePassXC — читаються без пароля сховища Hive
	}
	for _, e := range s.app.Keys.List() {
		if e.Name == name {
			return e.Auto
		}
	}
	return false
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.render(w, r, "welcome", "Anthophila_Hive", nil)
		return
	}
	c := ws.Cfg
	d := stateData{Cycle: s.app.LastCycle(c.Name), Auto: c.Auto, Own: map[string]int{}, Targets: c.Targets}
	_, d.Running = s.cycles.Load(c.Name)
	for _, k := range contract.Kinds {
		d.Own[string(k)] = len(ws.OwnFiles(string(k)))
	}
	if cfg, _, err := ws.Vendor(); err == nil && cfg != nil {
		d.Sources = len(cfg.Sources)
	}
	d.RulesAuto, d.ListsAuto = s.keyAuto(c.RulesKey.Secret), s.keyAuto(c.ListsKey.Secret)
	if !s.app.Tools.Configured() {
		d.Warn = append(d.Warn, "немає DocScan yara / yarac: цикл нічого не публікує")
	}
	if c.RulesKey.Public == "" {
		d.Warn = append(d.Warn, "немає ключа підпису правил (Налаштування → Ключі)")
	} else if c.Auto.Enabled && !d.RulesAuto {
		d.Warn = append(d.Warn, "щоденний цикл увімкнено, але ключ правил "+c.RulesKey.Secret+" не дозволено розкладу: цикл зупиниться на підписі (Налаштування → Ключі → «дозволити розкладу»)")
	}
	if c.Auto.Enabled && c.Auto.CleanSet == "" {
		d.Warn = append(d.Warn, "немає чистого набору (Налаштування → Автоматика): цикл щоразу чекатиме людину")
	}
	if len(c.Targets) == 0 {
		d.Warn = append(d.Warn, "немає цілей публікації (Налаштування → Цілі)")
	}
	d.Releases, _ = s.app.DB.Releases(c.Name)
	if len(d.Releases) > 5 {
		d.Releases = d.Releases[:5]
	}
	d.Pubs, _ = s.app.DB.Publications(c.Name)
	if len(d.Pubs) > 8 {
		d.Pubs = d.Pubs[:8]
	}
	d.Audit, _ = s.app.DB.AuditLog(c.Name, 12)
	s.render(w, r, "home", "Стан", d)
}

// cycleRun — цикл зараз. Іде в цьому запиті: пароль сховища з форми (якщо ключ не дозволено розкладу) діє лише тут.
func (s *Server) cycleRun(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if _, busy := s.cycles.LoadOrStore(ws.Cfg.Name, true); busy {
		s.back(w, r, "/", "цикл уже йде")
		return
	}
	c := s.app.RunCycle(ws, who(r))
	s.cycles.Delete(ws.Cfg.Name)
	s.back(w, r, "/", cycleMsg(c))
}

func cycleMsg(c *hive.Cycle) string {
	if c == nil {
		return ""
	}
	m := "цикл: " + c.Outcome
	if c.Reason != "" {
		m += " — " + c.Reason
	}
	return m
}

func (s *Server) cycleAccept(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	v := r.FormValue("v")
	if strings.TrimSpace(r.FormValue("confirm")) != v {
		s.fail(w, r, fmt.Errorf("type the version %s to accept it", v))
		return
	}
	if _, busy := s.cycles.LoadOrStore(ws.Cfg.Name, true); busy {
		s.back(w, r, "/", "цикл уже йде")
		return
	}
	defer s.cycles.Delete(ws.Cfg.Name)
	c, err := s.app.Accept(ws, v, who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/", cycleMsg(c))
}

// ---------------------------------------------------------------- Джерела

type sourcesData struct {
	Sources  []hive.SourceInfo
	Cfg      *vendor.Config
	Base     []string
	Forge    []forge.Release
	ForgePin string
	Report   bool
}

func (s *Server) sourcesPage(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := sourcesData{Base: hive.BaseFiles(ws)}
	d.Cfg, _, _ = ws.Vendor()
	if d.Sources, err = s.app.VendorSources(ws); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, x := range d.Sources {
		if x.Name == "yara-forge" {
			d.ForgePin = strings.TrimPrefix(x.Pin, "release:")
		}
	}
	d.Forge, _ = s.app.ForgeMirror().Releases()
	if len(d.Forge) > 5 {
		d.Forge = d.Forge[:5]
	}
	rep, _ := s.app.VendorReport(ws)
	d.Report = rep != ""
	s.render(w, r, "sources", "Джерела", d)
}

func (s *Server) sourcesAdd(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	src := vendor.Source{Name: strings.TrimSpace(r.FormValue("name")), URL: strings.TrimSpace(r.FormValue("url"))}
	if tag := strings.TrimSpace(r.FormValue("release")); tag != "" {
		src.Pin, src.SHA256 = "release:"+tag, strings.TrimSpace(r.FormValue("sha256"))
	}
	n, err := s.app.AddVendorSource(ws, src, strings.TrimSpace(r.FormValue("out")), strings.Split(r.FormValue("what"), "\n"), r.FormValue("license"), who(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/sources", fmt.Sprintf("джерело %s додано: %d файлів; правила з нього — після наступного циклу", src.Name, n))
}

func (s *Server) sourcesRemove(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	name := r.FormValue("name")
	if strings.TrimSpace(r.FormValue("confirm")) != name {
		s.fail(w, r, fmt.Errorf("type the source name %s to remove it", name))
		return
	}
	if err := s.app.RemoveVendorSource(ws, name, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/sources", "джерело "+name+" прибрано")
}

// report — vendor-report.md: що взято, що відкинуто автоматично і чому, схожі правила на перегляд.
func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rep, _ := s.app.VendorReport(ws) // без генератора — звіту немає
	s.render(w, r, "vendorreport", "Звіт генератора", rep)
}

// ---------------------------------------------------------------- Правила

type rulesData struct {
	Kinds    []contract.Kind
	Files    map[string][]string
	Kind     string
	Name     string
	Text     string
	New      bool
	Check    *hive.RuleCheck
	Saved    bool
	Tests    []workspace.TestCase
	Critical *workspace.CriticalSource
	Keys     []string
	Disarm   []string
	Cats     []string
}

func (s *Server) rulesData(ws *workspace.WS, kind, name string) *rulesData {
	d := &rulesData{Kinds: contract.Kinds, Files: map[string][]string{}, Kind: kind, Name: name,
		Critical: ws.Cfg.CriticalSource, Disarm: contract.PolicyDisarm, Cats: contract.CriticalCategories}
	for _, k := range contract.Kinds {
		d.Files[string(k)] = ws.OwnFiles(string(k))
	}
	tests, _ := ws.Tests()
	for _, t := range tests {
		if t.Scope == "critical" {
			d.Tests = append(d.Tests, t)
		}
	}
	for _, e := range s.app.Keys.List() {
		if e.Kind == "token" {
			d.Keys = append(d.Keys, "hive:"+e.Name)
		}
	}
	return d
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	ws, err := s.wsOf(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := s.rulesData(ws, r.FormValue("kind"), r.FormValue("name"))
	if d.Kind != "" {
		if _, ok := workspace.OwnDirs[d.Kind]; !ok {
			s.fail(w, r, fmt.Errorf("kind %q: detection, policy or critical", d.Kind))
			return
		}
		if d.Name != "" {
			if d.Text, err = s.app.OwnRule(ws, d.Kind, d.Name); err != nil {
				s.fail(w, r, err)
				return
			}
		} else {
			d.New, d.Name, d.Text = true, ruleTemplateName[d.Kind], ruleTemplate(d.Kind)
		}
	}
	s.render(w, r, "rules", "Правила", d)
}

func (s *Server) ruleForm(r *http.Request) (kind, name, text string) {
	return r.FormValue("kind"), strings.TrimSpace(r.FormValue("name")), strings.ReplaceAll(r.FormValue("text"), "\r\n", "\n")
}

func (s *Server) rulesCheck(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	kind, name, text := s.ruleForm(r)
	d := s.rulesData(ws, kind, name)
	d.Text, d.New = text, r.FormValue("new") == "1"
	c, err := s.app.CheckOwnRule(ws, kind, name, text)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Check = c
	s.render(w, r, "rules", "Правила", d)
}

func (s *Server) rulesSave(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	kind, name, text := s.ruleForm(r)
	c, err := s.app.SaveOwnRule(ws, kind, name, text, who(r))
	if err != nil && c == nil {
		s.fail(w, r, err)
		return
	}
	if err != nil || !c.OK() {
		d := s.rulesData(ws, kind, name)
		d.Text, d.Check, d.New = text, c, r.FormValue("new") == "1"
		w.WriteHeader(http.StatusBadRequest)
		s.render(w, r, "rules", "Правила", d)
		return
	}
	s.back(w, r, "/rules", "збережено "+name+": перевірку пройдено; у пакет — наступним циклом", "kind", kind, "name", name)
}

func (s *Server) rulesDelete(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	kind, name := r.FormValue("kind"), r.FormValue("name")
	if strings.TrimSpace(r.FormValue("confirm")) != name {
		s.fail(w, r, fmt.Errorf("type the file name %s to delete it", name))
		return
	}
	if err := s.app.DeleteOwnRule(ws, kind, name, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/rules", "прибрано "+name)
}

func (s *Server) testAdd(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	f, h, err := r.FormFile("file")
	if err != nil {
		s.fail(w, r, fmt.Errorf("choose a document: %v", err))
		return
	}
	defer f.Close()
	if err := s.app.AddTest(ws, r.FormValue("expect"), h.Filename, f, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/rules", "тестовий документ додано", "kind", "critical")
}

func (s *Server) testRemove(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	if err := s.app.RemoveTest(ws, r.FormValue("blob"), who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/rules", "тестовий документ прибрано", "kind", "critical")
}

var ruleTemplateName = map[string]string{"detection": "org-detection.yar", "policy": "org-policy.yar", "critical": "org-critical.yar"}

// ruleTemplate — заготовка за контрактом DocScan.
func ruleTemplate(kind string) string {
	today := time.Now().Format("2006-01-02")
	switch kind {
	case "detection":
		return `// Правило виявлення: без meta.severity (збіг — документ >= MEDIUM, інший файл — HIGH).
// Тег docscan_doc — лише для документів; docscan_info — лише індикатор (не виявлення).
// Зовнішні змінні: лише filename / filepath / extension / filetype / owner. Лише Windows-файли і документи.
rule ORG_Example_Dropper
{
    meta:
        description = "Що саме виявляє правило"
        author = "організація"
        date = "` + today + `"
    strings:
        $s1 = "example-unique-marker-string" ascii wide
    condition:
        uint16(0) == 0x5A4D and $s1
}
`
	case "policy":
		return `import "docscan"

// Правило політики: префікс ORG_, severity HIGH / MEDIUM / INFO, finding, text, disarm з переліку, mitre; не private.
rule ORG_POLICY_MACRO_SHELL
{
    meta:
        severity = "MEDIUM"
        finding  = "ORG_MACRO_SHELL"
        text     = "Макрос запускає команди через WScript.Shell"
        disarm   = "macro"
        mitre    = "T1204.002"
    condition:
        docscan.macro_present == 1 and docscan.vba_code icontains "wscript.shell"
}
`
	case "critical":
		return `// Критична інформація (третій прохід): без import / externals / include.
// Ім'я ORG_<КАТЕГОРІЯ>_… (BANK PERS CRED KEYS TOK INFRA CLASS ORG) або meta.category.
// Текст нормалізовано: малі літери, один пробіл, апостроф '. Кирилиця — 2 байти на літеру; без кирилиці в [...];
// \b з кирилицею не працює; квантифікатори обмежені ({1,40}, не + чи *); регулярний вираз не збігається з порожнім.
rule ORG_CLASS_EXAMPLE
{
    meta:
        description = "Гриф обмеженого доступу в тексті документа"
        category = "class"
        owner = "служба безпеки"
        author = "організація"
        date = "` + today + `"
    strings:
        $a = "для службового користування"
    condition:
        $a
}
`
	}
	return ""
}

// ---------------------------------------------------------------- Налаштування: автоматика

func (s *Server) settingsAuto(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	n, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("max_rule_change")))
	c := workspace.AutoConfig{Enabled: r.FormValue("enabled") == "on", Schedule: strings.TrimSpace(r.FormValue("schedule")),
		CleanSet: strings.TrimSpace(r.FormValue("clean_set")), CleanRepo: strings.TrimSpace(r.FormValue("clean_set_repo")),
		CleanToken: strings.TrimSpace(r.FormValue("clean_set_token")), MaxRuleChange: n}
	if err := s.app.SetAuto(ws, c, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/settings", "автоматику збережено")
}

func (s *Server) targetAutoAck(w http.ResponseWriter, r *http.Request) {
	ws := s.postWS(w, r)
	if ws == nil {
		return
	}
	id, on := r.FormValue("id"), r.FormValue("on") == "1"
	if on && strings.TrimSpace(r.FormValue("confirm")) != id {
		s.fail(w, r, fmt.Errorf("type the target id %s: the daily cycle will publish organisation data to this PUBLIC target without asking", id))
		return
	}
	if err := s.app.SetAutoAck(ws, id, on, who(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.back(w, r, "/settings", map[bool]string{true: "ціль " + id + ": цикл публікує без людини", false: "ціль " + id + ": публікує людина"}[on])
}
