package services

import (
	"fmt"
	"io"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/contract"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

type rulesSvc struct{ *core }

// view — файли за видами, тести критичних, репозиторій критичних, токени сховища.
func (s rulesSvc) view(w *workspace.WS, kind, name string) *dto.RulesView {
	d := &dto.RulesView{Kinds: contract.Kinds, Files: map[string][]string{}, Kind: kind, Name: name,
		Critical: dto.ToCriticalSourceView(w.Cfg.CriticalSource), Disarm: contract.PolicyDisarm, Cats: contract.CriticalCategories,
		Keys: s.tokens()}
	for _, k := range contract.Kinds {
		d.Files[string(k)] = w.OwnFiles(string(k))
	}
	tests, _ := w.Tests()
	for _, t := range tests {
		if t.Scope == "critical" {
			d.Tests = append(d.Tests, dto.ToTestView(t))
		}
	}
	return d
}

func (s rulesSvc) Page(ws string, q dto.RulesQuery) (*dto.RulesView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	d := s.view(w, q.Kind, q.Name)
	if d.Kind == "" {
		return d, nil
	}
	if _, ok := workspace.OwnDirs[d.Kind]; !ok {
		return nil, fmt.Errorf("kind %q: detection, policy or critical", d.Kind)
	}
	if d.Name != "" {
		if d.Text, err = s.a.OwnRule(w, d.Kind, d.Name); err != nil {
			return nil, err
		}
		return d, nil
	}
	d.New = true
	d.Name, d.Text = RuleTemplate(d.Kind)
	return d, nil
}

func (s rulesSvc) Check(ws string, req dto.RuleRequest) (*dto.RulesView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	d := s.view(w, req.Kind, req.Name)
	d.Text, d.New = req.Text, req.New
	if d.Check, err = s.a.CheckOwnRule(w, req.Kind, req.Name, req.Text); err != nil {
		return nil, err
	}
	return d, nil
}

func (s rulesSvc) Save(ws string, req dto.RuleRequest, who string) (*dto.RulesView, bool, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, false, err
	}
	c, err := s.a.SaveOwnRule(w, req.Kind, req.Name, req.Text, who)
	if err != nil && c == nil {
		return nil, false, err
	}
	if err != nil || !c.OK() {
		d := s.view(w, req.Kind, req.Name)
		d.Text, d.Check, d.New = req.Text, c, req.New
		return d, false, nil
	}
	return nil, true, nil
}

func (s rulesSvc) Delete(ws string, req dto.RuleDeleteRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.DeleteOwnRule(w, req.Kind, req.Name, who)
}

func (s rulesSvc) AddTest(ws string, req dto.TestAddRequest, doc io.Reader, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.AddTest(w, req.Expect, req.FileName, doc, who)
}

func (s rulesSvc) RemoveTest(ws, blob, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.RemoveTest(w, blob, who)
}

func (s rulesSvc) SetCriticalSource(ws string, req dto.CriticalSourceRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	return s.a.SetCriticalSource(w, req.ToModel(), who)
}

func (s rulesSvc) SyncCritical(ws, who string) (bool, int, int, error) {
	w, err := s.ws(ws)
	if err != nil {
		return false, 0, 0, err
	}
	return s.a.SyncCritical(w, who)
}

func (s rulesSvc) ImportCritical(ws string, req dto.ImportCriticalRequest, who string) (int, int, error) {
	w, err := s.ws(ws)
	if err != nil {
		return 0, 0, err
	}
	return s.a.ImportCritical(w, req.Repo, who)
}

// ruleTemplateName — файл нового правила за видом.
var ruleTemplateName = map[string]string{"detection": "org-detection.yar", "policy": "org-policy.yar", "critical": "org-critical.yar"}

// RuleTemplate — назва файлу і заготовка правила за контрактом DocScan ("" — невідомий вид).
func RuleTemplate(kind string) (name, text string) {
	today := time.Now().Format("2006-01-02")
	switch kind {
	case "detection":
		text = `// Правило виявлення: без meta.severity (збіг — документ >= MEDIUM, інший файл — HIGH).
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
		text = `import "docscan"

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
		text = `// Критична інформація (третій прохід): без import / externals / include.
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
	return ruleTemplateName[kind], text
}
