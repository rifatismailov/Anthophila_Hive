package workspace

import "fmt"

// Edition — редакція пакета: який склад отримують ПК, що читають теку цієї редакції. Усі редакції релізу vX.Y.Z
// збираються з того самого коміту простору; кожна — окремий підписаний пакет (свій маніфест і .sig) зі своїм
// складом, і / або підписані списки. У цілі editions-* кожна редакція — тека <id>/ (rules.mirror.url = lists.url
// = <адреса цілі>/<id>).
type Edition struct {
	ID          string `yaml:"id"`
	Title       string `yaml:"title"`
	Description string `yaml:"description,omitempty"`
	Rules       bool   `yaml:"rules"`    // пакет правил (правила виявлення джерел завжди, якщо Rules)
	Critical    bool   `yaml:"critical"` // правила критичної інформації (critical/)
	White       bool   `yaml:"white"`    // винятки (whitelist.json)
	// Black — застаріле (чорного списку в DocScan більше немає): читається зі старих hive.yaml і ігнорується.
	Black bool `yaml:"black,omitempty"`
	// NoPolicy — без docscan-policy.yar (лише вендорні правила; docscan-index.yar підключає тільки file-index.yar)
	NoPolicy bool `yaml:"no_policy,omitempty"`
}

// Sensitive — що в редакції є даними організації (для публічної цілі — лише з явним підтвердженням).
func (e Edition) Sensitive() []string {
	var out []string
	if e.Rules && e.Critical {
		out = append(out, "правила критичної інформації (що саме шукає DLP)")
	}
	if e.White {
		out = append(out, "винятки (що ПК не перевіряють)")
	}
	return out
}

// Variant — склад пакета правил: редакції з тим самим складом мають той самий пакет (збирається один раз).
func (e Edition) Variant() string {
	if !e.Rules {
		return ""
	}
	v := "rules"
	if e.NoPolicy {
		v += "-policy"
	}
	if e.Critical {
		v += "+critical"
	}
	return v
}

// Contents — склад одним рядком (для людей).
func (e Edition) Contents() string {
	s := ""
	add := func(x string) {
		if s != "" {
			s += ", "
		}
		s += x
	}
	if e.Rules {
		if !e.NoPolicy {
			add("policy DocScan")
		}
		add("правила виявлення джерел")
		if e.Critical {
			add("критичні правила")
		}
	}
	if e.White {
		add("винятки")
	}
	if s == "" {
		return "порожньо"
	}
	return s
}

// DefaultEditions — набір за замовчуванням (змінюється на сторінці «Редакції»). Id — частина адреси для ПК
// (rules.mirror.url = <ціль>/<id>). Винятки — лише в редакції без правил (lists.url на ПК — окремий канал).
func DefaultEditions() []Edition {
	return []Edition{
		{ID: "full", Title: "Повна", Rules: true, Critical: true,
			Description: "Правила виявлення джерел і правила критичної інформації. Основа правил DocScan за замовчуванням."},
		{ID: "nocrit", Title: "Без критичних правил", Rules: true,
			Description: "Правила виявлення ШПЗ з джерел, без пошуку критичної інформації в документах."},
		{ID: "vendor", Title: "Лише правила джерел", Rules: true, NoPolicy: true,
			Description: "Тільки вендорні правила виявлення з відкритих джерел (signature-base, YARA-Forge тощо) з рішеннями організації: без policy DocScan (docscan-policy.yar); точка входу — file-index.yar (docscan-index.yar лише підключає його)."},
		{ID: "lists", Title: "Винятки", White: true,
			Description: "Винятки організації (whitelist.json, лише sha256) — для lists.url на ПК."},
	}
}

// legacyEditions — id редакцій старого набору за замовчуванням, які збігаються за складом з нинішніми: цілі, що їх
// називають, публікують замість них ці (ПК треба перевести на нову адресу).
var legacyEditions = map[string]string{"full-black": "full", "nocrit-black": "nocrit"}

// normalizeEditions — старий hive.yaml: винятки в редакції з правилами не публікуються (лише в редакції без правил),
// редакція з тим самим складом, що й попередня, — не публікується; цілі, що називають прибрану редакцію, беруть ту,
// що лишилась. Що змінено — у попередженнях.
func (c *Config) normalizeEditions() (warnings []string) {
	alias := map[string]string{}
	for k, v := range legacyEditions {
		alias[k] = v
	}
	if len(c.Editions) > 0 {
		var eds []Edition
		seen := map[string]string{} // склад -> id
		for _, e := range c.Editions {
			if e.Rules && e.White {
				e.White = false
				warnings = append(warnings, fmt.Sprintf("редакція %s: винятки тепер лише в редакції без правил (lists.url) — у пакет правил не йдуть", e.ID))
			}
			if !e.Rules && !e.White {
				warnings = append(warnings, fmt.Sprintf("редакція %s: нічого публікувати — прибрано", e.ID))
				continue
			}
			k := fmt.Sprintf("%s|%v", e.Variant(), e.White)
			if id, ok := seen[k]; ok {
				alias[e.ID] = id
				warnings = append(warnings, fmt.Sprintf("редакція %s: той самий склад, що й %s — не публікується (ПК, що її читають, переведіть на %s)", e.ID, id, id))
				continue
			}
			seen[k] = e.ID
			eds = append(eds, e)
		}
		c.Editions = eds
	}
	have := map[string]bool{}
	for _, e := range c.EditionList() {
		have[e.ID] = true
	}
	for i := range c.Targets {
		t := &c.Targets[i]
		if len(t.Editions) == 0 {
			continue
		}
		var ids []string
		in := map[string]bool{}
		for _, id := range t.Editions {
			n := id
			if !have[n] && have[alias[n]] {
				n = alias[n]
				warnings = append(warnings, fmt.Sprintf("ціль %s: редакції %s більше немає — публікується %s", t.ID, id, n))
			}
			if !have[n] {
				warnings = append(warnings, fmt.Sprintf("ціль %s: редакції %s більше немає — не публікується", t.ID, id))
				continue
			}
			if !in[n] {
				in[n] = true
				ids = append(ids, n)
			}
		}
		if len(ids) == 0 { // порожньо = «усі редакції»: так не можна — ціль лишається без редакцій до правки
			ids = []string{"-"}
			warnings = append(warnings, fmt.Sprintf("ціль %s: жодної з її редакцій більше немає — оберіть редакції на сторінці «Редакції»", t.ID))
		}
		t.Editions = ids
	}
	return warnings
}

// EditionList — редакції простору (налаштовані або за замовчуванням).
func (c Config) EditionList() []Edition {
	if len(c.Editions) > 0 {
		return c.Editions
	}
	return DefaultEditions()
}

// Edition — редакція за id.
func (c Config) Edition(id string) (*Edition, error) {
	for _, e := range c.EditionList() {
		if e.ID == id {
			return &e, nil
		}
	}
	return nil, fmt.Errorf("no edition %q in workspace %s", id, c.Name)
}

// CheckEditions — перевірка набору редакцій.
func CheckEditions(es []Edition) error {
	seen := map[string]bool{}
	for _, e := range es {
		if !ValidID(e.ID) {
			return fmt.Errorf("edition id %q: lowercase latin letters, digits, . _ -", e.ID)
		}
		if seen[e.ID] {
			return fmt.Errorf("edition %s twice", e.ID)
		}
		seen[e.ID] = true
		if e.Title == "" {
			return fmt.Errorf("edition %s: a title is needed", e.ID)
		}
		if !e.Rules && !e.White {
			return fmt.Errorf("edition %s: neither rules nor exceptions", e.ID)
		}
		if !e.Rules && (e.Critical || e.NoPolicy) {
			return fmt.Errorf("edition %s: critical rules / no_policy need the rules package", e.ID)
		}
		if e.Rules && e.White {
			return fmt.Errorf("edition %s: exceptions go only into an edition without rules (PCs take them from lists.url)", e.ID)
		}
	}
	return nil
}

// TargetEditions — редакції, які публікуються в ціль.
func (c Config) TargetEditions(t Target) ([]Edition, error) {
	all := c.EditionList()
	if len(t.Editions) == 0 {
		return all, nil
	}
	var out []Edition
	for _, id := range t.Editions {
		if id == "-" { // старий hive.yaml: жодної з редакцій цілі більше немає (normalizeEditions)
			continue
		}
		e, err := c.Edition(id)
		if err != nil {
			return nil, fmt.Errorf("target %s: %w", t.ID, err)
		}
		out = append(out, *e)
	}
	return out, nil
}
