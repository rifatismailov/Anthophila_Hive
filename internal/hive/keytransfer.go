package hive

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/manifest"
	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// Перенесення ключів на інший сервер Hive (hive key export → Ключі → «Імпорт ключів» або hive key import).
// Переносить:
//   - ключі підпису правил і списків — ПК, що вже довіряють старим ключам, приймають релізи нового сервера без змін
//     на ПК;
//   - токени git-цілей;
//   - самі git-цілі (дзеркало, списки, редакції, реліз): у них немає шляхів цього сервера.
//
// Файл зашифровано паролем (secrets.SealWith: scrypt + AES-GCM). У відкритому вигляді ключі не пишуться ніколи. Пароль
// файлу окремий від паролів сховищ обох серверів.
//
// Не переносить: цілі-теки (шляхи цього сервера), користувачів і паролі входу, сертифікат HTTPS (у кожного сервера —
// свій), налаштування автоматики.

// KeyBundle — вміст файлу перенесення (після розшифрування).
type KeyBundle struct {
	V       int                `json:"v"`
	From    string             `json:"from"` // простір-джерело
	At      string             `json:"at"`
	Rules   *BundleKey         `json:"rules,omitempty"`
	Lists   *BundleKey         `json:"lists,omitempty"`
	Tokens  []BundleToken      `json:"tokens,omitempty"`
	Targets []workspace.Target `json:"targets,omitempty"`
}

// BundleKey — ключ підпису: публічна частина, seed (секрет) і попередні публічні ключі.
type BundleKey struct {
	Public   string   `json:"public"`
	Seed     string   `json:"seed"`
	Previous []string `json:"previous,omitempty"`
}

// BundleToken — токен сховища (Name — назва hive:NAME на новому сервері).
type BundleToken struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
	Auto  bool   `json:"auto,omitempty"` // був дозволений розкладу
}

// portableKinds — цілі без шляхів цього сервера (лише git-адреси).
var portableKinds = map[string]bool{"mirror-branch": true, "lists-branch": true, "editions-branch": true, "release": true}

var badName = regexp.MustCompile(`[^a-z0-9._-]+`)

// ksSafe — назва для сховища (^[a-z0-9][a-z0-9._-]{0,63}$).
func ksSafe(s string) string {
	s = strings.Trim(badName.ReplaceAllString(strings.ToLower(s), "-"), "-._")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		s = "token"
	}
	return s
}

// seedPublic — публічний ключ "ed25519:<base64>" із seed (base64, 32 байти).
func seedPublic(seed string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seed))
	if err != nil || len(b) != ed25519.SeedSize {
		return "", fmt.Errorf("the signing key is not an ed25519 seed")
	}
	pub := ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey)
	return "ed25519:" + base64.StdEncoding.EncodeToString(pub), nil
}

func keyID(public string) string {
	pk, err := manifest.ParseKey(public)
	if err != nil {
		return "?"
	}
	return manifest.KeyID(pk)
}

// ExportKeys — зашифрований файл перенесення ключів простору (пароль — pass). Секрети читаються там, де лежать
// (сховище Hive, Keychain, KeePassXC, змінні середовища); для сховища потрібен його пароль (a.Unlock) або дозвіл
// розкладу.
func (a *App) ExportKeys(w *workspace.WS, pass []byte, who string) ([]byte, *KeyBundle, error) {
	if len(pass) < 12 {
		return nil, nil, fmt.Errorf("the file password needs at least 12 characters")
	}
	b := &KeyBundle{V: 1, From: w.Cfg.Name, At: time.Now().UTC().Format(time.RFC3339)}
	key := func(k workspace.Key, kind string) (*BundleKey, error) {
		if k.Public == "" || k.Secret == "" {
			return nil, nil
		}
		v, err := secrets.Get(k.Secret, a.Unlock)
		if err != nil {
			return nil, fmt.Errorf("%s key: %w", kind, err)
		}
		seed := strings.TrimSpace(string(v))
		secrets.Wipe(v)
		if pub, err := seedPublic(seed); err != nil || pub != k.Public {
			return nil, fmt.Errorf("%s key: the secret in %s does not match the public key %s", kind, k.Secret, keyID(k.Public))
		}
		return &BundleKey{Public: k.Public, Seed: seed, Previous: k.Previous}, nil
	}
	var err error
	if b.Rules, err = key(w.Cfg.RulesKey, "rules"); err != nil {
		return nil, nil, err
	}
	if b.Lists, err = key(w.Cfg.ListsKey, "lists"); err != nil {
		return nil, nil, err
	}
	auto := map[string]bool{}
	notes := map[string]string{}
	for _, e := range a.Keys.List() {
		auto[e.Name], notes[e.Name] = e.Auto, e.Note
	}
	seen := map[string]bool{}
	token := func(ref, fallback string) (string, error) {
		if ref == "" {
			return "", nil
		}
		r, err := secrets.Parse(ref)
		if err != nil {
			return "", err
		}
		name := fallback
		if r.Kind == "hive" {
			name = r.Name
		}
		name = ksSafe(name)
		if !seen[name] {
			v, err := secrets.Get(ref, a.Unlock)
			if err != nil {
				return "", fmt.Errorf("token %s: %w", ref, err)
			}
			t := BundleToken{Name: name, Value: string(v)}
			secrets.Wipe(v)
			if r.Kind == "hive" {
				t.Auto, t.Note = auto[r.Name], notes[r.Name]
			} else {
				t.Auto = true // з Keychain / KeePassXC / env — на новому сервері лише сховище; щоденні задачі ним користувались
			}
			b.Tokens = append(b.Tokens, t)
			seen[name] = true
		}
		return "hive:" + name, nil
	}
	for _, t := range w.Cfg.Targets {
		if !portableKinds[t.Kind] {
			continue
		}
		if t.Token, err = token(t.Token, w.Cfg.Name+"-"+t.ID+"-push"); err != nil {
			return nil, nil, err
		}
		if t.PCsToken, err = token(t.PCsToken, w.Cfg.Name+"-"+t.ID+"-read"); err != nil {
			return nil, nil, err
		}
		b.Targets = append(b.Targets, t)
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, nil, err
	}
	out, err := secrets.SealWith(plain, pass)
	secrets.Wipe(plain)
	if err != nil {
		return nil, nil, err
	}
	a.DB.Audit(w.Cfg.Name, who, "keystore", fmt.Sprintf("keys exported for another Hive: %s", b.Summary()))
	seclog.Log(seclog.Event{Event: "keystore.exported", Severity: seclog.High, Outcome: "success", User: who, Workspace: w.Cfg.Name,
		Detail: "signing keys and tokens exported to an encrypted transfer file: " + b.Summary()})
	return out, b.Public(), nil
}

// Public — копія без секретів (для звіту людині).
func (b *KeyBundle) Public() *KeyBundle {
	c := *b
	if b.Rules != nil {
		k := *b.Rules
		k.Seed = ""
		c.Rules = &k
	}
	if b.Lists != nil {
		k := *b.Lists
		k.Seed = ""
		c.Lists = &k
	}
	c.Tokens = nil
	for _, t := range b.Tokens {
		t.Value = ""
		c.Tokens = append(c.Tokens, t)
	}
	return &c
}

// Summary — що у файлі (без секретів).
func (b *KeyBundle) Summary() string {
	var p []string
	if b.Rules != nil {
		p = append(p, "rules key "+keyID(b.Rules.Public))
	}
	if b.Lists != nil {
		p = append(p, "lists key "+keyID(b.Lists.Public))
	}
	var names []string
	for _, t := range b.Tokens {
		names = append(names, "hive:"+t.Name)
	}
	if len(names) > 0 {
		p = append(p, "tokens "+strings.Join(names, ", "))
	}
	var ids []string
	for _, t := range b.Targets {
		ids = append(ids, t.ID)
	}
	if len(ids) > 0 {
		p = append(p, "targets "+strings.Join(ids, ", "))
	}
	if len(p) == 0 {
		return "nothing"
	}
	return strings.Join(p, "; ")
}

// ImportKeys — імпорт файлу перенесення в простір w: ключі підпису стають поточними (ключі, якими підписував цей
// сервер, переходять у попередні — старі релізи лишаються перевірними), токени — у сховище (наявні з тією самою
// назвою не перезаписуються), цілі — якщо цілі з таким id ще немає. Потрібен пароль сховища (a.Unlock).
// Повертає звіт для людини.
func (a *App) ImportKeys(w *workspace.WS, data, filePass []byte, who string) ([]string, error) {
	if a.Unlock == nil {
		return nil, fmt.Errorf("the keystore passphrase is needed")
	}
	plain, err := secrets.OpenWith(data, filePass)
	if err != nil {
		if err == secrets.ErrWrongPassphrase {
			return nil, fmt.Errorf("wrong file password (or the file is damaged)")
		}
		return nil, err
	}
	var b KeyBundle
	err = json.Unmarshal(plain, &b)
	secrets.Wipe(plain)
	if err != nil || b.V != 1 {
		return nil, fmt.Errorf("not a Hive key transfer file")
	}
	pass, err := a.Unlock("hive")
	if err != nil {
		return nil, err
	}
	defer secrets.Wipe(pass)
	if err := a.Keys.Verify(pass); err != nil {
		return nil, err
	}
	have := map[string]secrets.Entry{}
	for _, e := range a.Keys.List() {
		have[e.Name] = e
	}
	var report []string
	setKey := func(bk *BundleKey, cur *workspace.Key, kind string) error {
		if bk == nil {
			return nil
		}
		if pub, err := seedPublic(bk.Seed); err != nil || pub != bk.Public {
			return fmt.Errorf("%s key in the file does not match its public key", kind)
		}
		id := keyID(bk.Public)
		if cur.Public == bk.Public {
			report = append(report, fmt.Sprintf("%s key %s: already the current key", kind, id))
			return nil
		}
		name := ksSafe(w.Cfg.Name + "-" + kind + "-" + id)
		if e, ok := have[name]; !ok {
			if err := a.Keys.Put(name, "ed25519-seed", bk.Public, []byte(bk.Seed), pass, who, false); err != nil {
				return fmt.Errorf("%s key: %w", kind, err)
			}
		} else if e.Public != bk.Public {
			return fmt.Errorf("%s key: hive:%s already holds another key", kind, name)
		}
		// ключ цього сервера дозволений розкладу (щоденний цикл підписує сам) — новий теж
		wasAuto := false
		if r, err := secrets.Parse(cur.Secret); err == nil && r.Kind == "hive" {
			wasAuto = have[r.Name].Auto
		}
		if wasAuto {
			if err := a.Keys.Allow(name, pass); err != nil {
				return fmt.Errorf("%s key: allow for the schedule: %w", kind, err)
			}
		}
		prev := prevKeys(*cur)
		for _, p := range bk.Previous {
			if p != bk.Public && !contains(prev, p) {
				prev = append(prev, p)
			}
		}
		var keep []string
		for _, p := range prev {
			if p != bk.Public {
				keep = append(keep, p)
			}
		}
		old := keyID(cur.Public)
		*cur = workspace.Key{Public: bk.Public, Secret: "hive:" + name, Previous: keep}
		msg := fmt.Sprintf("%s key %s is now current (hive:%s", kind, id, name)
		if wasAuto {
			msg += ", allowed for the schedule"
		}
		msg += ")"
		if old != "?" {
			msg += fmt.Sprintf("; the key of this server %s moved to the previous keys", old)
		}
		report = append(report, msg)
		return nil
	}
	if err := setKey(b.Rules, &w.Cfg.RulesKey, "rules"); err != nil {
		return report, err
	}
	if err := setKey(b.Lists, &w.Cfg.ListsKey, "lists"); err != nil {
		return report, err
	}
	for _, t := range b.Tokens {
		name := ksSafe(t.Name)
		if _, ok := have[name]; ok {
			report = append(report, fmt.Sprintf("token hive:%s: already in the keystore - kept as it is", name))
			continue
		}
		if err := a.Keys.Put(name, "token", "", []byte(t.Value), pass, who, false); err != nil {
			return report, fmt.Errorf("token hive:%s: %w", name, err)
		}
		if t.Note != "" {
			a.Keys.SetNote(name, t.Note)
		}
		msg := fmt.Sprintf("token hive:%s added", name)
		if t.Auto {
			if err := a.Keys.Allow(name, pass); err != nil {
				return report, fmt.Errorf("token hive:%s: allow for the schedule: %w", name, err)
			}
			msg += " (allowed for the schedule)"
		}
		report = append(report, msg)
	}
	for _, t := range b.Targets {
		if _, err := w.Target(t.ID); err == nil {
			report = append(report, fmt.Sprintf("target %s: already exists - kept as it is", t.ID))
			continue
		}
		w.Cfg.Targets = append(w.Cfg.Targets, t)
		msg := fmt.Sprintf("target %s (%s %s) added", t.ID, t.Kind, t.Repo)
		if t.AutoAck != "" {
			msg += "; automatic publication to it stays allowed (" + t.AutoAck + ")"
		}
		report = append(report, msg)
	}
	if err := w.SaveConfig(); err != nil {
		return report, err
	}
	w.Commit("keys imported from "+b.From, who)
	a.DB.Audit(w.Cfg.Name, who, "key", fmt.Sprintf("imported from Hive workspace %s (%s): %s", b.From, b.At, b.Summary()))
	seclog.Log(seclog.Event{Event: "keystore.imported", Severity: seclog.High, Outcome: "success", User: who, Workspace: w.Cfg.Name,
		Detail: "signing keys and tokens imported from " + b.From + ": " + b.Summary()})
	return report, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
