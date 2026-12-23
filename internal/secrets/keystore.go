package secrets

// Сховище ключів Hive на сервері (PLAN.md, розділ 11): ключ підпису правил, ключ списків, токени — у теці даних,
// кожен зашифрований паролем сховища (scrypt → AES-256-GCM). Пароль знає людина (публікатор / адміністратор) і
// вводить його у веб на час однієї дії; відкритим секрет на диску не лежить ніколи, у пам'яті — лише на час дії.
// Посилання на секрет у налаштуваннях простору: hive:<назва>.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

// Keystore — тека з зашифрованими секретами.
type Keystore struct{ Dir string }

type sealed struct {
	V       int    `json:"v"`
	KDF     string `json:"kdf"`
	N       int    `json:"n"`
	R       int    `json:"r"`
	P       int    `json:"p"`
	Salt    string `json:"salt"`
	Nonce   string `json:"nonce"`
	Data    string `json:"data"`
	Kind    string `json:"kind,omitempty"`   // ed25519-seed | token
	Public  string `json:"public,omitempty"` // для ключів — публічна частина (не секрет)
	Created string `json:"created,omitempty"`
	By      string `json:"by,omitempty"`
	Note    string `json:"note,omitempty"` // для чого (для людей)
}

// Entry — секрет у сховищі (без значення).
type Entry struct {
	Name, Kind, Public, Created, By, Note string
	Auto                                  bool // дозволено розкладу (без пароля сховища)
}

const (
	scryptN = 1 << 16
	scryptR = 8
	scryptP = 1
	check   = ".passphrase-check" // перевірка пароля сховища: відоме значення, зашифроване ним
)

var ksName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ErrWrongPassphrase — неправильний пароль сховища.
var ErrWrongPassphrase = errors.New("wrong keystore passphrase")

func seal(plain, pass []byte) (*sealed, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	key, err := scrypt.Key(pass, salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return nil, err
	}
	defer Wipe(key)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	e := base64.StdEncoding
	return &sealed{V: 1, KDF: "scrypt", N: scryptN, R: scryptR, P: scryptP, Salt: e.EncodeToString(salt), Nonce: e.EncodeToString(nonce),
		Data: e.EncodeToString(gcm.Seal(nil, nonce, plain, nil))}, nil
}

func (s *sealed) open(pass []byte) ([]byte, error) {
	e := base64.StdEncoding
	salt, err1 := e.DecodeString(s.Salt)
	nonce, err2 := e.DecodeString(s.Nonce)
	data, err3 := e.DecodeString(s.Data)
	if err1 != nil || err2 != nil || err3 != nil || s.KDF != "scrypt" {
		return nil, fmt.Errorf("keystore entry is damaged")
	}
	key, err := scrypt.Key(pass, salt, s.N, s.R, s.P, 32)
	if err != nil {
		return nil, err
	}
	defer Wipe(key)
	blk, _ := aes.NewCipher(key)
	gcm, err := cipher.NewGCM(blk)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("keystore entry is damaged")
	}
	out, err := gcm.Open(nil, nonce, data, nil)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return out, nil
}

func (k Keystore) path(name string) string { return filepath.Join(k.Dir, name+".json") }

func (k Keystore) read(name string) (*sealed, error) {
	b, err := os.ReadFile(k.path(name))
	if err != nil {
		return nil, fmt.Errorf("no secret hive:%s", name)
	}
	var s sealed
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("hive:%s is damaged", name)
	}
	return &s, nil
}

func (k Keystore) write(name string, s *sealed) error {
	if err := os.MkdirAll(k.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := k.path(name) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.path(name))
}

// Initialized — пароль сховища вже задано.
func (k Keystore) Initialized() bool {
	_, err := os.Stat(k.path(check))
	return err == nil
}

// Init — задати пароль сховища (один раз).
func (k Keystore) Init(pass []byte) error {
	if k.Initialized() {
		return fmt.Errorf("the keystore already has a passphrase")
	}
	if len([]rune(string(pass))) < 16 {
		return fmt.Errorf("the keystore passphrase needs at least 16 characters")
	}
	s, err := seal([]byte("anthophila-hive-keystore"), pass)
	if err != nil {
		return err
	}
	return k.write(check, s)
}

// Verify — пароль сховища правильний.
func (k Keystore) Verify(pass []byte) error {
	s, err := k.read(check)
	if err != nil {
		return fmt.Errorf("the keystore has no passphrase yet (admin: set it first)")
	}
	v, err := s.open(pass)
	if err != nil {
		return err
	}
	Wipe(v)
	return nil
}

// Put — зашифрувати й записати секрет (перезапис наявного — лише з replace).
func (k Keystore) Put(name, kind, public string, value, pass []byte, by string, replace bool) error {
	if !ksName.MatchString(name) || name == check {
		return fmt.Errorf("secret name %q: a-z 0-9 . _ -", name)
	}
	if err := k.Verify(pass); err != nil {
		return err
	}
	if _, err := os.Stat(k.path(name)); err == nil && !replace {
		return fmt.Errorf("hive:%s already exists", name)
	}
	s, err := seal(value, pass)
	if err != nil {
		return err
	}
	s.Kind, s.Public, s.Created, s.By = kind, public, time.Now().UTC().Format(time.RFC3339), by
	if err := k.write(name, s); err != nil {
		return err
	}
	if k.autoExists(name) { // уже дозволений розкладу — оновити й копію
		return k.sealAuto(name, value)
	}
	return nil
}

// SetNote — «для чого» (для людей).
func (k Keystore) SetNote(name, note string) error {
	s, err := k.read(name)
	if err != nil {
		return err
	}
	s.Note = strings.TrimSpace(note)
	return k.write(name, s)
}

// Open — розшифрований секрет (викликач затирає Wipe).
func (k Keystore) Open(name string, pass []byte) ([]byte, error) {
	s, err := k.read(name)
	if err != nil {
		return nil, err
	}
	return s.open(pass)
}

// List — секрети (без значень).
func (k Keystore) List() []Entry {
	ps, _ := filepath.Glob(filepath.Join(k.Dir, "*.json"))
	var out []Entry
	for _, p := range ps {
		n := filepath.Base(p)
		n = n[:len(n)-len(".json")]
		if n == check {
			continue
		}
		if s, err := k.read(n); err == nil {
			out = append(out, Entry{Name: n, Kind: s.Kind, Public: s.Public, Created: s.Created, By: s.By, Note: s.Note, Auto: k.autoExists(n)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Delete — прибрати секрет.
func (k Keystore) Delete(name string) error {
	if !ksName.MatchString(name) || name == check {
		return fmt.Errorf("secret name %q", name)
	}
	os.Remove(k.autoPath(name))
	return os.Remove(k.path(name))
}

// Rekey — новий пароль сховища: кожен секрет розшифровується старим і шифрується новим.
func (k Keystore) Rekey(old, nw []byte) error {
	if err := k.Verify(old); err != nil {
		return err
	}
	if len([]rune(string(nw))) < 16 {
		return fmt.Errorf("the keystore passphrase needs at least 16 characters")
	}
	names := []string{check}
	for _, e := range k.List() {
		names = append(names, e.Name)
	}
	resealed := map[string]*sealed{}
	for _, n := range names {
		s, err := k.read(n)
		if err != nil {
			return err
		}
		v, err := s.open(old)
		if err != nil {
			return fmt.Errorf("hive:%s: %w", n, err)
		}
		ns, err := seal(v, nw)
		Wipe(v)
		if err != nil {
			return err
		}
		ns.Kind, ns.Public, ns.Created, ns.By, ns.Note = s.Kind, s.Public, s.Created, s.By, s.Note
		resealed[n] = ns
	}
	// спершу всі нові копії поруч (*.new), потім заміна: збій посередині не лишає сховище з двома паролями
	for n, s := range resealed {
		b, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(k.path(n)+".new", b, 0o600); err != nil {
			for m := range resealed {
				os.Remove(k.path(m) + ".new")
			}
			return err
		}
	}
	for n := range resealed {
		if err := os.Rename(k.path(n)+".new", k.path(n)); err != nil {
			return err
		}
	}
	return nil
}

// hiveStore — сховище, з якого Get бере посилання hive:<назва> (задає застосунок).
var hiveStore *Keystore

// UseKeystore — посилання hive:<назва> розв'язувати з k.
func UseKeystore(k *Keystore) { hiveStore = k }

// ---------------------------------------------------------------- дозвіл розкладу

// Секрет, «дозволений розкладу», має другу копію (<назва>.auto), зашифровану ключем сервера (keys/.server-key,
// 0600) — щоб щоденні задачі (стрічки) працювали й після перезапуску Hive без пароля сховища. Захист такої копії —
// права доступу до теки даних (як у змінної середовища контейнера); дозволяє адміністратор паролем сховища, і лише
// для потрібних секретів.

const serverKey = ".server-key"

func (k Keystore) autoPath(name string) string { return filepath.Join(k.Dir, name+".auto") }

func (k Keystore) autoExists(name string) bool {
	_, err := os.Stat(k.autoPath(name))
	return err == nil
}

func (k Keystore) serverKey() ([]byte, error) {
	// ключ сервера поза томом даних (Docker secret): тоді копії .auto на томі без нього не відкрити
	if p := os.Getenv("HIVE_SERVER_KEY_FILE"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("server key %s: %w", p, err)
		}
		b = []byte(strings.TrimSpace(string(b)))
		if len(b) < 32 {
			return nil, fmt.Errorf("server key %s: at least 32 bytes (e.g. openssl rand -hex 32)", p)
		}
		h := sha256.Sum256(b)
		return h[:], nil
	}
	p := filepath.Join(k.Dir, serverKey)
	b, err := os.ReadFile(p)
	if err == nil && len(b) == 32 {
		return b, nil
	}
	if err == nil {
		return nil, fmt.Errorf("server key %s is damaged (%d bytes) - delete it and allow the schedule secrets again", p, len(b))
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(k.Dir, 0o700); err != nil {
		return nil, err
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return k.serverKey()
		}
		return nil, err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return b, err
}

func (k Keystore) sealAuto(name string, value []byte) error {
	key, err := k.serverKey()
	if err != nil {
		return err
	}
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	data := append(nonce, gcm.Seal(nil, nonce, value, []byte(name))...)
	tmp := k.autoPath(name) + ".tmp"
	if err := os.WriteFile(tmp, []byte(base64.StdEncoding.EncodeToString(data)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.autoPath(name))
}

// Allow — дозволити розкладу секрет hive:<name> (підтвердження — пароль сховища).
func (k Keystore) Allow(name string, pass []byte) error {
	v, err := k.Open(name, pass)
	if err != nil {
		return err
	}
	defer Wipe(v)
	return k.sealAuto(name, v)
}

// Deny — більше не дозволяти розкладу.
func (k Keystore) Deny(name string) error {
	if !ksName.MatchString(name) {
		return fmt.Errorf("secret name %q", name)
	}
	err := os.Remove(k.autoPath(name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// OpenAuto — секрет, дозволений розкладу (false — не дозволено).
func (k Keystore) OpenAuto(name string) ([]byte, bool, error) {
	if !ksName.MatchString(name) || !k.autoExists(name) {
		return nil, false, nil
	}
	b, err := os.ReadFile(k.autoPath(name))
	if err != nil {
		return nil, false, err
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	key, kerr := k.serverKey()
	if err != nil || kerr != nil {
		return nil, false, fmt.Errorf("hive:%s: the scheduled copy is damaged", name)
	}
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	if len(data) < gcm.NonceSize() {
		return nil, false, fmt.Errorf("hive:%s: the scheduled copy is damaged", name)
	}
	v, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], []byte(name))
	if err != nil {
		return nil, false, fmt.Errorf("hive:%s: the scheduled copy does not open (server key changed?) - allow it again", name)
	}
	return v, true, nil
}

// ---------------------------------------------------------------- перенесення між серверами

// SealWith — значення, зашифроване паролем (scrypt + AES-GCM, як записи сховища), у вигляді JSON: файл перенесення
// ключів на інший сервер Hive. Пароль файлу — окремий від паролів сховищ обох серверів.
func SealWith(plain, pass []byte) ([]byte, error) {
	s, err := seal(plain, pass)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(s, "", "  ")
}

// OpenWith — розшифрувати SealWith (ErrWrongPassphrase — неправильний пароль або пошкоджений файл).
func OpenWith(data, pass []byte) ([]byte, error) {
	var s sealed
	if err := json.Unmarshal(data, &s); err != nil || s.V != 1 {
		return nil, fmt.Errorf("not a Hive key transfer file")
	}
	return s.open(pass)
}
