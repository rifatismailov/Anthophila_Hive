package feeds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Endpoints — адреси джерел; {KEY} — Auth-Key abuse.ch. Тести підставляють свій сервер.
type Endpoints struct {
	MalwareBazaar string // CSV-вивантаження (zip): генерується раз на годину — не частіше
	ThreatFox     string // CSV-вивантаження IOC (zip)
	URLhaus       string // GET (Auth-Key у заголовку): останні payload-и
	CIRCL         string // hashlookup
	YARAForge     string // GitHub API: останній реліз YARA-Forge
}

// DefaultEndpoints — справжні адреси.
var DefaultEndpoints = Endpoints{
	MalwareBazaar: "https://mb-api.abuse.ch/v2/files/exports/{KEY}/full.csv.zip",
	ThreatFox:     "https://threatfox-api.abuse.ch/v2/files/exports/{KEY}/full.csv.zip",
	URLhaus:       "https://urlhaus-api.abuse.ch/v1/payloads/recent/",
	CIRCL:         "https://hashlookup.circl.lu",
	YARAForge:     "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest",
}

// MinInterval — не частіше (ліміти abuse.ch): повне вивантаження MalwareBazaar генерується раз на годину.
var MinInterval = map[string]time.Duration{"malwarebazaar": time.Hour, "threatfox": time.Hour, "urlhaus": 5 * time.Minute}

// MaxDownload — найбільше вивантаження.
const MaxDownload = 4 << 30

// Fetcher — завантаження з abuse.ch. Ключ ніколи не потрапляє в повідомлення про помилки.
type Fetcher struct {
	Client    *http.Client
	Endpoints Endpoints
	AuthKey   string
	UserAgent string
}

func (f *Fetcher) client() *http.Client {
	c := &http.Client{Timeout: 30 * time.Minute}
	if f.Client != nil {
		x := *f.Client
		c = &x
	}
	// Go прибирає Authorization при переході на інший хост, але не наш Auth-Key — прибрати самим
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		if req.URL.Host != via[0].URL.Host {
			req.Header.Del("Auth-Key")
		}
		return nil
	}
	return c
}

// hide — прибрати ключ з тексту помилки (адреса вивантаження містить ключ).
func (f *Fetcher) hide(err error) error {
	if err == nil || f.AuthKey == "" {
		return err
	}
	s := strings.ReplaceAll(err.Error(), f.AuthKey, "<AUTH-KEY>")
	s = strings.ReplaceAll(s, url.PathEscape(f.AuthKey), "<AUTH-KEY>")
	return fmt.Errorf("%s", s)
}

func (f *Fetcher) expand(u string) string {
	return strings.ReplaceAll(u, "{KEY}", url.PathEscape(f.AuthKey))
}

// Retries — спроб завантаження при мережевому збої / 5xx (вивантаження MalwareBazaar — сотні МБ, з'єднання рветься).
var Retries = 3

// RetryWait — пауза між спробами (тести зменшують).
var RetryWait = 20 * time.Second

// errFinal — помилка, яку повтор не виправить (ключ, ліміт, формат).
type errFinal struct{ error }

// Download — джерело src у файл dst (через тимчасовий; старий файл лишається, якщо не вдалося); мережевий збій і 5xx —
// ще спроба (до Retries).
func (f *Fetcher) Download(src, dst string) error {
	var err error
	for i := 0; i < Retries; i++ {
		if i > 0 {
			time.Sleep(RetryWait * time.Duration(i))
		}
		err = f.download(src, dst)
		if err == nil {
			return nil
		}
		if fe, ok := err.(errFinal); ok {
			return fe.error
		}
	}
	return fmt.Errorf("%w (after %d attempts)", err, Retries)
}

func (f *Fetcher) download(src, dst string) error {
	var req *http.Request
	var err error
	switch src {
	case "malwarebazaar", "threatfox":
		u := f.Endpoints.MalwareBazaar
		if src == "threatfox" {
			u = f.Endpoints.ThreatFox
		}
		if strings.Contains(u, "{KEY}") && f.AuthKey == "" {
			return errFinal{fmt.Errorf("%s: no abuse.ch Auth-Key", src)}
		}
		req, err = http.NewRequest("GET", f.expand(u), nil)
	case "urlhaus":
		// GET з Auth-Key у заголовку (POST на цей endpoint — HTTP 405 http_get_expected)
		req, err = http.NewRequest("GET", f.Endpoints.URLhaus, nil)
	default:
		return errFinal{fmt.Errorf("unknown source %q", src)}
	}
	if err != nil {
		return f.hide(err)
	}
	if f.AuthKey != "" {
		req.Header.Set("Auth-Key", f.AuthKey)
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return f.hide(fmt.Errorf("%s: %w", src, err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		var m struct {
			Message string `json:"message"`
		}
		why := "wrong key, or the account's email is not confirmed"
		if json.Unmarshal(b, &m) == nil && m.Message != "" {
			why = "abuse.ch says: " + m.Message // напр. "Email address not confirmed"
		}
		return errFinal{f.hide(fmt.Errorf("%s: HTTP %d - %s (https://auth.abuse.ch/)", src, resp.StatusCode, why))}
	case resp.StatusCode == 429:
		return errFinal{fmt.Errorf("%s: HTTP 429 - abuse.ch rate limit, try later", src)}
	case resp.StatusCode != 200:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		e := f.hide(fmt.Errorf("%s: HTTP %d %s", src, resp.StatusCode, strings.TrimSpace(string(b))))
		if resp.StatusCode < 500 {
			return errFinal{e}
		}
		return e
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".dl-*")
	if err != nil {
		return err
	}
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, MaxDownload+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > MaxDownload {
		err = fmt.Errorf("larger than %d bytes", int64(MaxDownload))
	}
	if err == nil && n == 0 {
		err = fmt.Errorf("empty answer")
	}
	if err != nil {
		os.Remove(tmp.Name())
		return f.hide(fmt.Errorf("%s: %w", src, err))
	}
	return os.Rename(tmp.Name(), dst)
}

// ---------------------------------------------------------------- відомо чисті

// KnownGood — CIRCL hashlookup (NSRL та інші набори відомих файлів): масово — за sha1 / md5, sha256 — по одному.
// Запис з полем KnownMalicious відомо чистим не вважається.
type KnownGood struct {
	Base      string
	Client    *http.Client
	Batch     int // хешів в одному масовому запиті (500)
	MaxSingle int // найбільше поодиноких запитів sha256 за запуск (10000); решта — неперевірені (наступного разу)
	Workers   int // поодиноких запитів одночасно (16)
	UserAgent string
	Progress  func(done, total int) // прогрес (необов'язково)
}

// Verdict — результат перевірки хешу.
type Verdict struct{ Checked, Good bool }

func (k *KnownGood) client() *http.Client {
	if k.Client != nil {
		return k.Client
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

func (k *KnownGood) do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Accept", "application/json")
	if k.UserAgent != "" {
		req.Header.Set("User-Agent", k.UserAgent)
	}
	return k.client().Do(req)
}

// Check — вердикти для зразків (sha256 -> Verdict); помилка мережі — зупинка (неперевірене лишається в списку).
func (k *KnownGood) Check(samples []Sample) (map[string]Verdict, error) {
	out := map[string]Verdict{}
	report := func() {}
	last := time.Now()
	if k.Progress != nil {
		report = func() {
			if time.Since(last) > 10*time.Second {
				last = time.Now()
				k.Progress(len(out), len(samples))
			}
		}
	}
	batch := k.Batch
	if batch <= 0 {
		batch = 500
	}
	for _, kind := range []string{"sha1", "md5"} {
		idx := map[string]string{} // хеш -> sha256
		var hs []string
		for _, s := range samples {
			if _, done := out[s.SHA256]; done {
				continue
			}
			h := s.SHA1
			if kind == "md5" {
				h = s.MD5
			}
			if h != "" {
				idx[h] = s.SHA256
				hs = append(hs, h)
			}
		}
		for i := 0; i < len(hs); i += batch {
			j := i + batch
			if j > len(hs) {
				j = len(hs)
			}
			good, err := k.bulk(kind, hs[i:j])
			if err != nil {
				return out, err
			}
			for _, h := range hs[i:j] {
				rec, found := good[h]
				// «чистий» — лише якщо CIRCL знає саме цей файл: SHA-256 його запису (коли є) = хеш зі стрічки
				// (інакше рядок стрічки з чужим sha1 зробив би «чистим» не той файл)
				out[idx[h]] = Verdict{Checked: true, Good: found && (rec == "" || rec == idx[h])}
			}
			report()
		}
	}
	max := k.MaxSingle
	if max == 0 {
		max = 10000
	}
	// sha256 — лише поодинці (масового запиту CIRCL не має): паралельно, Workers запитів одночасно
	var todo []string
	for _, s := range samples {
		if _, done := out[s.SHA256]; done || len(todo) >= max {
			continue
		}
		todo = append(todo, s.SHA256)
		out[s.SHA256] = Verdict{} // зайняте місце: той самий хеш двічі не ставиться в чергу
	}
	for _, h := range todo {
		delete(out, h)
	}
	workers := k.Workers
	if workers <= 0 {
		workers = 16
	}
	type res struct {
		sha  string
		good bool
		err  error
	}
	jobs := make(chan string)
	results := make(chan res)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				g, err := k.single(h)
				results <- res{h, g, err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, h := range todo {
			jobs <- h
		}
	}()
	go func() { wg.Wait(); close(results) }()
	var firstErr error
	for r := range results {
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		out[r.sha] = Verdict{Checked: true, Good: r.good}
		report()
	}
	if firstErr != nil {
		return out, firstErr
	}
	return out, nil
}

func knownGood(rec map[string]any, field, h string) bool {
	if _, bad := rec["KnownMalicious"]; bad {
		return false
	}
	v, _ := rec[field].(string)
	return strings.EqualFold(v, h)
}

func (k *KnownGood) bulk(kind string, hs []string) (map[string]string, error) {
	body, _ := json.Marshal(map[string][]string{"hashes": hs})
	req, err := http.NewRequest("POST", strings.TrimRight(k.Base, "/")+"/bulk/"+kind, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := k.do(req)
	if err != nil {
		return nil, fmt.Errorf("CIRCL hashlookup: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("CIRCL hashlookup bulk/%s: HTTP %d", kind, resp.StatusCode)
	}
	var recs []map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(&recs); err != nil {
		return nil, fmt.Errorf("CIRCL hashlookup bulk/%s: %w", kind, err)
	}
	field := map[string]string{"sha1": "SHA-1", "md5": "MD5"}[kind]
	good := map[string]string{} // хеш -> SHA-256 запису CIRCL ("" — CIRCL його не дав)
	for _, r := range recs {
		v, _ := r[field].(string)
		v = strings.ToLower(v)
		if v != "" && knownGood(r, field, v) {
			s256, _ := r["SHA-256"].(string)
			good[v] = strings.ToLower(s256)
		}
	}
	return good, nil
}

func (k *KnownGood) single(sha string) (bool, error) {
	req, err := http.NewRequest("GET", strings.TrimRight(k.Base, "/")+"/lookup/sha256/"+sha, nil)
	if err != nil {
		return false, err
	}
	resp, err := k.do(req)
	if err != nil {
		return false, fmt.Errorf("CIRCL hashlookup: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 404:
		return false, nil
	case 200:
		var rec map[string]any
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rec); err != nil {
			return false, fmt.Errorf("CIRCL hashlookup: %w", err)
		}
		return knownGood(rec, "SHA-256", sha), nil
	}
	return false, fmt.Errorf("CIRCL hashlookup lookup/sha256: HTTP %d", resp.StatusCode)
}
