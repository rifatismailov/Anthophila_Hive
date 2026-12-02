// Package feeds — чорний список DocScan зі стрічок відомого ШПЗ: розбір вивантажень abuse.ch (MalwareBazaar,
// ThreatFox, URLhaus), фільтри (тип файлу, вікно, найбільше записів, відомо чисті, винятки організації) і
// збирання списку: записи організації — як є, записи стрічок — заново щоразу.
//
// Пакет не ходить у мережу сам по собі, крім Fetcher / KnownGood (адреси задаються — тести підставляють свій сервер).
package feeds

import (
	"archive/zip"
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Sample — хеш зі стрічки.
type Sample struct {
	SHA256    string
	SHA1, MD5 string    // для масової перевірки «відомо чистих» (CIRCL має bulk лише для sha1 / md5)
	Type      string    // тип файлу (exe, dll, …), нижній регістр; "" — невідомий
	Family    string    // родина / сигнатура
	Ref       string    // ioc_id ThreatFox
	FirstSeen time.Time // UTC
	Source    string    // malwarebazaar | threatfox | urlhaus
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NormSHA256 — нижній регістр, рівно 64 hex; інакше "".
func NormSHA256(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !hex64.MatchString(s) {
		return ""
	}
	return s
}

func normHex(s string, n int) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != n {
		return ""
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return s
}

// OpenCSV — CSV-файл або zip з одним .csv усередині (вивантаження abuse.ch).
func OpenCSV(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 2)
	n, _ := io.ReadFull(f, head)
	if n == 2 && string(head) == "PK" {
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		z, err := zip.NewReader(f, st.Size())
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, x := range z.File {
			if strings.HasSuffix(strings.ToLower(x.Name), ".csv") {
				rc, err := x.Open()
				if err != nil {
					f.Close()
					return nil, err
				}
				return struct {
					io.Reader
					io.Closer
				}{rc, closers{rc, f}}, nil
			}
		}
		f.Close()
		return nil, fmt.Errorf("%s: no .csv inside the zip", path)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

type closers []io.Closer

func (c closers) Close() error {
	var first error
	for _, x := range c {
		if err := x.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// readCSV — CSV abuse.ch: рядки коментарів починаються з '#'; назви колонок — в останньому рядку коментаря, що
// схожий на заголовок (інакше def). fn отримує рядок як колонка -> значення.
func readCSV(r io.Reader, def []string, fn func(map[string]string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	header := def
	line := 0
	for sc.Scan() {
		line++
		t := strings.TrimSpace(sc.Text())
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "#") {
			body := strings.TrimSpace(strings.TrimPrefix(t, "#"))
			if strings.Contains(body, "sha256_hash") || strings.Contains(body, "ioc_value") {
				if h, err := splitCSV(body); err == nil && len(h) > 2 {
					header = h
				}
			}
			continue
		}
		rec, err := splitCSV(t)
		if err != nil {
			continue // зіпсований рядок — пропустити, а не зупиняти всю стрічку
		}
		row := make(map[string]string, len(header))
		for i, h := range header {
			if i < len(rec) {
				row[h] = strings.TrimSpace(rec[i])
			}
		}
		if err := fn(row); err != nil {
			return err
		}
	}
	return sc.Err()
}

func splitCSV(s string) ([]string, error) {
	cr := csv.NewReader(strings.NewReader(s))
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	cr.FieldsPerRecord = -1
	rec, err := cr.Read()
	for i := range rec {
		rec[i] = strings.TrimSpace(rec[i])
	}
	return rec, err
}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, f := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04:05 MST", "2006-01-02T15:04:05Z", "2006-01-02"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func family(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "n/a") || strings.EqualFold(s, "none") || strings.EqualFold(s, "null") {
		return ""
	}
	return s
}

// MalwareBazaarColumns — колонки full.csv / recent.csv.
var MalwareBazaarColumns = []string{"first_seen_utc", "sha256_hash", "md5_hash", "sha1_hash", "reporter", "file_name",
	"file_type_guess", "mime_type", "signature", "clamav", "vtpercent", "imphash", "ssdeep", "tlsh"}

// ParseMalwareBazaar — вивантаження MalwareBazaar (CSV).
func ParseMalwareBazaar(r io.Reader, fn func(Sample) error) error {
	return readCSV(r, MalwareBazaarColumns, func(row map[string]string) error {
		sha := NormSHA256(row["sha256_hash"])
		if sha == "" {
			return nil
		}
		return fn(Sample{SHA256: sha, SHA1: normHex(row["sha1_hash"], 40), MD5: normHex(row["md5_hash"], 32),
			Type: strings.ToLower(strings.TrimSpace(row["file_type_guess"])), Family: family(row["signature"]),
			FirstSeen: parseTime(row["first_seen_utc"]), Source: "malwarebazaar"})
	})
}

// ThreatFoxColumns — колонки вивантаження ThreatFox (full.csv / recent.csv).
var ThreatFoxColumns = []string{"first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type", "fk_malware",
	"malware_alias", "malware_printable", "last_seen_utc", "confidence_level", "is_compromised", "reference", "tags",
	"anonymous", "reporter"}

// ThreatFoxOther — IOC ThreatFox, що не є sha256 (URL, домен, ip:port, md5 …): зберігаються окремо, не публікуються.
type ThreatFoxOther struct {
	FirstSeen                time.Time
	ID, Value, Type, Malware string
}

// ParseThreatFox — вивантаження ThreatFox: sha256_hash — у стрічку; решта — у other (може бути nil).
func ParseThreatFox(r io.Reader, fn func(Sample) error, other func(ThreatFoxOther) error) error {
	return readCSV(r, ThreatFoxColumns, func(row map[string]string) error {
		typ := strings.ToLower(row["ioc_type"])
		fam := family(row["malware_printable"])
		if fam == "" {
			fam = family(row["fk_malware"])
		}
		seen := parseTime(row["first_seen_utc"])
		if typ != "sha256_hash" {
			if other != nil && row["ioc_value"] != "" {
				return other(ThreatFoxOther{FirstSeen: seen, ID: row["ioc_id"], Value: row["ioc_value"], Type: typ, Malware: fam})
			}
			return nil
		}
		sha := NormSHA256(row["ioc_value"])
		if sha == "" {
			return nil
		}
		return fn(Sample{SHA256: sha, Family: fam, Ref: row["ioc_id"], FirstSeen: seen, Source: "threatfox",
			Type: threatFoxPlatform(row["fk_malware"])})
	})
}

// threatFoxPlatform — платформа з назви Malpedia (win.agent_tesla, elf.mirai, apk.hydra, js.…): тип файлу
// ThreatFox не дає. "" — невідомо (береться); "-" — не Windows (не береться).
func threatFoxPlatform(fk string) string {
	p, _, ok := strings.Cut(strings.ToLower(strings.TrimSpace(fk)), ".")
	if !ok {
		return ""
	}
	switch p {
	case "win", "js", "jar", "vbs", "ps1", "pdf", "doc", "xls":
		return ""
	case "elf", "apk", "osx", "ios", "sh", "php", "py":
		return "-"
	}
	return ""
}

// URLhausPayloads — відповідь URLhaus API /v1/payloads/recent/.
type URLhausPayloads struct {
	QueryStatus string `json:"query_status"`
	Payloads    []struct {
		FirstSeen string `json:"firstseen"`
		MD5       string `json:"md5_hash"`
		SHA256    string `json:"sha256_hash"`
		FileType  string `json:"file_type"`
		Signature string `json:"signature"`
	} `json:"payloads"`
}

// ParseURLhaus — payload-и URLhaus (JSON API).
func ParseURLhaus(r io.Reader, fn func(Sample) error) error {
	var p URLhausPayloads
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&p); err != nil {
		return fmt.Errorf("URLhaus: not the payloads JSON: %w", err)
	}
	if p.QueryStatus != "ok" && p.QueryStatus != "no_results" {
		return fmt.Errorf("URLhaus: query_status %q", p.QueryStatus)
	}
	for _, x := range p.Payloads {
		sha := NormSHA256(x.SHA256)
		if sha == "" {
			continue
		}
		if err := fn(Sample{SHA256: sha, MD5: normHex(x.MD5, 32), Type: strings.ToLower(strings.TrimSpace(x.FileType)),
			Family: family(x.Signature), FirstSeen: parseTime(x.FirstSeen), Source: "urlhaus"}); err != nil {
			return err
		}
	}
	return nil
}
