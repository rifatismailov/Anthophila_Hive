package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Стрічки відомого ШПЗ: накопичені хеші (URLhaus / ThreatFox віддають лише останнє — вікно рахується тут),
// кеш перевірки «відомо чистий» і журнал запусків.

func (d *DB) feedSchema() {
	d.Exec(`CREATE TABLE IF NOT EXISTS feed_samples (sha256 TEXT NOT NULL, source TEXT NOT NULL, sha1 TEXT NOT NULL, md5 TEXT NOT NULL,
		type TEXT NOT NULL, family TEXT NOT NULL, ref TEXT NOT NULL, first_seen TEXT NOT NULL, PRIMARY KEY (sha256, source))`)
	d.Exec(`CREATE INDEX IF NOT EXISTS feed_samples_seen ON feed_samples (first_seen)`)
	d.Exec(`CREATE TABLE IF NOT EXISTS feed_known (sha256 TEXT PRIMARY KEY, good INTEGER NOT NULL, checked TEXT NOT NULL)`)
	d.Exec(`CREATE TABLE IF NOT EXISTS feed_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, ws TEXT NOT NULL, started TEXT NOT NULL,
		finished TEXT NOT NULL, by TEXT NOT NULL, trigger TEXT NOT NULL, result TEXT NOT NULL, serial INTEGER NOT NULL, log TEXT NOT NULL)`)
}

// FeedSample — накопичений хеш.
type FeedSample struct {
	SHA256, Source, SHA1, MD5, Type, Family, Ref string
	FirstSeen                                    time.Time
}

// PutFeedSamples — додати / оновити хеші джерела (одна транзакція).
func (d *DB) PutFeedSamples(xs []FeedSample) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO feed_samples VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (sha256, source) DO UPDATE SET
		sha1 = CASE WHEN excluded.sha1 <> '' THEN excluded.sha1 ELSE sha1 END,
		md5 = CASE WHEN excluded.md5 <> '' THEN excluded.md5 ELSE md5 END,
		type = excluded.type, family = excluded.family, ref = excluded.ref,
		first_seen = CASE WHEN excluded.first_seen < first_seen AND excluded.first_seen <> '' THEN excluded.first_seen ELSE first_seen END`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer st.Close()
	for _, x := range xs {
		if _, err := st.Exec(x.SHA256, x.Source, x.SHA1, x.MD5, x.Type, x.Family, x.Ref, x.FirstSeen.UTC().Format(time.RFC3339)); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// PruneFeedSamples — прибрати хеші, вперше побачені раніше since.
func (d *DB) PruneFeedSamples(since time.Time) (int64, error) {
	r, err := d.Exec(`DELETE FROM feed_samples WHERE first_seen < ?`, since.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// FeedSamples — усі хеші, вперше побачені не раніше since (лише ввімкнені джерела).
func (d *DB) FeedSamples(since time.Time, sources []string) ([]FeedSample, error) {
	on := map[string]bool{}
	for _, s := range sources {
		on[s] = true
	}
	rows, err := d.Query(`SELECT sha256, source, sha1, md5, type, family, ref, first_seen FROM feed_samples WHERE first_seen >= ?`,
		since.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedSample
	for rows.Next() {
		var x FeedSample
		var seen string
		if err := rows.Scan(&x.SHA256, &x.Source, &x.SHA1, &x.MD5, &x.Type, &x.Family, &x.Ref, &seen); err != nil {
			return nil, err
		}
		if !on[x.Source] {
			continue
		}
		x.FirstSeen, _ = time.Parse(time.RFC3339, seen)
		out = append(out, x)
	}
	return out, rows.Err()
}

// FeedSampleCounts — скільки хешів кожного джерела накопичено.
func (d *DB) FeedSampleCounts() map[string]int {
	out := map[string]int{}
	rows, err := d.Query(`SELECT source, COUNT(*) FROM feed_samples GROUP BY source`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		var n int
		if rows.Scan(&s, &n) == nil {
			out[s] = n
		}
	}
	return out
}

// KnownVerdicts — кеш перевірки «відомо чистий» для хешів (sha256 -> good).
func (d *DB) KnownVerdicts(shas []string) (map[string]bool, error) {
	out := map[string]bool{}
	const chunk = 500
	for i := 0; i < len(shas); i += chunk {
		j := i + chunk
		if j > len(shas) {
			j = len(shas)
		}
		args := make([]any, 0, j-i)
		q := `SELECT sha256, good FROM feed_known WHERE sha256 IN (`
		for k, s := range shas[i:j] {
			if k > 0 {
				q += ","
			}
			q += "?"
			args = append(args, s)
		}
		rows, err := d.Query(q+")", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var s string
			var g int
			if err := rows.Scan(&s, &g); err != nil {
				rows.Close()
				return nil, err
			}
			out[s] = g == 1
		}
		rows.Close()
	}
	return out, nil
}

// PutKnownVerdicts — запам'ятати вердикти.
func (d *DB) PutKnownVerdicts(v map[string]bool) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for s, g := range v {
		gi := 0
		if g {
			gi = 1
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO feed_known VALUES (?,?,?)`, s, gi, now); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// FeedRun — запуск стрічок (журнал).
type FeedRun struct {
	ID                int64
	WS                string
	Started, Finished time.Time
	By, Trigger       string // trigger: manual | schedule
	Result            string // ok | error: … | blocked: … | dry-run
	Serial            int64
	Log               json.RawMessage // hive.FeedLog
}

// AddFeedRun — записати запуск.
func (d *DB) AddFeedRun(r FeedRun) (int64, error) {
	if len(r.Log) == 0 {
		r.Log = json.RawMessage("{}")
	}
	res, err := d.Exec(`INSERT INTO feed_runs (ws, started, finished, by, trigger, result, serial, log) VALUES (?,?,?,?,?,?,?,?)`,
		r.WS, r.Started.UTC().Format(time.RFC3339), r.Finished.UTC().Format(time.RFC3339), r.By, r.Trigger, r.Result, r.Serial, string(r.Log))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FeedRuns — останні n запусків простору.
func (d *DB) FeedRuns(ws string, n int) ([]FeedRun, error) {
	rows, err := d.Query(`SELECT id, ws, started, finished, by, trigger, result, serial, log FROM feed_runs WHERE ws = ? ORDER BY id DESC LIMIT ?`, ws, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedRun
	for rows.Next() {
		var r FeedRun
		var s, f, l string
		if err := rows.Scan(&r.ID, &r.WS, &s, &f, &r.By, &r.Trigger, &r.Result, &r.Serial, &l); err != nil {
			return nil, err
		}
		r.Started, _ = time.Parse(time.RFC3339, s)
		r.Finished, _ = time.Parse(time.RFC3339, f)
		r.Log = json.RawMessage(l)
		out = append(out, r)
	}
	return out, rows.Err()
}

// FeedRunByID — один запуск.
func (d *DB) FeedRunByID(id int64) (*FeedRun, error) {
	var r FeedRun
	var s, f, l string
	err := d.QueryRow(`SELECT id, ws, started, finished, by, trigger, result, serial, log FROM feed_runs WHERE id = ?`, id).
		Scan(&r.ID, &r.WS, &s, &f, &r.By, &r.Trigger, &r.Result, &r.Serial, &l)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Started, _ = time.Parse(time.RFC3339, s)
	r.Finished, _ = time.Parse(time.RFC3339, f)
	r.Log = json.RawMessage(l)
	return &r, nil
}

// LastScheduledFeedRun — дата (UTC, РРРР-ММ-ДД) останнього запуску за розкладом.
func (d *DB) LastScheduledFeedRun(ws string) string {
	var s string
	d.QueryRow(`SELECT started FROM feed_runs WHERE ws = ? AND trigger = 'schedule' ORDER BY id DESC LIMIT 1`, ws).Scan(&s)
	if len(s) >= 10 {
		return s[:10]
	}
	return ""
}

// AllKnownVerdicts — увесь кеш «відомо чистий» (перенесення простору на інший сервер).
func (d *DB) AllKnownVerdicts() (map[string]bool, error) {
	rows, err := d.Query(`SELECT sha256, good FROM feed_known`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var s string
		var g int
		if err := rows.Scan(&s, &g); err != nil {
			return nil, err
		}
		out[s] = g == 1
	}
	return out, rows.Err()
}
