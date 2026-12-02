package feeds

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
)

// Options — фільтри збирання.
type Options struct {
	Types      []string          // типи файлів, що беруться (порожній тип — невідомий — береться)
	Since      time.Time         // зразки, вперше побачені не раніше (нуль — усі)
	Max        int               // найбільше записів стрічок
	MaxBytes   int64             // найбільший розмір файлу списку (lists.Limit)
	Exceptions map[string]string // sha256 -> причина: винятки організації (хибні тривоги)
	KnownGood  map[string]bool   // sha256 -> відомо чистий (CIRCL hashlookup / NSRL); є ключ — перевірено
	// RequireChecked — хеші, яких ще не перевірили на «відомо чистий», не беруться (наступні запуски перевірять)
	RequireChecked bool
	Description    string // опис списку, якщо в списку організації його немає
}

// Stats — що взято і що викинуто (журнал запуску).
type Stats struct {
	Own     int            // записів організації (як є)
	Taken   map[string]int // джерело -> записів у списку
	Dropped map[string]int // причина -> скільки: type, age, known_good, exception, own, white, max, size, duplicate
	Bytes   int            // розмір без serial (оцінка)
}

// Total — записів стрічок.
func (s Stats) Total() int {
	n := 0
	for _, v := range s.Taken {
		n += v
	}
	return n
}

// sourceRank — чий опис береться, коли хеш є в кількох джерелах (у MalwareBazaar — тип і родина).
var sourceRank = map[string]int{"malwarebazaar": 0, "urlhaus": 1, "threatfox": 2}

// SourceName — назва джерела в коментарі.
var SourceName = map[string]string{"malwarebazaar": "MalwareBazaar", "threatfox": "ThreatFox", "urlhaus": "URLhaus"}

// IsFeedBy — запис з поля by стрічки.
func IsFeedBy(by string) bool { _, ok := sourceRank[by]; return ok }

// Merge — дублікати між джерелами — один запис: опис — з джерела з меншим рангом, дата — найраніша.
func Merge(samples []Sample) (out []Sample, dupes int) {
	by := map[string]int{}
	for _, s := range samples {
		i, ok := by[s.SHA256]
		if !ok {
			by[s.SHA256] = len(out)
			out = append(out, s)
			continue
		}
		dupes++
		cur := out[i]
		first := cur.FirstSeen
		if !s.FirstSeen.IsZero() && (first.IsZero() || s.FirstSeen.Before(first)) {
			first = s.FirstSeen
		}
		if sourceRank[s.Source] < sourceRank[cur.Source] {
			s.SHA1, s.MD5 = firstNonEmpty(s.SHA1, cur.SHA1), firstNonEmpty(s.MD5, cur.MD5)
			cur = s
		} else {
			cur.SHA1, cur.MD5 = firstNonEmpty(cur.SHA1, s.SHA1), firstNonEmpty(cur.MD5, s.MD5)
		}
		cur.FirstSeen = first
		out[i] = cur
	}
	return out, dupes
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// Comment — короткий опис запису: джерело, родина, тип.
func Comment(s Sample) string {
	fam := printable(s.Family, 80)
	s.Type, s.Ref = printable(s.Type, 16), printable(s.Ref, 24)
	if fam == "" {
		fam = "unknown family"
	}
	switch s.Source {
	case "malwarebazaar":
		return "MalwareBazaar: " + fam + " (" + orUnknown(s.Type) + ")"
	case "threatfox":
		if s.Ref != "" {
			return "ThreatFox: " + fam + " (" + s.Ref + ")"
		}
		return "ThreatFox: " + fam
	case "urlhaus":
		return "URLhaus payload: " + fam + " (" + orUnknown(s.Type) + ")"
	}
	return fam
}

// printable — лише друковані символи, не довше n (поле зі стрічки не роздуває список і не ламає рядок).
func printable(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f && b.Len() < n {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown type"
	}
	return s
}

// Build — чорний список: записи організації (own) незмінні й першими, далі записи стрічок — найновіші першими,
// без дублікатів, без відомо чистих і винятків, без хешів, що вже є в білому / чорному списку організації; не
// більше Max записів і MaxBytes байтів файлу.
func Build(own, white *orglists.List, samples []Sample, o Options) (*orglists.List, Stats, error) {
	st := Stats{Taken: map[string]int{}, Dropped: map[string]int{}}
	res := &orglists.List{Schema: orglists.Schema, Description: o.Description, Entries: []orglists.Entry{}}
	if own != nil {
		res.Serial = own.Serial
		if own.Description != "" {
			res.Description = own.Description
		}
		res.Entries = append(res.Entries, own.Entries...)
	}
	st.Own = len(res.Entries)
	have := map[string]string{} // sha256 -> чому вже не брати
	for _, e := range res.Entries {
		if e.SHA256 != "" && e.Path == "" && e.LnkTarget == "" {
			have[strings.ToLower(e.SHA256)] = "own"
		}
	}
	if white != nil {
		for _, e := range white.Entries {
			if e.SHA256 != "" { // будь-який білий запис з цим хешем: на ПК чорний за sha256 перевіряється раніше за білий
				have[strings.ToLower(e.SHA256)] = "white" // організація сказала «чистий» — стрічка не перебиває
			}
		}
	}
	want := map[string]bool{}
	for _, t := range o.Types {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			want[t] = true
		}
	}
	merged, dupes := Merge(samples)
	st.Dropped["duplicate"] = dupes
	sort.SliceStable(merged, func(i, j int) bool {
		if !merged[i].FirstSeen.Equal(merged[j].FirstSeen) {
			return merged[i].FirstSeen.After(merged[j].FirstSeen)
		}
		return merged[i].SHA256 < merged[j].SHA256
	})
	// розмір: заголовок з 14-значним serial + записи організації
	probe := *res
	probe.Serial = 99999999999999
	base, err := lists.Encode(&probe)
	if err != nil {
		return nil, st, err
	}
	size := int64(len(base))
	max := o.MaxBytes
	if max <= 0 {
		max = lists.MaxSize
	}
	if size > max {
		return nil, st, fmt.Errorf("the organisation's own black list alone is %d bytes, PCs take at most %d", size, max)
	}
	full := false
	for _, s := range merged {
		switch {
		case s.Type == "-" || (s.Type != "" && len(want) > 0 && !want[s.Type]):
			st.Dropped["type"]++
			continue
		case !o.Since.IsZero() && !s.FirstSeen.IsZero() && s.FirstSeen.Before(o.Since):
			st.Dropped["age"]++
			continue
		case have[s.SHA256] != "":
			st.Dropped[have[s.SHA256]]++
			continue
		case o.Exceptions[s.SHA256] != "":
			st.Dropped["exception"]++
			continue
		case o.KnownGood[s.SHA256]:
			st.Dropped["known_good"]++
			continue
		case o.RequireChecked && !checked(o.KnownGood, s.SHA256):
			st.Dropped["unchecked"]++
			continue
		case full:
			st.Dropped["size"]++
			continue
		case o.Max > 0 && st.Total() >= o.Max:
			st.Dropped["max"]++
			continue
		}
		e := orglists.Entry{SHA256: s.SHA256, Comment: Comment(s), By: s.Source}
		if !s.FirstSeen.IsZero() {
			e.Added = s.FirstSeen.Format("2006-01-02")
		}
		n := int64(lists.EntrySize(e))
		if size+n > max {
			full = true
			st.Dropped["size"]++
			continue
		}
		size += n
		have[s.SHA256] = "duplicate"
		res.Entries = append(res.Entries, e)
		st.Taken[s.Source]++
	}
	for k, v := range st.Dropped {
		if v == 0 {
			delete(st.Dropped, k)
		}
	}
	st.Bytes = int(size)
	return res, st, nil
}

func checked(m map[string]bool, sha string) bool { _, ok := m[sha]; return ok }

// FeedEntries — скільки записів стрічок у списку (by — джерело стрічки).
func FeedEntries(l *orglists.List) int {
	n := 0
	if l == nil {
		return 0
	}
	for _, e := range l.Entries {
		if IsFeedBy(e.By) {
			n++
		}
	}
	return n
}
