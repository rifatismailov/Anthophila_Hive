package services

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/lists"
)

type listsSvc struct{ *core }

// Page — винятки (з пошуком), зауваження до записів, цілі для публікації і, якщо задано, ціль на підтвердження.
func (s listsSvc) Page(ws string, q dto.ListsQuery, confirmTarget string) (*dto.ListsView, error) {
	w, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	d := &dto.ListsView{Q: q.Q, Tab: q.Tab}
	if confirmTarget != "" {
		t, err := w.Target(confirmTarget)
		if err != nil {
			return nil, err
		}
		d.Confirm, d.Tab = dto.ToTargetViewPtr(t), "publish"
	}
	if d.Tab != "publish" {
		d.Tab = "white"
	}
	white, warns, err := s.a.Lists(w)
	if err != nil {
		return nil, err
	}
	warn := map[string][]string{}
	for _, x := range warns {
		k := fmt.Sprintf("%s:%d", x.Kind, x.Index)
		warn[k] = append(warn[k], x.Text)
		d.All = append(d.All, x.Text)
	}
	d.Total = len(white.Entries)
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	for i, e := range white.Entries {
		if needle != "" && !strings.Contains(strings.ToLower(e.SHA256+" "+e.Comment+" "+e.By+" "+e.Added), needle) {
			continue
		}
		d.WhiteRows = append(d.WhiteRows, dto.ListRowView{I: i, E: dto.ToListEntryView(e), Warn: warn[fmt.Sprintf("white:%d", i)]})
	}
	d.ListWarn = warn["white:-1"]
	for _, t := range w.Cfg.Targets {
		if strings.HasPrefix(t.Kind, "lists-") || hive.IsEditionsTarget(t) { // редакції — лише теки з винятками
			d.Targets = append(d.Targets, dto.ToTargetView(t))
		}
	}
	return d, nil
}

func (s listsSvc) Add(ws string, req dto.ListAddRequest, doc io.Reader, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	l, _, err := s.a.Lists(w)
	if err != nil {
		return err
	}
	e := orglists.Entry{SHA256: req.SHA256, Comment: req.Comment, Added: time.Now().Format("2006-01-02"), By: hive.Who()}
	if doc != nil {
		// хеш файлу; сам файл ніде не зберігається
		sha, err := lists.SHA256(io.LimitReader(doc, 4<<30))
		if err != nil {
			return err
		}
		e.SHA256 = sha
		if e.Comment == "" {
			e.Comment = req.FileName
		}
	}
	l.Entries = append(l.Entries, e)
	return s.a.SaveList(w, l, "add "+e.SHA256, who)
}

func (s listsSvc) Remove(ws string, req dto.ListRemoveRequest, who string) error {
	w, err := s.ws(ws)
	if err != nil {
		return err
	}
	i := req.Index
	l, _, _ := s.a.Lists(w)
	if l == nil || i < 0 || i >= len(l.Entries) {
		return fmt.Errorf("no entry %d", i)
	}
	e := l.Entries[i]
	l.Entries = append(l.Entries[:i], l.Entries[i+1:]...)
	return s.a.SaveList(w, l, "remove "+e.SHA256, who)
}

func (s listsSvc) Publish(ws string, req dto.ListsPublishRequest, who string) (string, error) {
	w, err := s.ws(ws)
	if err != nil {
		return "", err
	}
	t, err := w.Target(req.Target)
	if err != nil {
		return "", err
	}
	res, err := s.a.PublishListsAck(w, t.ID, who, req.AckPublic, nil)
	if err != nil {
		return "", err
	}
	return res.Location, nil
}

func (s listsSvc) Import(ws string, file io.Reader, who string) (int, []string, error) {
	w, err := s.ws(ws)
	if err != nil {
		return 0, nil, err
	}
	tmp, err := os.CreateTemp("", "hive-list-*.json")
	if err != nil {
		return 0, nil, err
	}
	defer os.Remove(tmp.Name())
	io.Copy(tmp, io.LimitReader(file, lists.MaxSize+1))
	tmp.Close()
	return s.a.ImportList(w, tmp.Name(), who)
}
