package scheduler

import (
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/dto"
	"github.com/rifatismailov/Anthophila_Hive/internal/services"
)

type fakeCycles struct {
	services.Cycles
	sched   []dto.ScheduleView
	started []string
}

func (f *fakeCycles) Schedules() []dto.ScheduleView { return f.sched }
func (f *fakeCycles) Start(ws, who string) bool {
	f.started = append(f.started, ws+"/"+who)
	return true
}

type fakeSources struct {
	services.Sources
	checks int
}

func (f *fakeSources) ForgeCheck(string) (string, bool, error) { f.checks++; return "", false, nil }

type fakeMirror struct {
	services.Mirror
	checked time.Time
	n       int
}

func (f *fakeMirror) Checked() time.Time  { return f.checked }
func (f *fakeMirror) Check(now time.Time) { f.checked = now; f.n++ }


func TestTick(t *testing.T) {
	day := time.Date(2026, 12, 22, 0, 0, 0, 0, time.Local)
	c := &fakeCycles{sched: []dto.ScheduleView{
		{WS: "due", Enabled: true, At: "03:00"},
		{WS: "off", Enabled: false, At: "03:00"},
		{WS: "later", Enabled: true, At: "23:59"},
		{WS: "done", Enabled: true, At: "03:00", LastStarted: day.Add(3*time.Hour + time.Minute)},
		{WS: "yesterday", Enabled: true, At: "03:00", LastStarted: day.Add(-time.Hour)},
	}}
	src, m := &fakeSources{}, &fakeMirror{}
	s := &Scheduler{Cycles: c, Sources: src, Mirror: m}
	now := day.Add(4 * time.Hour)
	s.Tick(now)
	if len(c.started) != 2 || c.started[0] != "due/schedule" || c.started[1] != "yesterday/schedule" {
		t.Fatalf("started %v", c.started)
	}
	if m.n != 1 {
		t.Fatalf("mirror checks %d", m.n)
	}
	s.Tick(now.Add(time.Minute)) // дзеркала — не частіше ніж раз на 5 хвилин
	if m.n != 1 {
		t.Fatalf("mirror checks %d", m.n)
	}
	if forge := src.checks; forge > 1 {
		t.Fatalf("YARA-Forge checked %d times a day", forge)
	}
}
