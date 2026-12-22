// Package scheduler — розклад сервера: щохвилини стан дзеркал (раз на 5 хвилин), щоденний цикл кожного простору з
// auto.enabled і перевірка YARA-Forge (раз на добу). Залежить лише від інтерфейсів сервісів.
package scheduler

import (
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_Hive/internal/services"
)

// ForgeHour — о котрій (UTC) щодня перевіряти YARA-Forge.
const ForgeHour = 3

// Scheduler — розклад.
type Scheduler struct {
	Cycles  services.Cycles
	Sources services.Sources
	Mirror  services.Mirror

	mu       sync.Mutex
	forgeDay string // день останньої перевірки YARA-Forge
}

// New — розклад над сервісами.
func New(s *services.Services) *Scheduler {
	return &Scheduler{Cycles: s.Cycles, Sources: s.Sources, Mirror: s.Mirror}
}

// Run — щохвилини Tick, доки не закрито stop (nil — завжди).
func (s *Scheduler) Run(stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			s.Tick(now)
		}
	}
}

// Tick — один крок розкладу (тести викликають напряму); true — сьогодні перевірено YARA-Forge.
func (s *Scheduler) Tick(now time.Time) bool {
	now = now.UTC()
	if now.Sub(s.Mirror.Checked()) >= 5*time.Minute {
		s.Mirror.Check(now) // дзеркала — раз на 5 хвилин; проблема -> подія mirror.unhealthy і /healthz 503
	}
	s.cycleTick(now)
	today := now.Format("2006-01-02")
	s.mu.Lock()
	if s.forgeDay == today || now.Hour() < ForgeHour {
		s.mu.Unlock()
		return false
	}
	s.forgeDay = today
	s.mu.Unlock()
	s.Sources.ForgeCheck("schedule")
	return true
}

// cycleTick — щоденний цикл кожного простору з auto.enabled: раз на добу, у auto.schedule (час сервера) або
// пізніше того ж дня (сервер був вимкнений). Цикл іде у фоні — розклад не чекає.
func (s *Scheduler) cycleTick(now time.Time) {
	local := now.Local()
	for _, sc := range s.Cycles.Schedules() {
		if !sc.Enabled {
			continue
		}
		at, err := time.ParseInLocation("15:04", sc.At, time.Local)
		if err != nil {
			continue
		}
		due := time.Date(local.Year(), local.Month(), local.Day(), at.Hour(), at.Minute(), 0, 0, time.Local)
		if local.Before(due) {
			continue
		}
		if !sc.LastStarted.IsZero() && !sc.LastStarted.Local().Before(due) {
			continue
		}
		s.Cycles.Start(sc.WS, "schedule")
	}
}
