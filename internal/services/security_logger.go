package services

import "github.com/rifatismailov/Anthophila_Hive/internal/seclog"

// SecurityLogger — журнал безпеки для Wazuh (NDJSON у SECURITY_LOG_PATH, ротація 50 MB × 5, за потреби — syslog).
// Налаштовує його процес (seclog.Setup у cmd/hive); тут — інтерфейс для контролерів і middleware.
// Подія очищується в журналі (seclog.Sanitize / seclog.Redact): секрет не потрапить у файл, навіть якщо його передали.
type SecurityLogger interface {
	Log(e seclog.Event)
}

type securityLogger struct{ l *seclog.Logger }

func (s securityLogger) Log(e seclog.Event) { s.l.Log(e) }

// NewSecurityLogger — журнал процесу (seclog.Default).
func NewSecurityLogger() SecurityLogger { return securityLogger{seclog.Default()} }
