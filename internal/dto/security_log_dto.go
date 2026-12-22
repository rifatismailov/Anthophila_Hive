package dto

import (
	"net/http"

	"github.com/rifatismailov/Anthophila_Hive/internal/seclog"
)

// SecurityEventLog — рядок журналу безпеки для Wazuh (NDJSON, файл SECURITY_LOG_PATH):
//
//	{"timestamp":"2026-12-22T14:03:11.482Z","app_name":"anthophila-hive","level":"WARN",
//	 "event_type":"http.forbidden","user_id":"ivan","client_ip":"10.0.4.17","method":"POST",
//	 "endpoint":"/users/add","status_code":403,"message":"needs admin, has editor",
//	 "metadata":{"severity":"medium","outcome":"failure","workspace":"org","host":"hive"}}
//
// Тип визначено в internal/seclog (журнал пише його сам, а seclog — нижче за dto: нею користується і hive);
// тут — назва для шарів над сервісами і конструктор події з HTTP-запиту.
type SecurityEventLog = seclog.Record

// Рівні SecurityEventLog.Level.
const (
	SecurityLevelInfo     = seclog.LevelInfo
	SecurityLevelWarn     = seclog.LevelWarn
	SecurityLevelCritical = seclog.LevelCritical
)

// SecurityEvent — подія безпеки з HTTP-запиту: метод, шлях (без query), код відповіді, користувач і адреса.
// Тіла запиту й заголовків тут немає і бути не може: лише metadata, яку журнал очищує (seclog.Sanitize).
type SecurityEvent struct {
	Type     string         // event_type
	Severity string         // seclog.Info … seclog.Critical
	Level    string         // "" — з Severity
	Outcome  string         // success | failure
	User     string         // user_id
	IP       string         // client_ip
	Status   int            // status_code
	Message  string         // message
	Meta     map[string]any // metadata
}

// SecurityEventFrom — подія з запиту (метод, шлях, простір форми або адреси).
func SecurityEventFrom(r *http.Request, e SecurityEvent) seclog.Event {
	ev := seclog.Event{Event: e.Type, Severity: e.Severity, Level: e.Level, Outcome: e.Outcome, User: e.User, SrcIP: e.IP,
		Status: e.Status, Detail: e.Message, Meta: e.Meta}
	if r != nil {
		ev.Method, ev.Path = r.Method, r.URL.Path
		if r.PostForm != nil {
			ev.Workspace = r.PostForm.Get("ws")
		}
		if ev.Workspace == "" {
			ev.Workspace = r.URL.Query().Get("ws")
		}
	}
	return ev
}

// SanitizeSecurityMeta — metadata без паролів, токенів, cookie, Authorization і e-mail (те саме робить журнал).
func SanitizeSecurityMeta(m map[string]any) map[string]any { return seclog.Sanitize(m) }
