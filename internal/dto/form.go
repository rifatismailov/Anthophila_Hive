// Package dto — об'єкти передачі даних між вебом (контролерами, шаблонами) і сервісами.
//
// Request DTO (*Request) — те, що прийшло з форми: розбір (…From) і перевірка (Validate) без бізнес-логіки.
// View DTO (*View) — те, що бачить шаблон: лише потрібні поля, без моделей сховища (store), конфігурації
// простору (workspace) чи користувачів (auth). Маппери To…View / ToModel — у mappers.go.
//
// Пакет не залежить від net/http: поля беруться через Form (*http.Request йому відповідає).
package dto

import "strings"

// Form — джерело полів запиту (*http.Request, url.Values через FormValues).
type Form interface{ FormValue(string) string }

// FormValues — Form з url.Values (CLI, тести).
type FormValues map[string]string

// FormValue — значення поля ("" — немає).
func (v FormValues) FormValue(k string) string { return v[k] }

// raw — поле як є.
func raw(f Form, k string) string { return f.FormValue(k) }

// text — поле без пробілів з країв.
func text(f Form, k string) string { return strings.TrimSpace(f.FormValue(k)) }

// checked — прапорець форми (checkbox "on").
func checked(f Form, k string) bool { return f.FormValue(k) == "on" }

// flag — прихований прапорець "1".
func flag(f Form, k string) bool { return f.FormValue(k) == "1" }
