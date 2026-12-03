# Копії коду DocScan

Ці файли — **дослівні** копії з `yara-docscan` (`docscan-project/watcher-go/`), щоб Hive вирішував так само, як ПК.
Не редагувати. Якщо DocScan змінив оригінал — скопіювати заново й оновити sha256 тут і в `vendored_test.go`.

| Копія | Оригінал | sha256 |
|---|---|---|
| `manifest/manifest.go` | `manifest/manifest.go` | `ce3a332bc949a8b70f91d213753115972e1da32ea8f65e85451589bb24e47bd5` |
| `orglists/orglists.go` | `orglists/orglists.go` | `347d5b0191e740e9966dbc6c8dd9b86f6ffdcb1fe75a95c3476a79a2fb19c728` |
| `orglists/orglists_test.go` | `orglists/orglists_test.go` | `a6c13a99e8a599fcf9bad993b8925b6a9fee24138fd684d02404da1bfd81cb49` |

`install/` — **не** копія, а порт шляху встановлення з `updater/rules.go` і `updater/update.go` (`installRulesFile`,
`stageRules`, `unpackVerified`, `compileRules`, `compileCritical`) без служб Windows і без заміни теки правил.
Кожна функція там посилається на свій оригінал; при зміні оригіналу в DocScan — перенести зміну.

Перевірка з чекаутом DocScan: `HIVE_DOCSCAN_GO=<yara-docscan>/docscan-project/watcher-go go test ./internal/docscan/`.
