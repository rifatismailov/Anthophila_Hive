# Копії коду DocScan

Ці файли — **дослівні** копії з `yara-docscan` (`docscan-project/services/pkg/`), щоб Hive вирішував так само, як ПК.
Не редагувати. Якщо DocScan змінив оригінал — скопіювати заново й оновити sha256 тут і в `vendored_test.go`.

| Копія | Оригінал | sha256 |
|---|---|---|
| `manifest/manifest.go` | `manifest/manifest.go` | `575a9e74ea8eec9216726a3dcbd3f5b87fc7f8354a2ec70f46b6c37239f3ec24` |
| `orglists/orglists.go` | `orglists/orglists.go` | `c1f5fbed228ab962b654aadac41c821bbc8776d8be371d3424432924b5c0e3fc` |
| `orglists/orglists_test.go` | `orglists/orglists_test.go` | `2d67bd2e4e1ddcedbbd76ec6db2d955b9f6381bace57ac3c5cfaee8e9628af48` |

`install/` — **не** копія, а порт шляху встановлення з `updater/rules.go` і `updater/update.go` (`installRulesFile`,
`stageRules`, `unpackVerified`, `compileRules`, `compileCritical`) без служб Windows і без заміни теки правил.
Кожна функція там посилається на свій оригінал; при зміні оригіналу в DocScan — перенести зміну.

Звірка з оригіналом: `HIVE_DOCSCAN_GO=<yara-docscan>/docscan-project/services/pkg go test ./internal/docscan/`.
