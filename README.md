# Anthophila_Hive

Фабрика правил для [DocScan](https://github.com/rifatismailov/yara-docscan). Сервіс збирає правила виявлення
(YARA), правила критичної інформації і винятки організації, тестує їх і публікує **підписаний пакет**
у форматі, який уже вміє ставити служба DocScanUpdater. Сама програма DocScan при цьому не змінюється.

Кожна організація розгортає **свій** Hive на своєму сервері (Linux + Docker) і керує правилами через веб-інтерфейс:
кілька людей з ролями, «чотири ока» на публікацію, ключі підпису — у зашифрованому сховищі.

План і рішення: [docs/PLAN.md](docs/PLAN.md) · розгортання: [docs/DEPLOY.md](docs/DEPLOY.md) · довідка для
користувачів — сторінка «Документація» у самому веб-інтерфейсі.

## Інтерфейс

П'ять сторінок, документація — посиланням у верхньому куті:

- **Стан** — останній щоденний цикл (кроки, зміна набору, нові спрацювання на чистому наборі), реліз, що чекає людини
  («Прийняти й опублікувати»), «Запустити цикл зараз», релізи, публікації, журнал.
- **Джерела** — відкриті джерела правил виявлення (git або zip-реліз; закріплення — автоматично), додати / прибрати,
  дзеркало YARA-Forge, звіт генератора (що відкинуто і чому, схожі L2–L4 на перегляд).
- **Правила** — власні правила організації за контрактом DocScan: виявлення, політика, критичні (з тестовими
  документами); зберігається лише те, що пройшло перевірку циклу.
- **Винятки** — `whitelist.json`, лише sha256.
- **Налаштування** — автоматика (час, межа зміни, чистий набір), цілі (публічна ціль з даними організації — «публікує
  людина», доки адміністратор не дозволить), ключі підпису (дозволені розкладу одразу після створення), перенос
  ключів на інший Hive, користувачі, експорт / імпорт простору, відтворення й перевірка пакета.

## Щоденний цикл

Щодня в `auto.schedule` (або кнопкою): оновити джерела (git — останній коміт гілки за замовчуванням, YARA-Forge —
найновіший реліз, лише набір core; GitHub API недоступний, напр. 403 через ліміт запитів, — лишається закріплений реліз) → згенерувати (L0 / L1 і непридатне відкидаються автоматично, з причиною в `vendor-report.md`) →
зібрати (контракт DocScan для всього набору, компіляція DocScan `yarac` без попереджень про повільність, тести
критичних правил, R01–R13) → обсяг зміни (більше `auto.max_rule_change`, 200, доданих чи прибраних правил — стоп) →
чистий набір (нові HIGH / MEDIUM порівняно з опублікованим релізом — стоп; не задано — крок пропускається) → підпис і
публікація в усі цілі. Версію цикл призначає сам (наступна patch: v1.0.12 → v1.0.13); те саме, що вже опубліковано
(ті самі правила й винятки), повторно не публікується.
Стоп чекає людину (Стан → «Прийняти й опублікувати», одна кнопка, версію друкувати не треба); «чотири ока» і публічна
ціль з даними організації без `auto_ack` — теж стоп. Без DocScan yara нічого не публікується. Кожен крок — подія журналу
безпеки (`cycle.*`); кожен підпис — `release.signed` / `lists.signed`. Ключ підпису, створений у сховищі Hive або
імпортований з іншого Hive, одразу дозволений розкладу: цикл, збирання й публікація підписують без пароля сховища
(«заборонити» — відкликати; тоді пароль знову питається у формі).

## Стан

**Етап 0 — готово:** перевірка пакета правил (контракт DocScan). Код, що вирішує як ПК, — дослівні копії пакетів
DocScan (`internal/docscan/`, див. [VENDORED.md](internal/docscan/VENDORED.md)) і порт шляху встановлення
updater-а (`internal/docscan/install`).

**MVP-a — готово:** робочі простори (git), ключі (Keychain / змінні середовища / KeePassXC), джерело-дерево правил
із закріпленим комітом, імпорт `yara-docscan-rules`, `docscan-critical` (з тестовими документами) і списків,
бібліотека з рішеннями, лінтер кирилиці для критичних правил,
списки з перевіркою й підписом, збирання з контрактом і критичними тестами, публікація в теку / UNC, гілку дзеркала
і списки, відтворення релізу; CLI і веб-інтерфейс.

Приймальний тест MVP: з `yara-docscan-rules@d2fdc4f` Hive збирає ті самі 1 667 файлів з тими самими sha256, що
офіційний реліз v1.0.0 (крім `VERSION.txt`) — `TestSameFilesAsOfficialRelease`.

**MVP-b — готово:** дублікати L0 / L1 / L4 (з переглядом перед масовим відкиданням), керування
простором у веб-інтерфейсі (цілі, версія на ПК, відтворення релізу, перевірка будь-якого пакета), заміна ключа з
історією публічних ключів.

**Етап 2 — готово:** генератор вендорних правил на Go (порт `build_vendor_rules.py`, налаштування — дані в git
простору; результат **байт у байт** як у Python: 1 665 файлів `yara-docscan-rules`), джерела з закріпленими
комітами і кешем, оновлення джерела з різницею по правилах і впливом на згенерований набір, історія
`vendor-report.md` (статус кожного правила в кожній версії), схожі правила L2 і варіанти L3, реліз на GitHub /
Forgejo (з комітом дерева правил, як `yara-docscan-rules`).

**Етап 3 — готово: сервер організації.** Кожна організація розгортає свій Hive (Linux + Docker) і керує правилами
через веб: вхід (пароль argon2id + TOTP), ролі viewer / editor / reviewer / publisher / admin, «чотири ока» на
публікацію, сховище ключів (зашифроване паролем, розблоковується людиною на час дії), HTTPS, резервна копія.
Розгортання — [docs/DEPLOY.md](docs/DEPLOY.md).

**Етап 4 — готово: автоматика.** Щоденний цикл з запобіжниками (вище), власні правила організації за контрактом
DocScan (виявлення `rules/org/` → `org/`, політика `rules/policy/` → `docscan-policy.yar`, критичні `critical/`),
сканер чистого набору (`internal/cleanscan`, вердикт як у watcher DocScan), валідатор контракту з тестом на кожне
правило (`internal/contract`), мінімальний інтерфейс. Бібліотеки, рішень по правилах, сторінок дублікатів і
редакцій більше немає: L0 / L1 відкидає генератор, редакції — фіксований набір.

**Етап 5 — готово: безпека й розгортання.** Журнал безпеки NDJSON (`security.json`: `timestamp`, `app_name`,
`level`, `event_type`, `user_id`, `client_ip`, `method`, `endpoint`, `status_code`, `message`, `metadata`; секрети
вичищаються), аудит відмов HTTP, ліміти розміру запитів і частоти, правила й декодери Wazuh (`deploy/wazuh/`),
інсталятор одним запуском (`deploy/install.sh`, зокрема `--bind` для контейнера Incus за VPN), перенос ключів
підпису, токенів і цілей на інший Hive (`hive key export` / `hive key import`, або Ключі → «Імпорт ключів з іншого
Hive»).

## На сервері організації

```sh
sudo deploy/install.sh --company <org> --ip <hive-ip>        # усе одним запуском: сертифікат, ключі, простір, перший реліз, Wazuh
# далі — https://<hive-ip>/  (docs/DEPLOY.md: ручне розгортання, Incus за VPN, перенос з іншого Hive)
```

## Швидкий старт (CLI, машина розробника)

```sh
go build -o bin/hive ./cmd/hive
export HIVE_YARA=~/yara/yara HIVE_YARAC=~/yara/yarac       # DocScan, не Homebrew
# дані Hive: ~/.anthophila-hive (або HIVE_DATA) — поза git: там зразки й документи

bin/hive init --name org-example --floor v1.0.0             # шаблон: база DocScan (policy), вендорні джерела, рішення
bin/hive key new --kind rules --ref keychain:anthophila-hive/org-example-rules
bin/hive key new --kind lists --ref keychain:anthophila-hive/org-example-lists
bin/hive vendor fetch                                       # вендорні джерела на закріплених комітах
bin/hive critical source --url https://git.example/org/docscan-critical.git --token hive:crit-read
                                                            # або: bin/hive import critical --repo ~/docscan-critical
bin/hive import list --file whitelist.json                  # винятки: лише sha256
bin/hive target add --id share --kind folder --path '\\server\docscan\rules'
bin/hive target add --id lists --kind lists-folder --path '\\server\docscan\lists'

bin/hive build                                              # пакет, підпис, контракт, tests/match і tests/no-match
bin/hive cycle                                              # щоденний цикл зараз; bin/hive cycle accept --version vX.Y.Z — прийняти зупинений
bin/hive publish --version v1.0.1 --target share            # лише з терміналу: треба ввести версію
bin/hive lists publish --target lists
bin/hive reproduce --version v1.0.1                         # зібрати заново і звірити кожен файл

bin/hive user add --name admin --role admin                 # перший користувач веб-інтерфейсу
bin/hive serve                                              # http://127.0.0.1:8740/ (на мережі — лише HTTPS)

bin/hive key export --out org.hivekeys                      # ключі підпису, токени й git-цілі простору (пароль файлу — один раз на екрані)
bin/hive key import --from org.hivekeys                     # на новому Hive: імпортовані ключі стають поточними
```

### Вендорні правила (генератор)

```sh
bin/hive vendor update --source signature-base --ref HEAD     # різниця по правилах, вплив на набір; потім закріпити
bin/hive vendor history --rule INDICATOR_OLE_RemoteTemplate    # статус правила в кожній версії звіту
bin/hive target add --id gh --kind release --forge github --project <owner>/<repo> --public \
     --commit-tree --repo https://github.com/<owner>/<repo>.git --branch main --token keychain:anthophila-hive/gh
```

На ПК організації: публічна частина ключа правил — у `updater.json` → `extra_public_keys`, ключа списків (підпис винятків) — у
`lists.public_keys`; `rules.mirror.url` / `lists.url` — тека, у яку публікує Hive.

**Закрита гілка дзеркала для правил** (`mirror-branch` приватного простору) заблокована, поки ПК не мають DocScan з
`rules.mirror.token` (PLAN.md 9.1, Q1) — до того приватні набори публікуються в теку / UNC-шару з ACL. Після
оновлення ПК — `--pcs-token-supported` у цілі.

## Редакції (напр. публічне дзеркало Anthophila_Pollen)

Один реліз — фіксований набір **редакцій**: `full` (усе, за замовчуванням на ПК), `nocrit` (без критичних),
`vendor` (лише правила джерел, без політики DocScan і даних організації), `lists` (лише винятки). Кожна редакція — окремий підписаний пакет у теці
`<id>/` цілі `editions-branch` (git-репозиторій) або `editions-folder`, з README і прикладом `updater.json`. ПК:
`rules.mirror.url` = `<адреса>/<редакція>`; винятки — окремо, `lists.url` = `<адреса>/lists`. У публічну ціль дані
організації (критичні правила, винятки) йдуть лише після окремого явного підтвердження. Докладно — сторінка
«Документація», 5.

## Винятки і YARA-Forge

DocScan бере з дзеркала лише **винятки** (`whitelist.json` + `.sig`, підписані ключем списків, окремим каналом
`lists.url`): файл з таким **sha256** не перевіряється; усе інше перевіряють правила YARA. Винятків за шляхом чи
ціллю ярлика, чорного списку і стрічок більше немає. Старий простір відкривається: те, чого Hive більше не має
(розділи `hive.yaml`, частини архівів переносу), показується попередженням і зникає при наступному
збереженні.

Hive щодня (після 03:00 UTC) перевіряє останній реліз YARA-Forge і зберігає його у своєму дзеркалі — як вхід для
вендорних правил (`hive forge check`, `hive forge list`). Береться лише `yara-forge-rules-core.zip`. Що вендор прибрав
з core, зникає і з пакета: назад нічого не повертаємо, а прибрані правила видно в кроці `change` циклу.

Деякі вендорні правила ловлять не шкідливе ПЗ, а ознаку (захисник .NET, дивна структура PDF, макрос як такий). Вони
лишаються в пакеті з тегом `docscan_info` — DocScan показує їх як INFO, без карантину. Перелік — `info:` у
`vendor/config.yaml` простору, за точною назвою правила. YARA-Forge іноді перейменовує правила (у 20261220 —
COD3NYM `*_Jan24`), тому в переліку лежать і старі, і нові назви.

## Потрібно

- Go 1.26+, git
- **DocScan** `yara` / `yarac` (форк YARA 4.6 з модулем `docscan`). Політика шаблону з правилами
  `DS_ARCHIVE_NOT_ALL_CHECKED` / `DS_ARCHIVE_PATH_TRAVERSAL` потребує фактів `archive_skipped` /
  `archive_path_traversal`, тобто DocScan v1.0.11 або новіший (`min_docscan` шаблону, на ній же збирається образ
  Docker). Простори, створені раніше, мають свою копію `base/` і свій `min_docscan`. Звичайна yara не підходить: вона не скомпілює
  `docscan-policy.yar` і не має третього проходу. Hive перевіряє це при старті і відмовляється працювати зі
  звичайною yara.

## Перевірити пакет правил

```sh
go build -o bin/hive ./cmd/hive
export HIVE_YARA=~/yara/yara HIVE_YARAC=~/yara/yarac        # DocScan, не Homebrew

bin/hive verify -newer-than v1.0.0 DocScan-rules-bundle.zip               # bundle для ручного встановлення
bin/hive verify ci-out/rules-release-v1.0.1/                              # тека релізу (+ звірка з bundle)
bin/hive verify https://github.com/rifatismailov/yara-docscan-rules/releases/download/v1.0.0
bin/hive verify -key ed25519:<ключ організації> -token-env MIRROR_TOKEN https://forgejo.example/org/mirror/raw/branch/docscan-rules
```

Код завершення: `0` PASS, `1` FAIL, `2` INCOMPLETE (щось не перевірено, наприклад не задано DocScan yara чи
`-newer-than`) або помилка. `-json` виводить звіт у JSON.

Ключі: `-key` — ті, що стоять на ПК цілі в `extra_public_keys`; без `-key` — ключ CI DocScan
(`manifest.OfficialKeys`). Токен закритого дзеркала передається лише назвою змінної середовища (`-token-env`);
адреса з токеном усередині (`https://user:token@…`) відхиляється, бо такий токен потрапив би в журнал updater-а і
в Wazuh.

| Перевірка | Що | Звідки правило |
|---|---|---|
| R01 | склад bundle: рівно `rules-manifest.json`, `.sig`, пакет | `installRulesFile` |
| R02 | маніфест ≤ 4 МіБ, підпис ≤ 4096 Б | ліміти служби |
| R03 | підпис ed25519 довіреним ключем, продукт `docscan-rules`, формат маніфесту | `manifest.VerifyProduct` |
| R04 | розмір і sha256 пакета | `stageRules` |
| R05 | кожен файл zip — у маніфесті, sha256 збігається, усі файли маніфесту є, ≤ 4 ГіБ | `unpackVerified` |
| R06 | `docscan-index.yar` у корені | `stageRules` |
| R07 | версія в першому рядку `VERSION.txt` = версія маніфесту (з нього ПК знають, що встановлено) | `installedRules` |
| R08 | `critical/`: лише `NAME.yar` верхнього рівня, 1..256 файлів, ≤ 64 МБ разом | `cirun`, `yara --critical-rules` |
| R09 | назви критичних правил унікальні в усіх файлах (у Wazuh і в черзі — лише назва) | CRITICAL-RULES.md |
| R10 | компіляція DocScan `yarac` із зовнішніми змінними DocScan | `compileRules` |
| R11 | компіляція `critical/` DocScan `yara --critical-rules` | `compileCritical` |
| R12 | версія новіша за ту, що на цілі | `Compare` у службі |
| R13 | bundle поруч несе ті самі три файли | — |

## Тести

```sh
go test ./...                                               # без DocScan: контракт на синтетичних і зіпсованих пакетах
HIVE_YARA=~/yara/yara HIVE_YARAC=~/yara/yarac go test ./... # + справжня компіляція DocScan
HIVE_RELEASE_DIR=<тека з файлами релізу> go test ./internal/contract/ -run RealRelease   # справжній реліз і його зіпсовані копії
```

## Безпека

- Hive лише сканує: прапори yara, що лікують, пишуть файли чи вимикають пісочницю, заборонені в коді
  (`internal/yaraexec`).
- Зразки ШПЗ і документи замовників ніколи не потрапляють у git.
- Ключі підпису й токени — лише зі сховища секретів (сховище Hive, KeePassXC, змінні середовища, системне сховище
  ключів). Файл переносу ключів зашифрований паролем (scrypt + AES-GCM); пароль і файл передавайте різними каналами.
- Журнал безпеки — `security.json` (NDJSON для Wazuh), без паролів, токенів і ключів.

Копії коду DocScan, якими Hive перевіряє так само, як ПК, — `internal/docscan/` (див. `VENDORED.md`).
