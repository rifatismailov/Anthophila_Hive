# Розгортання Anthophila_Hive на сервері організації

Кожна організація ставить **свій** Hive на свій сервер (Linux + Docker) і керує правилами через веб-інтерфейс.
Програма DocScan на ПК не змінюється: ПК отримують підписані пакети й списки з теки / дзеркала, куди публікує Hive.

## 1. Образ

```sh
git clone https://github.com/rifatismailov/Anthophila_Hive.git && cd Anthophila_Hive
docker build -t anthophila-hive .                                 # DocScan yara за замовчуванням: v1.0.10 (= min_docscan шаблону)
docker build --build-arg YARA_DOCSCAN_REF=v1.0.10 -t anthophila-hive .  # інша версія DocScan
```

В образі: `hive`, DocScan `yara` / `yarac` для Linux (форк YARA 4.6 з модулем `docscan`, зібраний з
`rifatismailov/yara-docscan` на тегу), `git`, `bubblewrap`, `python3` (лише щоб імпортувати налаштування наявного
`build_vendor_rules.py`). Працює від користувача `hive` (uid 10001), дані — у томі `/data`.

## 2. Перший запуск (ізольована мережа, лише HTTPS 443)

**Одним запуском** (рекомендовано) — скрипт генерує все сам: центр сертифікації і сертифікат, ключ сервера, пароль
адміністратора і сховища ключів, ключі підпису правил і списків, токен дзеркала; створює простір, переносить архів
іншого Hive (за бажанням), забирає вендорні правила, збирає перший реліз, запускає Hive і підключає агент Wazuh:

```sh
sudo deploy/install.sh --company <org> --ip <hive-ip> [--import hive-org.tar.gz] [--reset]
```

Паролі, ключі й налаштування для ПК — у `/root/hive-install/<компанія>.txt` (лише root); центр сертифікації —
`/root/hive-install/ca/hive-ca.crt` (на ПК — «Довірені кореневі центри»). `--reset` стирає наявні дані Hive.
Нижче — те саме вручну.


```sh
# сертифікат сервера від центру сертифікації організації (SAN = ім'я / IP сервера), ключ читає лише uid 10001
mkdir -p deploy/tls deploy/secrets
cp /шлях/cert.pem /шлях/key.pem deploy/tls/ && sudo chown root:10001 deploy/tls/* && sudo chmod 0440 deploy/tls/*
# ключ сервера для секретів «дозволених щоденним задачам» — поза томом даних (Docker secret)
openssl rand -hex 32 > deploy/secrets/server.key && chmod 0400 deploy/secrets/server.key && sudo chown 10001 deploy/secrets/server.key

docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml run --rm hive user add --name admin --role admin   # пароль — у терміналі
docker compose -f deploy/docker-compose.yml run --rm hive keystore init                         # пароль сховища ключів
docker compose -f deploy/docker-compose.yml up -d
```

`serve` без жодного користувача не стартує — тому спершу `run --rm … user add`, потім `up`.

- **HTTPS — обов'язково.** Hive сам тримає TLS (`HIVE_TLS_CERT` / `HIVE_TLS_KEY`); порт 443 на сервері → 8740 у
  контейнері. `--behind-proxy` (`HIVE_BEHIND_PROXY=1`) — лише якщо перед Hive справді стоїть proxy і порт 8740 ззовні
  недоступний: Hive тоді вірить `X-Forwarded-For` / `-Proto`.
- **Сертифікат.** Центр сертифікації організації (ПК вже йому довіряють) або свій CA, роздати ПК груповою політикою
  («Довірені кореневі центри»). `HIVE_SELF_SIGNED=1` — лише для перевірки (`HIVE_HOSTNAME`, `HIVE_IP` — у SAN).
- **Мережевий екран хоста:** вхідний 443 — лише з підмережі ПК, SSH — лише адмінам. Вихідний — лише куди Hive
  справді ходить (api.github.com і github.com — якщо YARA-Forge / вендорні джерела / git; інакше — нічого).
- **Час:** chrony на хості з внутрішнім NTP (контролер домену): TOTP, сесії, serial списків.

### Контейнер Incus за VPN хоста

Hive можна запустити в системному контейнері Incus, вкладаючи в нього Docker. Назовні його видно на адресі
хоста у VPN, наприклад WireGuard, через проксі Incus. Власного тунелю чи peer-а VPN контейнеру не треба.

```bash
incus launch images:ubuntu/24.04 hive -c security.nesting=true \
  -c security.syscalls.intercept.mknod=true -c security.syscalls.intercept.setxattr=true -c boot.autostart=true
incus config device override hive eth0 ipv4.address=10.143.100.20      # статична адреса на мосту Incus
incus config device add hive https proxy nat=true listen=tcp:10.8.0.2:443 connect=tcp:10.143.100.20:443
# у контейнері: docker.io docker-compose-v2 git curl openssl; далі
deploy/install.sh --company <org> --ip 10.8.0.2 --bind 0.0.0.0
```

Що де задається:
- `--ip` — адреса, яку бачать ПК і адміни. Вона потрапляє в сертифікат і в налаштування ПК.
- `--bind` — адреса, яку Hive слухає всередині контейнера.

Вихідні з'єднання (агент Wazuh, GitHub, Pollen) йдуть через NAT мосту Incus. У VPN вони виходять з адресою
хоста, тому VPN-сервер нічого нового дозволяти не мусить. Кожен наступний сервіс підключається так само:
статична адреса на мосту і проксі `listen=tcp:<адреса VPN хоста>:<порт>`.

## 3. Налаштування

Усе — у веб-інтерфейсі `https://<сервер>/`:

1. **Користувачі** (адміністратор): люди організації з ролями. Кожен у **Профілі** змінює тимчасовий пароль і вмикає
   одноразові коди (TOTP).
2. **Ключі**: пароль сховища вже задано; токени git / релізів — тут же (`hive:<назва>`).
3. **+ новий простір** у бічній панелі (видимість, версія, що вже стоїть на ПК, «чотири ока»), **ключ правил і ключ списків**
   у сховищі (**Налаштування → Ключі підпису**: `hive:<простір>-rules`, `hive:<простір>-lists`). Ключ правил Hive
   вбудовано в DocScan; ключ списків — `updater.json` → `lists.public_keys`.
4. **Джерела**: відкриті джерела правил виявлення (шаблон простору вже має їх); **Правила** — власні правила
   організації і критичні (або репозиторій критичних правил).
5. **Налаштування → Цілі**: тека / UNC (змонтована в контейнер), гілка git (напр. Pollen), реліз GitHub / Forgejo, теки винятків.
   **Налаштування → Автоматика**: увімкнути щоденний цикл, чистий набір (тека з чистими документами й exe / dll); **Ключі** →
   «дозволити розкладу» для ключа правил і списків.
6. **Дзеркало для ПК** (Hive сам роздає правила і винятки за HTTPS з токеном): [MIRROR.md](MIRROR.md) — публікація,
   сертифікат на ПК, налаштування DocScan, помилки, заміна токена.

## 4. Ролі й «чотири ока»

| Роль | Може |
|---|---|
| viewer | переглядати все |
| editor | правила, рішення, винятки, тести, збирання кандидатів (без імпорту скриптів і шляхів сервера) |
| reviewer | + схвалювати релізи |
| publisher | + підписувати й публікувати |
| admin | + користувачі, ключі, цілі, джерела (і їх токени), імпорт з тек сервера, налаштування |

«Чотири ока» (увімкнено для нових просторів): реліз публікує не той, хто його зібрав; у публічну ціль — лише після
схвалення саме цього пакета рецензентом, який його не збирав. Спроби входу: після 5 невдалих — блокування облікового
запису на 15 хвилин; з однієї адреси — не більше 20 спроб за 15 хвилин. Сесія — 12 годин.

## 5. Секрети

Ключі підпису правил і списків, токени — у `/data/keys`, кожен зашифрований паролем сховища (scrypt → AES-256-GCM).
Пароль знають люди (сейф організації), не сервер: публікатор вводить його у формі на час підпису чи публікації.

**Дозволені щоденним задачам** (Ключі → «дозволити»): токени (читання дзеркала, API YARA-Forge) — ще й копія, зашифрована ключем сервера (`HIVE_SERVER_KEY_FILE`, Docker secret поза томом).
**Ключ правил** дозволити не можна: реліз правил — завжди людина з паролем; винятки теж підписує й публікує людина.
Посилання на секрети (джерела, цілі) задає лише адміністратор. Дзеркало для ПК (`/mirror/<ціль>/…`) — лише з токеном читання цілі.

## 6. Перевірка правил на ПК (замість лабораторії)

Лабораторії в Hive більше немає. Hive перевіряє пакет так, як ПК (R01–R13), і проганяє тести правил (тестові файли
зі сховища, лише на читання, без лікування). Перевірку на зразках — чисті документи, ШПЗ, критичні — роблять на
тестовому ПК з DocScan (окрема машина / ВМ без ключів організації); результат записують у «що перевірено» при
схваленні релізу. Зразки ШПЗ на сервер Hive не кладуть.

## 7. Резервні копії й оновлення

```sh
docker compose -f deploy/docker-compose.yml exec hive hive backup --out /tmp/backup-$(date +%F).tar.gz
docker compose -f deploy/docker-compose.yml cp hive:/tmp/backup-$(date +%F).tar.gz .
age -r <ключ> -o backup.tar.gz.age backup-*.tar.gz && shred -u backup-*.tar.gz   # шифрувати й зберігати офлайн
# відновлення — у нову теку даних:  hive restore --from backup.tar.gz --data /data-new
```

Секрети «для щоденних задач» і ключ сервера в копію **не** йдуть — після відновлення адміністратор дозволяє їх
знову. У БД копії — секрети TOTP користувачів, тож копію все одно шифруйте. У копії: БД, git просторів, зашифровані ключі, активи релізів, сховище тестових файлів
(конфіденційні документи — зберігайте копію як дані організації; `--no-blobs` — без них). Тека `lab/` старих версій
Hive (набори лабораторії, могли містити ШПЗ) не копіюється — її можна видалити з тому. Кеш джерел не копіюється (завантажиться знову).

Оновлення: новий образ (`docker compose build --pull && docker compose up -d`); дані в томі не змінюються, індекс
бібліотеки старішого формату перебудовується сам.

## 8. Моніторинг безпеки (Wazuh)

Hive пише **журнал безпеки** у форматі NDJSON: одна подія — один об'єкт JSON у рядку, без префікса. Агент Wazuh
читає його як `<log_format>json</log_format>`.

```json
{"timestamp":"2026-12-22T14:03:11.482Z","app_name":"anthophila-hive","level":"WARN","event_type":"http.forbidden","user_id":"ivan","client_ip":"10.20.0.15","method":"POST","endpoint":"/users/add","status_code":403,"message":"","metadata":{"severity":"medium","outcome":"failure","workspace":"org","host":"hive"}}
```

Поля є в кожному рядку:

| поле | що |
|---|---|
| `timestamp` | час події, RFC3339 UTC з мілісекундами |
| `app_name` | завжди `anthophila-hive` |
| `level` | `INFO`, `WARN` або `CRITICAL` |
| `event_type` | тип події, наприклад `auth.login_failed`, `http.forbidden` |
| `user_id` | користувач Hive; порожньо, якщо входу не було |
| `client_ip` | адреса клієнта; за proxy — остання адреса `X-Forwarded-For` |
| `method`, `endpoint`, `status_code` | HTTP-запит (endpoint без query); для подій не з HTTP — порожньо і `0` |
| `message` | що сталося |
| `metadata` | `severity`, `outcome`, `workspace`, `target`, `host` і додаткові поля |

**Секретів у журналі немає.** Журнал сам очищує кожну подію, навіть якщо код передав зайве:

- значення ключів metadata з `pass`, `token`, `secret`, `totp`, `csrf`, `cookie`, `authorization`, `session`, `key`
  замінюються на `[REDACTED]`;
- у тексті прибираються `password=…`, `Bearer …`, токени GitHub / GitLab, JWT, `https://user:pass@` і адреси e-mail;
- тіла запитів і заголовки не пишуться ніколи.

| змінна | що |
|---|---|
| `SECURITY_LOG_PATH` | файл журналу. В образі Docker — `/var/log/app/security.json`, без Docker — `<data>/logs/security.json`. `off` вимикає журнал. Ротація 50 МБ × 5, права 0640 |
| `HIVE_SECLOG` | стара назва `SECURITY_LOG_PATH`; діє, якщо нова не задана |
| `HIVE_SYSLOG` | `tcp://менеджер:514` або `udp://…`: той самий JSON ще й на syslog-сервер, із заголовком RFC 3164 |
| `HIVE_SECLOG_HOST` | ім'я сервера (`metadata.host`) |

**Відмови HTTP пишуться завжди**, незалежно від окремих подій:

- `http.unauthorized` — 401;
- `http.forbidden` — 403;
- `http.too_large` — 413;
- `http.rate_limited` — 429 (з однієї адреси не більше 10 записів на хвилину);
- `http.server_error` — 5xx;
- `http.panic` — збій обробника (стек іде в журнал процесу, не в журнал безпеки).

Події: вхід / невдалий вхід / блокування (`auth.*`), CSRF і дії без прав, користувачі (створено, роль, вимкнено,
скидання пароля, TOTP), сховище ключів і секрети (зокрема неправильний пароль сховища), ключі підпису, цілі,
публікації (невдалі — `outcome: failure`), дзеркало (`mirror.denied` — без токена / неправильний,
`mirror.blocked` — 20 спроб за 10 хв, `mirror.not_found`), **стан дзеркал** (`mirror.unhealthy` / `mirror.recovered` —
перевірка раз на 5 хв: тека є й не порожня, токен читання доступний; поки проблема лишається — повтор щогодини),
`service.start` / `service.stop` / `service.failed`. Решта дій журналу Hive — як `audit.<дія>`.

`GET /healthz` (без входу): `200 ok`, `503 degraded` (дзеркало несправне), нічого — Hive не відповідає.

**Підключення** (файли — `deploy/wazuh/`):

1. **Менеджер Wazuh.**
   - Скопіювати `anthophila-hive_rules.xml` у `/var/ossec/etc/rules/`.
   - Скопіювати також `anthophila-hive_decoders.xml` у `/var/ossec/etc/decoders/`. Він потрібен завжди: на нього
     посилається правило 100501 (потік syslog), і без нього `wazuh-analysisd -t` не проходить. Сам файл JSON
     розбирає вбудований декодер `json`.
   - Події з файлу першим бере стандартне правило Suricata 86600: воно спрацьовує на будь-який JSON з полями
     `timestamp` і `event_type`. Тому правила Hive чіпляються і до нього, через правило 100502 з
     `app_name: anthophila-hive`. Справжніх подій Suricata це не зачіпає.
   - Виконати `systemctl restart wazuh-manager`.
   - Перевірити: `/var/ossec/bin/wazuh-logtest`, вставити рядок із `security.json` (приклади є в кінці файлу
     правил). Має спрацювати правило 1005xx.
2. **Тека журналу на Docker-хості.** Compose монтує її як том `app_logs`: у Hive це `/var/log/app` (запис), в
   агента-контейнера те саме, але лише для читання. Шлях на хості задає `HIVE_LOG_DIR`, за замовчуванням
   `/srv/hive/logs`. Створити теку до запуску:
   `mkdir -p /srv/hive/logs && chown 10001:10001 /srv/hive/logs && chmod 0750 /srv/hive/logs`.
3. **Агент: один із двох варіантів.**
   - **Агент на хості.** Вставити фрагмент `ossec-agent.conf.xml` у `/var/ossec/etc/ossec.conf` (там
     `/srv/hive/logs/security.json` як json і перевірка `hive-health.sh`). Далі
     `install -m 0755 hive-health.sh /usr/local/bin/` (CA організації задати через `HIVE_CA`, якщо його немає в
     системному сховищі) і `systemctl restart wazuh-agent`. Це робить `deploy/install.sh`, і він же переводить
     старий рядок `security.log` (syslog) на `security.json` (json).
   - **Агент-контейнер.** Запуск: `WAZUH_MANAGER=wazuh.example docker compose -f deploy/docker-compose.yml --profile wazuh up -d`.
     Змінні:
     - `WAZUH_MANAGER` — обов'язкова;
     - `WAZUH_AGENT_NAME` — за замовчуванням `anthophila-hive`;
     - `WAZUH_REGISTRATION_SERVER` — за замовчуванням дорівнює `WAZUH_MANAGER`;
     - `WAZUH_AGENT_GROUP` — за замовчуванням `hive`;
     - `WAZUH_VERSION` — версія образу, має збігатися з версією менеджера.

     Що читати, агент отримує від менеджера. На менеджері треба створити групу і покласти її налаштування:
     `/var/ossec/bin/agent_groups -a -g hive -q`, потім `deploy/wazuh/agent.conf` →
     `/var/ossec/etc/shared/hive/agent.conf`.
     Можна й інакше: вставити блок `<localfile>` з `deploy/wazuh/ossec.conf` в `ossec.conf` агента.
     Перевірку «Hive не відповідає» (`hive-health.sh`) агент-контейнер не виконує: віддалені команди Wazuh
     за замовчуванням вимкнені. Для неї потрібен агент на хості або зовнішній моніторинг `/healthz`.
4. **Без агента.** Задати `HIVE_SYSLOG=tcp://менеджер:514`, а на менеджері
   `<remote><connection>syslog</connection><port>514</port><protocol>tcp</protocol><allowed-ips>IP-Hive</allowed-ips></remote>`.

Основні алерти: підбір пароля (6 невдалих входів за 2 хв з адреси, 10), блокування (10), створено користувача (8),
роль admin / publisher (10), вимкнено TOTP (10), зміни сховища ключів і ключів (10), підбір пароля сховища (12),
підбір токена дзеркала (10 за 2 хв, 10), дзеркало заблокувало адресу (12), **дзеркало не працює (12)**,
**Hive не відповідає (12)**, сервіс упав (12), невдала публікація (8), 20+ відмов HTTP за 2 хв з адреси (8),
перевищено частоту (7), помилка сервера 5xx (10), panic (12), будь-яка подія `level: CRITICAL` (10). Рівні й частоти — у файлі правил.

## 9. Що перевірено, а що — ні

- Перевірено: Hive під Linux (amd64 / arm64) збирається статично; HTTPS, вхід, ролі, TOTP, сховище ключів,
  «чотири ока», резервна копія — тестами й справжнім запуском сервера.
- **Не перевірено в цьому середовищі:** саме збирання Docker-образу (на машині розробки немає Docker) і збирання
  DocScan `yara` для Linux у ньому (`./configure --disable-shared --enable-static`). Перший `docker build` на сервері
  або в CI — обов'язкова перевірка; крок образу сам перевіряє, що `yara` має `--critical-rules`.
