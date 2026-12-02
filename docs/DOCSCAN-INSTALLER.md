# Що додати в інсталятор DocScan для роботи з Hive

Для розробника DocScan (`rifatismailov/yara-docscan`: `DocScan-Install.ps1` / `install.ps1` і `updater/`).

Зараз ПК підключається до Hive двома кроками: інсталятор DocScan, потім `hive-pc-setup.ps1` (сертифікат,
`updater.json`). Мета — щоб усе робив один запуск інсталятора.

## Що інсталятор уже вміє

За `UPDATE-DESIGN.md` інсталятор записує в `updater.json`:

| Параметр | Поле `updater.json` |
|---|---|
| `-UpdateMode mirror` | `mode` |
| `-UpdateMirror <url>` | `mirror.url` (програма) |
| `-UpdateEveryHours`, `-UpdateWindow` | `check_every_hours`, `window` |
| `-ListsUrl <url>` | `lists.url` |
| `-ListsKey ed25519:…` | `lists.public_keys` |
| `-ListsToken <токен>` | `lists.token` |
| `-ListsEveryHours` | `lists.check_every_hours` |

## Чого бракує

| Новий параметр | Що робить | Зараз без нього |
|---|---|---|
| `-RulesMirror <url>` | `rules.mirror.url` | лише руками в `updater.json` |
| `-RulesKey ed25519:…` (можна кілька) | `extra_public_keys` — ключ, яким організація підписує свої пакети правил | лише руками; без нього ПК відкине пакет Hive |
| `-RulesToken <токен>` | новий `rules.mirror.token`, див. нижче | токен у самій адресі: `https://pc:<токен>@…` |
| `-CaCert <файл .crt / .cer>` | імпорт у `Cert:\LocalMachine\Root` (перевірити, що це сертифікат центру: `BasicConstraints CA=true`) | окремо: `Import-Certificate` або GPO |
| `-Hive <https://сервер> -HiveToken <токен> [-HiveEdition nocrit-black] [-HiveTarget pcs]` (скорочення) | розгортається в `-UpdateMode mirror`, `-RulesMirror <Hive>/mirror/<target>/<edition>`, `-ListsUrl <Hive>/mirror/<target>/lists`, `-RulesToken` = `-ListsToken` = `-HiveToken`; програма — з GitHub (`-UpdateMirror` = `…/yara-docscan/releases/latest/download`), якщо не задано інше | 7 окремих полів |

Підсумковий виклик на ПК:

```powershell
powershell -ExecutionPolicy Bypass -File DocScan-Install.ps1 -Rules $r `
  -Hive https://10.10.67.10 -HiveToken <токен> -HiveEdition nocrit-black `
  -RulesKey ed25519:<ключ правил> -ListsKey ed25519:<ключ списків> -CaCert hive-ca.crt
```

Значення беруться з `/root/hive-install/<компанія>.txt` на сервері Hive.

## Зміни в оновлювачі (`updater/`)

1. **`rules.mirror.token`** (`config.go`, `Rules.Mirror` → `Token string json:"token,omitempty"`).
   `rules.go` і `update.go` (якщо токен задано для `mirror.url`) надсилають `Authorization: token <T>`, як уже
   робить `lists.go`. Hive приймає саме цей заголовок. Тоді адреса правил — без `pc:<токен>@`, і токен не
   потрапляє в журнали навіть замаскованим. У Hive для цього є позначка цілі «ПК вже мають DocScan з
   `rules.mirror.token`» (`pcs_token_supported`).
2. **Межа розміру списку** (`lists.go`: `fetchOpt(base, file, 8<<20)`). 8 МіБ — це приблизно 50 000 хешів, а
   у базі Hive зараз близько 90 000 хешів MalwareBazaar, тож Hive обрізає список до 8 МіБ. Якщо watcher тримає більший
   список без проблем, межу варто підняти, напр. до 32 МіБ, і тоді в Hive (Стрічки → `max_bytes`) поставити те
   саме число.
3. **Перевірка відкликання** не потрібна: у центру Hive немає списку відкликаних. Go її і так не робить, лише
   `curl.exe` у Windows (`--ssl-no-revoke`).

## Поки цього немає

На ПК після інсталятора DocScan запустити `hive-pc-setup.ps1` (від адміністратора). Готову копію з усіма
значеннями робить `deploy/pc/make-pc-setup.sh`, див. [MIRROR.md](MIRROR.md), розділ 4.
