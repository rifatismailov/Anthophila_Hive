#!/usr/bin/env bash
# Anthophila_Hive — встановлення одним запуском (Ubuntu / Debian + Docker). Генерує все: центр сертифікації і
# сертифікат HTTPS, ключ сервера, пароль адміністратора, пароль сховища ключів, ключі підпису правил і списків,
# токен дзеркала для ПК; створює простір організації, (за бажанням) переносить простір з архіву іншого Hive,
# забирає вендорні правила, збирає перший реліз, запускає Hive і підключає агент Wazuh, якщо він є.
#
#   sudo deploy/install.sh --company <org> --ip <hive-ip> [--import hive-org.tar.gz] [--reset]
#
# Усі паролі й ключі — у /root/hive-install/<компанія>.txt (лише root). Нічого вводити не треба.
set -euo pipefail

IMPORT_KEY="${HIVE_IMPORT_KEY:-}"
COMPANY="" IP="" BIND="" PORT=443 DNS="" FLOOR="v1.0.9" IMPORT="" RESET=0 BUILD=1 FOUR_EYES=0
usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'
Параметри:
  --company NAME     назва організації латиницею (простір Hive), напр. acme               [обов'язково]
  --ip IP            адреса сервера, на якій ПК і адміни відкривають Hive                  [обов'язково]
  --port N           порт HTTPS на сервері (443)
  --bind ADDR        на якій адресі цього сервера слухати (за замовчуванням --ip). Потрібно, коли --ip
                     не належить самому серверу: Hive у контейнері Incus за проксі на адресі VPN хоста
                     (--ip 10.8.0.2 --bind 0.0.0.0) або за NAT / балансувальником
  --dns NAME[,NAME]  імена сервера в DNS для сертифіката (крім hostname)
  --floor vX.Y.Z     версія правил, що вже стоїть на ПК (v1.0.9): перший реліз буде більшим
  --import FILE      архів простору з іншого Hive (Налаштування -> Експорт простору / hive ws export);
                     зашифрований *.enc (hive-org.tar.gz.enc) — з --import-key
  --import-key KEY   пароль зашифрованого архіву
  --no-build         не збирати перший реліз
  --four-eyes        «чотири ока»: публікує не той, хто зібрав
  --reset            СТЕРТИ наявні дані Hive (том hive-data) і встановити заново
EOF
  exit "${1:-0}"
}
while [ $# -gt 0 ]; do
  case "$1" in
    --company) COMPANY="$2"; shift 2 ;;
    --ip) IP="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --bind) BIND="$2"; shift 2 ;;
    --dns) DNS="$2"; shift 2 ;;
    --floor) FLOOR="$2"; shift 2 ;;
    --import) IMPORT="$2"; shift 2 ;;
    --import-key) IMPORT_KEY="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    --four-eyes) FOUR_EYES=1; shift ;;
    --reset) RESET=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "невідомий параметр: $1"; usage 1 ;;
  esac
done

say()  { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '    \033[31m!\033[0m %s\n' "$*"; }
die()  { printf '\n\033[1;31mПОМИЛКА: %s\033[0m\n' "$*" >&2; exit 1; }

[ -n "$COMPANY" ] && [ -n "$IP" ] || usage 1
[[ "$COMPANY" =~ ^[a-z0-9][a-z0-9._-]{0,62}$ ]] || die "--company: маленькі латинські літери, цифри, . _ - (напр. acme)"
[[ "$FLOOR" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--floor: вигляд v1.0.9"
[ -z "$IMPORT" ] || [ -f "$IMPORT" ] || die "--import: немає файлу $IMPORT"

# HIVE_LOCAL=/шлях/до/hive — перевірка скрипта без Docker (дані — у HIVE_DATA); інакше — Docker
LOCAL="${HIVE_LOCAL:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE="$ROOT/deploy/docker-compose.yml"
OUT="${HIVE_INSTALL_DIR:-/root/hive-install}"
CA_DIR="$OUT/ca"
DATA_IN="${HIVE_DATA_IN:-/data}" # тека даних, як її бачить Hive
if [ -z "$LOCAL" ]; then
  [ "$(id -u)" = 0 ] || die "запускайте від root: sudo $0 …"
  command -v docker >/dev/null || die "немає docker"
  docker compose version >/dev/null 2>&1 || die "немає docker compose (пакет docker-compose-plugin)"
fi
command -v openssl >/dev/null || die "немає openssl"
command -v curl >/dev/null || die "немає curl"
umask 077
mkdir -p "$OUT" "$CA_DIR"

# зашифрований архів (у публічному git — лише так): розшифрувати в тимчасову теку
DECRYPTED=""
if [ -n "$IMPORT" ] && [[ "$IMPORT" == *.enc ]]; then
  [ -n "$IMPORT_KEY" ] || die "$IMPORT зашифрований: додайте --import-key ПАРОЛЬ"
  DECRYPTED="$(mktemp -d)"
  HIVE_IMPORT_KEY="$IMPORT_KEY" openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -pass env:HIVE_IMPORT_KEY \
    -in "$IMPORT" -out "$DECRYPTED/ws.tar.gz" 2>/dev/null || { rm -rf "$DECRYPTED"; die "не розшифровано: неправильний --import-key?"; }
  IMPORT="$DECRYPTED/ws.tar.gz"
fi

IMPORT_TMP=""
cleanup() { [ -z "$IMPORT_TMP" ] || rm -rf "$IMPORT_TMP"; [ -z "${DECRYPTED:-}" ] || rm -rf "$DECRYPTED"; }
trap cleanup EXIT

# hive КОМАНДА … — у разовому контейнері; паролі — зі stdin (не в аргументах і не в оточенні)
hive() {
  if [ -n "$LOCAL" ]; then
    HIVE_STDIN_SECRETS=1 "$LOCAL" "$@"
  else
    if [ -n "$IMPORT_TMP" ]; then
      docker compose -f "$COMPOSE" run --rm -T -e HIVE_STDIN_SECRETS=1 -v "$IMPORT_TMP/ws.tar.gz:/import/ws.tar.gz:ro" hive "$@"
    else
      docker compose -f "$COMPOSE" run --rm -T -e HIVE_STDIN_SECRETS=1 hive "$@"
    fi
  fi
}
gen() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$1"; }

# ------------------------------------------------------------------ 1. теки, мережа
say "1/9 Теки і адреса"
if [ -z "$LOCAL" ]; then
  mkdir -p /srv/hive/logs "$ROOT/deploy/tls" "$ROOT/deploy/secrets"
  chown 10001:10001 /srv/hive/logs && chmod 0750 /srv/hive/logs
  # сертифікат читає Hive (uid 10001): umask 077 зробив би теку 0700 root — контейнер падав би по колу
  chown root:10001 "$ROOT/deploy/tls" && chmod 0750 "$ROOT/deploy/tls"
  printf 'HIVE_BIND=%s\nHIVE_PORT=%s\n' "${BIND:-$IP}" "$PORT" > "$ROOT/deploy/.env"
  chmod 0644 "$ROOT/deploy/.env"
  ok "Hive слухатиме ${BIND:-$IP}:$PORT, адреса для ПК і адмінів — https://$IP:$PORT (deploy/.env)"
fi

# ------------------------------------------------------------------ 2. сертифікат
say "2/9 Сертифікат HTTPS"
if [ ! -f "$CA_DIR/hive-ca.crt" ]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=Anthophila Hive CA ($COMPANY)" \
    -keyout "$CA_DIR/ca.key" -out "$CA_DIR/hive-ca.crt" 2>/dev/null
  ok "новий центр сертифікації: $CA_DIR/hive-ca.crt"
else
  ok "центр сертифікації вже є: $CA_DIR/hive-ca.crt"
fi
SAN="IP:$IP,IP:127.0.0.1,DNS:localhost,DNS:$(hostname -s)"
# власна адреса сервера (--bind), якщо вона інша: перевірки на самому сервері звертаються до неї
case "$BIND" in ""|0.0.0.0|"$IP"|127.0.0.1) ;; *) SAN="$SAN,IP:$BIND" ;; esac
[ "$(hostname -f 2>/dev/null || hostname -s)" = "$(hostname -s)" ] || SAN="$SAN,DNS:$(hostname -f)"
for d in ${DNS//,/ }; do SAN="$SAN,DNS:$d"; done
openssl req -newkey rsa:3072 -nodes -subj "/CN=$IP" -keyout "$CA_DIR/server.key" -out "$CA_DIR/server.csr" 2>/dev/null
openssl x509 -req -in "$CA_DIR/server.csr" -CA "$CA_DIR/hive-ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial -days 825 \
  -out "$CA_DIR/server.crt" -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' "$SAN") 2>/dev/null
rm -f "$CA_DIR/server.csr"
if [ -z "$LOCAL" ]; then
  install -o root -g 10001 -m 0440 "$CA_DIR/server.crt" "$ROOT/deploy/tls/cert.pem"
  install -o root -g 10001 -m 0440 "$CA_DIR/server.key" "$ROOT/deploy/tls/key.pem"
fi
ok "сертифікат сервера: $SAN"

# ------------------------------------------------------------------ 3. ключ сервера
say "3/9 Ключ сервера (секрети щоденних задач)"
if [ -z "$LOCAL" ]; then
  if [ ! -s "$ROOT/deploy/secrets/server.key" ]; then
    openssl rand -hex 32 > "$ROOT/deploy/secrets/server.key"
    ok "створено deploy/secrets/server.key"
  else
    ok "вже є deploy/secrets/server.key"
  fi
  chown 10001 "$ROOT/deploy/secrets/server.key" && chmod 0400 "$ROOT/deploy/secrets/server.key"
fi

# ------------------------------------------------------------------ 4. образ
if [ -z "$LOCAL" ]; then
  say "4/9 Образ Docker (перший раз — 5–15 хв)"
  docker compose -f "$COMPOSE" build -q && ok "образ anthophila-hive зібрано"
  users="$(hive user list 2>/dev/null || true)"
  if [ -n "$users" ]; then
    if [ "$RESET" = 1 ]; then
      docker compose -f "$COMPOSE" down -v --remove-orphans
      ok "старі дані Hive стерто (--reset)"
    else
      die "Hive уже встановлено (є користувачі). Щоб стерти все і встановити заново: додайте --reset"
    fi
  fi
else
  say "4/9 Образ — пропущено (HIVE_LOCAL)"
fi

# ------------------------------------------------------------------ 5. паролі, адміністратор, сховище ключів
say "5/9 Паролі, адміністратор, сховище ключів"
ADMIN_PW="$(gen 20)"
KS_PW="$(gen 28)"
MIRROR_TOKEN="$(openssl rand -hex 24)"
printf '%s\n%s\n' "$ADMIN_PW" "$ADMIN_PW" | hive user add --name admin --role admin >/dev/null
ok "користувач admin"
printf '%s\n%s\n' "$KS_PW" "$KS_PW" | hive keystore init >/dev/null
ok "сховище ключів"

# ------------------------------------------------------------------ 6. простір, ключі, ціль, токени
say "6/9 Простір $COMPANY"
hive init --name "$COMPANY" --floor "$FLOOR" >/dev/null
[ "$FOUR_EYES" = 0 ] || warn "«чотири ока» — увімкніть у Налаштуваннях простору (публікує інша людина)"
ok "простір $COMPANY (версія на ПК $FLOOR): база DocScan, вендори, вибір, рішення — з шаблону"
if [ -n "$IMPORT" ]; then
  if [ -n "$LOCAL" ]; then
    hive ws import --ws "$COMPANY" --from "$IMPORT"
  else
    IMPORT_TMP="$(mktemp -d)"; chmod 0755 "$IMPORT_TMP"
    install -m 0644 "$IMPORT" "$IMPORT_TMP/ws.tar.gz"
    hive ws import --ws "$COMPANY" --from /import/ws.tar.gz
  fi
  ok "перенесено з архіву: винятки, критичні й власні правила, тести (старі стрічки, чорний список і лабораторія — пропущено)"
fi
out="$(printf '%s\n' "$KS_PW" | hive key new --ws "$COMPANY" --kind rules --ref "hive:$COMPANY-rules")"
RULES_PUB="$(printf '%s\n' "$out" | grep -o -m1 'ed25519:[A-Za-z0-9+/=]*' || true)"
out="$(printf '%s\n' "$KS_PW" | hive key new --ws "$COMPANY" --kind lists --ref "hive:$COMPANY-lists")"
LISTS_PUB="$(printf '%s\n' "$out" | grep -o -m1 'ed25519:[A-Za-z0-9+/=]*' || true)"
[ -n "$RULES_PUB" ] && [ -n "$LISTS_PUB" ] || die "ключі підпису не створено"
ok "ключ правил $RULES_PUB"
ok "ключ списків $LISTS_PUB"
hive target add --ws "$COMPANY" --id pcs --kind editions-folder --path "$DATA_IN/publish/editions" >/dev/null
printf '%s\n%s\n' "$MIRROR_TOKEN" "$KS_PW" | hive keystore token --ws "$COMPANY" --name mirror-pcs --use read:pcs --allow >/dev/null
ok "ціль pcs (дзеркало для ПК) з токеном читання"

# ------------------------------------------------------------------ 7. правила, перший реліз
say "7/9 Вендорні правила і перший реліз"
REL=""
if hive vendor fetch --ws "$COMPANY" >/dev/null 2>"$OUT/vendor-fetch.log" &&
   hive vendor regenerate --ws "$COMPANY" >/dev/null 2>>"$OUT/vendor-fetch.log"; then
  ok "вендорні джерела забрано, правила згенеровано, бібліотеку проіндексовано"
else
  warn "вендорні джерела не забрано (немає виходу на github.com?) — $OUT/vendor-fetch.log; потім: веб -> Правила джерел -> Завантажити джерела"
  BUILD=0
fi
if [ "$BUILD" = 1 ]; then
  if out="$(printf '%s\n' "$KS_PW" | hive build --ws "$COMPANY" 2>&1)"; then
    printf '%s\n' "$out" > "$OUT/build.log"
    REL="$(printf '%s\n' "$out" | grep -o -m1 'v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*' || true)"
    ok "реліз ${REL:-зібрано}: опублікуйте у вебі (Релізи -> Опублікувати в pcs)"
  else
    printf '%s\n' "$out" > "$OUT/build.log"
    warn "реліз не зібрано — $OUT/build.log (зберіть у вебі: Релізи)"
  fi
fi

# ------------------------------------------------------------------ 8. запуск
URL="https://$IP"; [ "$PORT" = 443 ] || URL="$URL:$PORT"
# перевірки на самому сервері (запуск, hive-health.sh для Wazuh): за проксі / NAT адреса --ip звідси може бути
# недоступна — тоді власна адреса (--bind) або 127.0.0.1 (обидві є в сертифікаті)
CHECK="$IP"
case "$BIND" in ""|"$IP") ;; 0.0.0.0) CHECK=127.0.0.1 ;; *) CHECK="$BIND" ;; esac
CHECK_URL="https://$CHECK"; [ "$PORT" = 443 ] || CHECK_URL="$CHECK_URL:$PORT"
if [ -z "$LOCAL" ]; then
  say "8/9 Запуск"
  docker compose -f "$COMPOSE" up -d >/dev/null
  for i in $(seq 1 30); do
    if [ "$(curl -s --max-time 3 --cacert "$CA_DIR/hive-ca.crt" "$CHECK_URL/healthz" 2>/dev/null)" = ok ]; then break; fi
    sleep 2
  done
  if [ "$(curl -s --max-time 3 --cacert "$CA_DIR/hive-ca.crt" "$CHECK_URL/healthz" 2>/dev/null)" = ok ]; then
    ok "Hive відповідає: $CHECK_URL (для ПК і адмінів — $URL)"
  else
    warn "Hive не відповідає на $CHECK_URL/healthz — docker compose -f deploy/docker-compose.yml logs --tail 30 hive"
  fi
fi

# ------------------------------------------------------------------ 9. Wazuh
say "9/9 Wazuh"
if [ -z "$LOCAL" ]; then
  install -m 0755 "$ROOT/deploy/wazuh/hive-health.sh" /usr/local/bin/hive-health.sh &&
    sed -i "s#https://127.0.0.1/healthz#$CHECK_URL/healthz#; s#/etc/ssl/certs/ca-certificates.crt#$CA_DIR/hive-ca.crt#" /usr/local/bin/hive-health.sh &&
    ok "перевірка /usr/local/bin/hive-health.sh: $(/usr/local/bin/hive-health.sh)" || warn "hive-health.sh не встановлено"
fi
OSSEC=/var/ossec/etc/ossec.conf
if [ -z "$LOCAL" ] && [ -f "$OSSEC" ]; then
  # шукаємо сам шлях журналу: назва «anthophila-hive» може бути іменем агента (WAZUH_AGENT_NAME) — тоді блок
  # не додавався б ніколи
  if grep -q '/srv/hive/logs/security.log' "$OSSEC"; then
    # оновлення з попередньої версії: журнал тепер NDJSON (security.json, log_format json)
    cp -p "$OSSEC" "$OSSEC.bak-hive-$(date +%Y%m%d%H%M%S)"
    perl -0pi -e 's#<log_format>syslog</log_format>(\s*)<location>/srv/hive/logs/security\.log</location>#<log_format>json</log_format>$1<location>/srv/hive/logs/security.json</location>#' "$OSSEC"
    systemctl restart wazuh-agent 2>/dev/null && ok "агент Wazuh переведено на /srv/hive/logs/security.json (json)" ||
      warn "оновлено $OSSEC, але wazuh-agent не перезапустився — перевірте"
  elif grep -q '/srv/hive/logs/security.json' "$OSSEC"; then
    ok "агент Wazuh уже налаштований"
  else
    cp -p "$OSSEC" "$OSSEC.bak-hive-$(date +%Y%m%d%H%M%S)"
    block="$(sed -n '/<localfile>/,/<\/localfile>/p' "$ROOT/deploy/wazuh/ossec-agent.conf.xml")"
    awk -v b="<ossec_config>\n$block\n</ossec_config>" '{print} END{print b}' "$OSSEC" > "$OSSEC.new" && mv "$OSSEC.new" "$OSSEC"
    chown root:wazuh "$OSSEC" 2>/dev/null || true
    systemctl restart wazuh-agent 2>/dev/null && ok "агент Wazuh читає /srv/hive/logs/security.json і перевіряє Hive щохвилини" ||
      warn "додано в $OSSEC, але wazuh-agent не перезапустився — перевірте"
  fi
  warn "на МЕНЕДЖЕРІ Wazuh: deploy/wazuh/anthophila-hive_decoders.xml -> /var/ossec/etc/decoders/, anthophila-hive_rules.xml -> /var/ossec/etc/rules/, перезапуск wazuh-manager"
else
  warn "агента Wazuh на цьому сервері немає — docs/DEPLOY.md, розділ 8"
fi

# ------------------------------------------------------------------ підсумок
CRED="$OUT/$COMPANY.txt"
cat > "$CRED" <<EOF
Anthophila Hive — $COMPANY ($(date -u +%Y-%m-%dT%H:%MZ))
Зберігайте в KeePass організації, потім цей файл можна видалити.

ВЕБ
  адреса                  $URL/
  вхід                    admin
  пароль                  $ADMIN_PW
  пароль сховища ключів   $KS_PW      (підпис релізів, ключі, токени)

СЕРТИФІКАТ
  центр сертифікації      $CA_DIR/hive-ca.crt   -> на ПК «Довірені кореневі центри сертифікації» (GPO)
  ключ центру             $CA_DIR/ca.key        (нікому; потрібен для нового сертифіката сервера)

ПК (DocScan -> Оновлення)
  програма               з релізів GitHub (mode github)
  правила: дзеркало       https://pc:$MIRROR_TOKEN@${URL#https://}/mirror/pcs/nocrit
                          (токен — пароль в адресі; з критичними правилами — /full замість /nocrit)
  винятки: дзеркало       $URL/mirror/pcs/lists
  винятки: токен          $MIRROR_TOKEN
  ключ організації        $RULES_PUB      (Правила -> «Ключі організації»; updater.json extra_public_keys)
  ключ списків            $LISTS_PUB      (Винятки -> «Ключі списків»; updater.json lists.public_keys)
  сертифікат на ПК        Import-Certificate -FilePath hive-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
  скрипт для ПК           $OUT/$COMPANY-pc-setup.ps1
                          (сертифікат, адреси, токен, ключі — уже всередині; на ПК від адміністратора:
                           powershell -ExecutionPolicy Bypass -File $COMPANY-pc-setup.ps1)
  докладно                docs/MIRROR.md

ДАЛІ
  1. Відкрийте $URL/ -> Релізи -> ${REL:-зберіть реліз} -> Опублікувати в pcs.
  2. Винятки -> Опублікувати -> pcs (whitelist.json; якщо винятків немає — можна пропустити).
  3. Профіль -> увімкніть одноразові коди (TOTP) для admin.
EOF
chmod 0600 "$CRED"
# скрипт для ПК: шаблон deploy/pc/hive-pc-setup.ps1 з усіма значеннями (у ньому токен читання — лише root / GPO)
"$ROOT/deploy/pc/make-pc-setup.sh" --url "$URL" --token "$MIRROR_TOKEN" --rules-key "$RULES_PUB" --lists-key "$LISTS_PUB" \
  --ca "$CA_DIR/hive-ca.crt" --out "$OUT/$COMPANY-pc-setup.ps1" >/dev/null || warn "скрипт для ПК не створено (deploy/pc/make-pc-setup.sh)"
say "Готово"
# паролі й токени — лише у файлі (термінал потрапляє в історію, журнали сесій і записи екрана)
grep -v -E 'пароль|токен|token|:[^ ]*@' "$CRED"
printf '\n\033[1mПаролі, токени і все вище — у %s (лише root): sudo cat %s\033[0m\n' "$CRED" "$CRED"
