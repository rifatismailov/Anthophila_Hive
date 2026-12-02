#!/usr/bin/env bash
# Готовий скрипт для ПК з DocScan: шаблон hive-pc-setup.ps1 з адресою Hive, токеном читання дзеркала, ключами
# правил і списків і сертифікатом центру всередині. install.sh викликає його сам; на вже встановленому сервері:
#
#   sudo deploy/pc/make-pc-setup.sh --company fortuna
#
# значення беруться з /root/hive-install/<компанія>.txt і /root/hive-install/ca/hive-ca.crt (або задаються явно:
# --url --token --rules-key --lists-key --ca --out). Результат — /root/hive-install/<компанія>-pc-setup.ps1 (0600):
# у ньому токен читання, тож класти лише туди, звідки його беруть комп'ютери / адміністратори (GPO, SCCM).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DIR="${HIVE_INSTALL_DIR:-/root/hive-install}"
CO="" URL="" TOK="" RK="" LK="" CA="" OUTF="" NOTOK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --company)   CO="$2"; shift 2 ;;
    --url)       URL="$2"; shift 2 ;;
    --token)     TOK="$2"; shift 2 ;;
    --rules-key) RK="$2"; shift 2 ;;
    --lists-key) LK="$2"; shift 2 ;;
    --ca)        CA="$2"; shift 2 ;;
    --out)       OUTF="$2"; shift 2 ;;
    --no-token)  NOTOK=1; shift ;;   # без токена (копія для git): скрипт спитає його на ПК
    -h|--help)   sed -n 2,9p "$0"; exit 0 ;;
    *) echo "невідомий параметр: $1" >&2; exit 2 ;;
  esac
done
CRED="$DIR/$CO.txt"
field() { [ -n "$CO" ] && [ -f "$CRED" ] && grep "$1" "$CRED" | grep -oE "$2" | head -n1 || true; }
[ -n "$URL" ] || URL="$(field '^  адреса ' 'https://[^/ ]+')"
[ -n "$TOK" ] || [ -n "$NOTOK" ] || TOK="$(field 'токен' '[0-9a-f]{40,}')"
[ -n "$RK" ]  || RK="$(field 'ключ організації' 'ed25519:[A-Za-z0-9+/=]+')"
[ -n "$LK" ]  || LK="$(field 'ключ списків' 'ed25519:[A-Za-z0-9+/=]+')"
[ -n "$CA" ]  || CA="$DIR/ca/hive-ca.crt"
[ -n "$OUTF" ] || OUTF="$DIR/${CO:-hive}-pc-setup.ps1"
[ -n "$NOTOK" ] && TOK="__TOKEN__"
for v in URL TOK RK LK; do
  [ -n "${!v}" ] || { echo "не знайдено $v (у $CRED немає; задайте --url / --token / --rules-key / --lists-key)" >&2; exit 1; }
done
[ -f "$CA" ] || { echo "немає сертифіката центру: $CA (--ca)" >&2; exit 1; }
(umask 077; awk -v url="$URL" -v tok="$TOK" -v rk="$RK" -v lk="$LK" -v ca="$CA" '
  function rep(s, a, b,   o, i) { o = ""; while ((i = index(s, a)) > 0) { o = o substr(s, 1, i - 1) b; s = substr(s, i + length(a)) }; return o s }
  $0 == "__CA_PEM__" { while ((getline l < ca) > 0) { sub(/\r$/, "", l); print l }; next }
  { $0 = rep($0, "__HIVE_URL__", url); $0 = rep($0, "__TOKEN__", tok); $0 = rep($0, "__RULES_KEY__", rk); $0 = rep($0, "__LISTS_KEY__", lk); print }
' "$HERE/hive-pc-setup.ps1" > "$OUTF")
if grep -v '__TOKEN__' "$OUTF" | grep -q '__[A-Z_]*__'; then echo "у $OUTF лишилися незаповнені значення" >&2; exit 1; fi
echo "$OUTF"
echo "  Hive $URL · правила ${RK:0:20}… · списки ${LK:0:20}… · CA $(openssl x509 -in "$CA" -noout -subject 2>/dev/null | sed 's/^subject= *//')"
echo "  на ПК (PowerShell від адміністратора): powershell -ExecutionPolicy Bypass -File $(basename "$OUTF")"
