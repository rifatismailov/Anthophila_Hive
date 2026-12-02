#!/bin/sh
# Перевірка Hive для агента Wazuh (localfile command, раз на хвилину): UP | DEGRADED | DOWN.
# /healthz — без входу: 200 ok, 503 — дзеркало несправне; нічого / інше — Hive не відповідає.
# HIVE_URL і HIVE_CA можна змінити (CA організації, що підписав сертифікат Hive).
URL="${HIVE_URL:-https://127.0.0.1/healthz}"
CA="${HIVE_CA:-/etc/ssl/certs/ca-certificates.crt}"
code=$(curl -s --max-time 10 --cacert "$CA" -o /dev/null -w '%{http_code}' "$URL" 2>/dev/null)
case "$code" in
  200) echo "UP" ;;
  503) echo "DEGRADED http=503" ;;
  *)   echo "DOWN http=${code:-none}" ;;
esac
