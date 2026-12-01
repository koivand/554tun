#!/usr/bin/env bash
# Развёртывание сервера rtspcloak на Ubuntu. Запуск: sudo ./install.sh
# Переменные: PSK=... PORT=554 CIPHER=...  (всё необязательно)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-554}"
BIN=/opt/rtspcloak/rtspcloak

[[ $EUID -eq 0 ]] || { echo "запустите через sudo"; exit 1; }
mkdir -p /opt/rtspcloak

# ChaCha-версию можно собрать только из исходников (нужен Go + интернет).
# Если Go есть — собираем полную версию, иначе берём готовый AES-бинарник.
if command -v go >/dev/null 2>&1 && [[ -d "$HERE/../core" ]]; then
  echo "Собираю из исходников (с chacha20)…"
  ( cd "$HERE/../core" && go build -o "$BIN" ./cmd/rtspcloak )
  CIPHER="${CIPHER:-chacha20-ietf-poly1305}"
else
  echo "Go не найден — ставлю готовый бинарник (шифры: aes-128/256-gcm)."
  install -m 0755 "$HERE/rtspcloak" "$BIN"
  CIPHER="${CIPHER:-aes-256-gcm}"
fi

if [[ -z "${PSK:-}" ]]; then
  PSK=$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 32)
  echo "Сгенерирован PSK: $PSK"
fi

cat > /etc/rtspcloak.env <<EOF
PSK=$PSK
PORT=$PORT
CIPHER=$CIPHER
EOF
chmod 600 /etc/rtspcloak.env

install -m 0644 "$HERE/rtspcloak-server.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rtspcloak-server

echo
echo "Готово. Порт $PORT, шифр $CIPHER, шейпинг под камеру включён."
echo "В клиенте укажите:"
echo "   Сервер: $(curl -s --max-time 3 ifconfig.me 2>/dev/null || echo ВАШ_IP):$PORT"
echo "   PSK:    $PSK"
echo "   Шифр:   $CIPHER   (должен совпадать)"
echo "Статус: systemctl status rtspcloak-server"
