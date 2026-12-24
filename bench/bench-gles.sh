#!/bin/sh
# Compila glesbench.c con el compilador del SDK de webOS, lo sube al TV por SSH y lo ejecuta. Se ejecuta en la VPS.
# Uso: ./bench-gles.sh          (CC=/ruta/al/arm-webos-linux-gnueabi-gcc ./bench-gles.sh si no lo encuentra)
# Variables opcionales: TV_PORT (2222) TV_KEY (~/.ssh/webos_tv) TV_HOST (127.0.0.1) TV_DIR (/tmp/glesbench)
set -eu
cd "$(dirname "$0")"

CC="${CC:-}"
if [ -z "$CC" ]; then
  for c in "$HOME"/webos-sdk/arm-webos-linux-gnueabi*/bin/arm-webos-linux-gnueabi-gcc \
           "$HOME"/webos-ds/arm-webos-linux-gnueabi*/bin/arm-webos-linux-gnueabi-gcc; do
    if [ -x "$c" ]; then CC="$c"; break; fi
  done
fi
[ -n "$CC" ] || { echo "No encuentro el SDK de webOS; ejecuta: CC=/ruta/al/arm-webos-linux-gnueabi-gcc ./bench-gles.sh" >&2; exit 1; }
echo "Compilador: $CC"
"$CC" -O2 -o glesbench glesbench.c -ldl

PORT="${TV_PORT:-2222}"
KEY="${TV_KEY:-$HOME/.ssh/webos_tv}"
HOST="${TV_HOST:-127.0.0.1}"
DIR="${TV_DIR:-/tmp/glesbench}"
tv() { ssh -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes "root@$HOST" "$@"; }

tv "mkdir -p '$DIR' && cat > '$DIR/glesbench' && chmod +x '$DIR/glesbench'" < glesbench
tv "
for d in /tmp/xdg /run/xdg /run/user/0 /tmp; do
  S=\$(ls \"\$d\" 2>/dev/null | grep '^wayland-' | grep -v lock | head -1)
  if [ -n \"\$S\" ]; then export XDG_RUNTIME_DIR=\"\$d\"; export WAYLAND_DISPLAY=\"\$S\"; break; fi
done
'$DIR/glesbench'
"
