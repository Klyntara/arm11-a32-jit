#!/bin/sh
# Instala el visor (si hace falta), lo abre en el TV y ejecuta un .3dsx mostrando sus pantallas.
# Uso: ./run-video.sh programa.3dsx        (antes: ../bench/build-bench.sh y ./build-viewer.sh)
# Con GL=1 usa ../bench/benchjit7-gl (dibuja con la GPU del TV; antes: ../bench/build-gl.sh).
# La SD emulada esta en el TV en TV_SD (/media/developer/arm11-sdmc). SD_COPIAR=carpeta copia su contenido antes.
# Variables opcionales: PICA_GL (0 = software) PICA_VJIT (0 = vertex shader interpretado) DEVICE (webos) TV_PORT (2222) TV_KEY (~/.ssh/webos_tv) TV_HOST (127.0.0.1) TV_DIR (/tmp/arm11bench)
set -eu
[ "$#" -eq 1 ] || { echo "Uso: ./run-video.sh programa.3dsx" >&2; exit 1; }
PROG="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
cd "$(dirname "$0")"
ID=com.india.arm11view
DEVICE="${DEVICE:-webos}"; PORT="${TV_PORT:-2222}"; KEY="${TV_KEY:-$HOME/.ssh/webos_tv}"; HOST="${TV_HOST:-127.0.0.1}"; DIR="${TV_DIR:-/tmp/arm11bench}"
SD="${TV_SD:-/media/developer/arm11-sdmc}"             # tarjeta SD emulada (se conserva entre reinicios)
SELF="$(basename "$PROG" | tr -c 'A-Za-z0-9._\n-' '_')"
tv() { ssh -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes "root@$HOST" "$@"; }
BIN=../bench/benchjit7; MAKE=build-bench.sh
if [ "${GL:-0}" = 1 ]; then BIN=../bench/benchjit7-gl; MAKE=build-gl.sh; fi
[ -f "$BIN" ] || { echo "Falta $BIN: ejecuta ../bench/$MAKE" >&2; exit 1; }
IPK="$(ls -t out/*.ipk 2>/dev/null | head -n1)"
[ -n "$IPK" ] || { echo "Falta el .ipk: ejecuta ./build-viewer.sh" >&2; exit 1; }

ares-install --device "$DEVICE" "$IPK"
APPDIR="$(tv "find /media/developer/apps /media/cryptofs/apps -type d -name $ID 2>/dev/null | head -n1")"
[ -n "$APPDIR" ] || { echo "No encuentro la carpeta de $ID en el TV" >&2; exit 1; }
echo "App en el TV: $APPDIR"

tv "mkdir -p '$DIR'"
tv "cat > '$DIR/benchjit7' && chmod +x '$DIR/benchjit7'" < "$BIN"
tv "cat > '$DIR/video.3dsx'" < "$PROG"
tv "mkdir -p '$SD/3ds'"
if [ -n "${SD_COPIAR:-}" ]; then tar -C "$SD_COPIAR" -cf - . | tv "tar -C '$SD' -xf -"; fi   # copia una carpeta a la SD
ares-launch --device "$DEVICE" "$ID"
sleep 3
# el driver de la GPU quiere saber donde esta el compositor
tv "for d in /tmp/xdg /run/xdg /run/user/0 /tmp; do S=\$(ls \$d 2>/dev/null | grep '^wayland-' | grep -v lock | head -1); if [ -n \"\$S\" ]; then export XDG_RUNTIME_DIR=\$d WAYLAND_DISPLAY=\$S; break; fi; done
    SDDIR='$SD' SELFNAME='$SELF' PICA_GL=${PICA_GL:-1} PICA_VJIT=${PICA_VJIT:-1} LIVE=${LIVE:-1} VIDEO='$APPDIR/screen.fb' '$DIR/benchjit7' --only-native --3dsx '$DIR/video.3dsx'"
echo "Atras cierra el visor y detiene el programa. Controles en tv/CONTROLES.md"
