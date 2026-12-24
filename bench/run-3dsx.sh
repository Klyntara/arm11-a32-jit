#!/bin/sh
# Ejecuta programas .3dsx con el mini-kernel: primero en el arnes de la VPS (x86) y despues en la CPU del TV.
# En cada ejecucion el interprete de referencia y el traductor corren el mismo programa con el mismo kernel y
# se comparan la salida de depuracion, el estado del kernel, la RAM y los datos del programa.
# Uso: ./run-3dsx.sh ../tests/guest3dsx/out/*.3dsx
# Variables opcionales: TV_PORT (2222) TV_KEY (~/.ssh/webos_tv) TV_HOST (127.0.0.1) TV_DIR (/tmp/arm11bench)
set -eu
[ "$#" -ge 1 ] || { echo "Uso: ./run-3dsx.sh programa.3dsx [mas.3dsx ...]" >&2; exit 1; }
ABS=""
for e in "$@"; do ABS="$ABS $(cd "$(dirname "$e")" && pwd)/$(basename "$e")"; done
cd "$(dirname "$0")"

PORT="${TV_PORT:-2222}"; KEY="${TV_KEY:-$HOME/.ssh/webos_tv}"; HOST="${TV_HOST:-127.0.0.1}"; DIR="${TV_DIR:-/tmp/arm11bench}"
tv() { ssh -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes "root@$HOST" "$@"; }

ARGS=""
for e in $ABS; do ARGS="$ARGS --3dsx $e"; done

echo "== Arnes en la VPS (x86)"
gcc -O2 -pthread -ffp-contract=off -fno-math-errno -o /tmp/benchjit7_host arm11jit7.c -lm
SDDIR=/tmp/arm11sdmc /tmp/benchjit7_host $ARGS --no-native || true

if [ ! -f benchjit7 ]; then echo "Falta benchjit7 (ARM): ejecuta ./build-bench.sh" >&2; exit 1; fi
echo
echo "== Subiendo a la TV"
tv "mkdir -p '$DIR'"
tv "cat > '$DIR/benchjit7' && chmod +x '$DIR/benchjit7'" < benchjit7
TVARGS=""
for e in $ABS; do
  b="$(basename "$e")"
  tv "cat > '$DIR/$b'" < "$e"
  TVARGS="$TVARGS --3dsx $DIR/$b"
done
echo "== Ejecutando en la TV (arnes y CPU real)"
tv "SDDIR='$DIR/sdmc' '$DIR/benchjit7' $TVARGS"
