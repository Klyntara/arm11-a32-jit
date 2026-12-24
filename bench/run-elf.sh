#!/bin/sh
# Ejecuta programas ELF compilados para el ARM11 (ver ../tests/guest/build.sh) comparando el interprete de
# referencia con el traductor: primero en el arnes de la VPS (x86) y despues en la CPU del TV.
# Uso: ./run-elf.sh ../tests/guest/out/*.elf
# Variables opcionales: TV_PORT (2222) TV_KEY (~/.ssh/webos_tv) TV_HOST (127.0.0.1) TV_DIR (/tmp/arm11bench)
set -eu
[ "$#" -ge 1 ] || { echo "Uso: ./run-elf.sh programa.elf [mas.elf ...]" >&2; exit 1; }
ABS=""
for e in "$@"; do ABS="$ABS $(cd "$(dirname "$e")" && pwd)/$(basename "$e")"; done
cd "$(dirname "$0")"

PORT="${TV_PORT:-2222}"; KEY="${TV_KEY:-$HOME/.ssh/webos_tv}"; HOST="${TV_HOST:-127.0.0.1}"; DIR="${TV_DIR:-/tmp/arm11bench}"
tv() { ssh -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes "root@$HOST" "$@"; }

ARGS=""
for e in $ABS; do ARGS="$ARGS --elf $e"; done

echo "== Arnes en la VPS (x86)"
gcc -O2 -ffp-contract=off -fno-math-errno -o /tmp/benchjit6_host arm11jit6.c -lm
/tmp/benchjit6_host $ARGS --no-native || true

if [ ! -f benchjit6 ]; then echo "Falta benchjit6 (ARM): ejecuta ./build-bench.sh" >&2; exit 1; fi
echo
echo "== Subiendo a la TV"
tv "mkdir -p '$DIR'"
tv "cat > '$DIR/benchjit6' && chmod +x '$DIR/benchjit6'" < benchjit6
TVARGS=""
for e in $ABS; do
  b="$(basename "$e")"
  tv "cat > '$DIR/$b'" < "$e"
  TVARGS="$TVARGS --elf $DIR/$b"
done
echo "== Ejecutando en la TV (arnes y CPU real)"
tv "'$DIR/benchjit6' $TVARGS"
