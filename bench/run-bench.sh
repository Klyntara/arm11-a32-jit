#!/bin/sh
# Sube los benchmarks al TV por SSH (sin scp) y los ejecuta.
# Se ejecuta en la VPS, donde tienes la clave ~/.ssh/webos_tv y el tunel al TV.
#
# Uso:   ./run-bench.sh [segundos_por_pasada] [binarios]
#        ej.: ./run-bench.sh 1.0 benchjit2     (hito 2 del traductor, es el de por defecto)
#             ./run-bench.sh 1.0 benchjit3          (fuzzer diferencial del hito 3a)
#             ./run-bench.sh 1.0 benchjit3b         (hito 3b: bloques, programas aleatorios y fibonacci)
#             EXTRA="--mode prog --ptrials 100000" ./run-bench.sh 1.0 benchjit3b
#             EXTRA="--trials 300000 --seed 7" ./run-bench.sh 1.0 benchjit3
#             ./run-bench.sh 1.0 "bench-arm benchjit benchjit2"
# Variables opcionales: TV_PORT (2222) TV_KEY (~/.ssh/webos_tv) TV_HOST (127.0.0.1)
#                       TV_DIR (/tmp/arm11bench, esta en tmpfs: no desgasta la flash)
# Si /tmp no deja ejecutar (noexec), prueba: TV_DIR=/media/developer/temp/arm11bench
set -eu
cd "$(dirname "$0")"

PORT="${TV_PORT:-2222}"
KEY="${TV_KEY:-$HOME/.ssh/webos_tv}"
HOST="${TV_HOST:-127.0.0.1}"
DIR="${TV_DIR:-/tmp/arm11bench}"
SECS="${1:-1.0}"
EXTRA="${EXTRA:-}"   # argumentos extra para el binario, p. ej. EXTRA="--trials 300000 --seed 7"
BINS="${2:-benchjit2}"

tv() { ssh -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes "root@$HOST" "$@"; }

echo "== Estado de la CPU del TV"
tv 'echo "freq actual: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null) kHz"; echo "max permitido: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq 2>/dev/null) kHz"; echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null)"'

found=0
for b in $BINS; do
  [ -f "$b" ] || continue
  found=1
  echo
  echo "== Subiendo $b a $DIR"
  tv "mkdir -p '$DIR' && cat > '$DIR/$b' && chmod +x '$DIR/$b'" < "$b"
  echo "== Ejecutando $b"
  tv "'$DIR/$b' $SECS $EXTRA"
done

if [ "$found" -eq 0 ]; then
  echo "No hay binarios. Ejecuta primero ./build-bench.sh" >&2
  exit 1
fi
