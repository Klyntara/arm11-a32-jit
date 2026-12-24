#!/bin/sh
# Compila los programas de prueba del mini-kernel (ARMv6K, sin libc) y los convierte a .3dsx.
# Compilador: CC=... ./build.sh  |  arm-linux-gnueabihf-gcc  |  clang (con --target=arm-none-eabi y lld)
set -eu
cd "$(dirname "$0")"
mkdir -p out
if [ -n "${CC:-}" ]; then :
elif command -v arm-linux-gnueabihf-gcc >/dev/null 2>&1; then CC=arm-linux-gnueabihf-gcc
elif command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1; then CC="clang --target=arm-none-eabi -fuse-ld=lld"
else echo "No encuentro un compilador ARM (define CC=...)" >&2; exit 1; fi
BASE="-O2 -marm -march=armv6k -mfloat-abi=soft -ffreestanding -fno-builtin -fno-pic -fno-pie -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables -nostdlib -static"
LINK="-Wl,-T,link.ld -Wl,--emit-relocs -Wl,--build-id=none"
for t in k_*.c; do
  n="${t%.c}"
  # shellcheck disable=SC2086
  # k_thumb: el fichero de la prueba en Thumb, el runtime (_start) sigue en ARM
  if [ "$n" = "k_thumb" ]; then
    $CC $BASE -mthumb -c -o "out/$n.o" "$t" && $CC $BASE -mthumb -c -o out/krt.o krt.c && $CC $BASE $LINK -o "out/$n.elf" "out/$n.o" out/krt.o && python3 -I mk3dsx.py "out/$n.elf" "out/$n.3dsx" && echo "OK  out/$n.3dsx" || echo "FALLO $n" >&2
    continue
  fi
  if $CC $BASE $LINK -o "out/$n.elf" "$t" krt.c && python3 -I mk3dsx.py "out/$n.elf" "out/$n.3dsx"; then echo "OK  out/$n.3dsx"; else echo "FALLO $n" >&2; fi
done
echo "Para ejecutarlos: cd ../../bench && ./run-3dsx.sh ../tests/guest3dsx/out/*.3dsx"
