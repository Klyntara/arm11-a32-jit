#!/bin/sh
# Compila los programas de prueba para el ARM11 (ARMv6K, modo ARM) como ELF estaticos sin libc.
# Codigo en 0x00100000 y datos en 0x08000000 (el mapa de memoria del traductor).
# Uso: ./build.sh            (CC=/ruta/al/gcc-arm ./build.sh si no usas arm-linux-gnueabihf-gcc)
set -eu
cd "$(dirname "$0")"
CC="${CC:-arm-linux-gnueabihf-gcc}"
mkdir -p out
BASE="-O2 -marm -march=armv6k -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-pic -nostdlib -static"
LINK="-Wl,-Ttext=0x00100000 -Wl,-Tdata=0x08000000 -Wl,--build-id=none -Wl,-z,max-page-size=4096"
for t in t_*.c; do
  n="${t%.c}"
  case "$n" in
    t_fp*)   # coma flotante: VFPv2 del ARM11 (16 registros de doble precision)
      if "$CC" $BASE -ffp-contract=off -fno-math-errno -mfloat-abi=hard -mfpu=vfp $LINK -o "out/$n.elf" "$t" rt.c; then echo "OK  out/$n.elf"; else echo "FALLO $n" >&2; fi ;;
    *)
      if "$CC" $BASE -mfloat-abi=soft $LINK -o "out/$n.elf" "$t" rt.c 2>/dev/null \
         || "$CC" $BASE -mfloat-abi=hard -mfpu=vfp $LINK -o "out/$n.elf" "$t" rt.c; then
        echo "OK  out/$n.elf"
      else
        echo "FALLO $n" >&2
      fi ;;
  esac
done
echo "Para ejecutarlos: cd ../../bench && ./run-elf.sh ../tests/guest/out/*.elf"
