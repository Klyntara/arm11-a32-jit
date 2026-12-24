#!/bin/sh
# Compila los programas de tests/libctru con devkitARM + libctru y los convierte a .3dsx con 3dsxtool.
set -eu
cd "$(dirname "$0")"
export DEVKITPRO="${DEVKITPRO:-/opt/devkitpro}" DEVKITARM="${DEVKITARM:-/opt/devkitpro/devkitARM}"
[ -x "$DEVKITARM/bin/arm-none-eabi-gcc" ] || { echo "Falta devkitARM: ejecuta ../../tools/install-devkitpro.sh" >&2; exit 1; }
DXT=""
for c in "$DEVKITPRO/tools/bin/3dsxtool" "$DEVKITARM/bin/3dsxtool" "$(command -v 3dsxtool 2>/dev/null || true)"; do [ -n "$c" ] && [ -x "$c" ] && { DXT="$c"; break; }; done
[ -n "$DXT" ] || { echo "Falta 3dsxtool (paquete 3dstools). Ver tools/build-3dstools.sh" >&2; exit 1; }
mkdir -p out
# datos de prueba del RomFS (100000 bytes; no se guardan en git)
mkdir -p files_romfs/sub
python3 -I -c "open('files_romfs/sub/datos.bin','wb').write(bytes((i*7+i//256)&255 for i in range(100000)))"
python3 -I -c "open('out/vacio.smdh','wb').write(b'SMDH'+bytes(0x36C0-4))"
FLAGS="-g -O2 -Wall -mword-relocations -ffunction-sections -march=armv6k -mtune=mpcore -mfloat-abi=hard -mtp=soft -I$DEVKITPRO/libctru/include -D__3DS__"
for t in *.c; do
  n="${t%.c}"
  "$DEVKITARM/bin/arm-none-eabi-gcc" $FLAGS -specs=3dsx.specs -o "out/$n.elf" "$t" -L"$DEVKITPRO/libctru/lib" -lctru -lm
  # carpeta <programa>_romfs: RomFS. 3dsxtool falla con --romfs si no hay tambien --smdh: se le da uno vacio
  ROMFS=""; [ -d "${n}_romfs" ] && ROMFS="--smdh=out/vacio.smdh --romfs=${n}_romfs"
  "$DXT" "out/$n.elf" "out/$n.3dsx" $ROMFS
  echo "OK  out/$n.3dsx"
done
echo "Para ejecutar: cd ../../bench && ./run-3dsx.sh ../tests/libctru/out/hello.3dsx"
