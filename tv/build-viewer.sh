#!/bin/sh
# Compila el visor con el SDK cross de webOS (el que trae SDL2) y crea el .ipk.
# Uso: ./build-viewer.sh            busca el compilador solo
#      CC=/ruta/al/arm-webos-...-gcc ./build-viewer.sh
set -eu
cd "$(dirname "$0")"
has_sdl() { echo '#include <SDL2/SDL.h>' | "$1" -E -x c - >/dev/null 2>&1; }
if [ -z "${CC:-}" ]; then
  for c in $(find "$HOME" /opt -maxdepth 7 \( -type f -o -type l \) -name 'arm-*webos*-gcc' 2>/dev/null); do
    if has_sdl "$c"; then CC="$c"; break; fi
  done
fi
if [ -z "${CC:-}" ] || ! has_sdl "$CC"; then
  echo "No encuentro un compilador de webOS con SDL2. Compiladores ARM que veo:" >&2
  find "$HOME" /opt -maxdepth 7 -name 'arm-*-gcc' 2>/dev/null >&2 || true
  echo "Vuelve a lanzarlo con CC=/ruta/al/gcc ./build-viewer.sh" >&2
  exit 1
fi
echo "Compilador: $CC"
rm -rf out/app && mkdir -p out/app
"$CC" -O2 -Wall -o out/app/viewer viewer/viewer.c -lSDL2
cp viewer/appinfo.json viewer/icon.png out/app/
ares-package out/app -o out --no-minify
ls -l out/*.ipk
