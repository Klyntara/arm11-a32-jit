#!/bin/sh
# Compila benchjit7-gl: el mismo emulador, dibujando con la GPU (OpenGL ES). Enlazado dinamico y con el compilador
# del SDK de webOS, porque las librerias de la Mali usan la convencion softfp.
# Uso: ./build-gl.sh          (CC=/ruta/al/arm-webos-linux-gnueabi-gcc ./build-gl.sh si no lo encuentra)
set -eu
cd "$(dirname "$0")"
CC="${CC:-}"
if [ -z "$CC" ]; then
  for c in "$HOME"/webos-sdk/arm-webos-linux-gnueabi*/bin/arm-webos-linux-gnueabi-gcc \
           "$HOME"/webos-ds/arm-webos-linux-gnueabi*/bin/arm-webos-linux-gnueabi-gcc; do
    if [ -x "$c" ]; then CC="$c"; break; fi
  done
fi
[ -n "$CC" ] || { echo "No encuentro el SDK de webOS; ejecuta: CC=/ruta/al/arm-webos-linux-gnueabi-gcc ./build-gl.sh" >&2; exit 1; }
echo "Compilador: $CC"
"$CC" -O3 -pthread -ffp-contract=off -fno-math-errno -marm -march=armv7-a -mtune=cortex-a53 -mfpu=neon -mfloat-abi=softfp \
    -DPICA_GL -o benchjit7-gl arm11jit7.c -lm -ldl
echo "OK  benchjit7-gl"
