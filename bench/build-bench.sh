#!/bin/sh
# Compila los benchmarks para el TV (ARMv7 de 32 bits) con tu SDK cruzado de webOS.
# Genera: bench-arm y bench-thumb (interprete), benchjit (hito 1), benchjit2 (hito 2), benchjit3 (3a, fuzzer),
#         benchjit3b (3b, bloques), benchjit4 (hito 4, ELF) benchjit5 (hito 5, VFP), benchjit6 (hito 6, sistema)
#         y benchjit7 (hito 7, mini-kernel y .3dsx).
#
# Uso:   ./build-bench.sh
#        CC=/ruta/al/arm-...-gcc ./build-bench.sh      (si no lo encuentra solo)
set -eu
cd "$(dirname "$0")"

CC="${CC:-}"
if [ -z "$CC" ]; then
  for c in arm-webos-linux-gnueabi-gcc arm-webos-linux-gnueabihf-gcc \
           arm-linux-gnueabihf-gcc arm-linux-gnueabi-gcc arm-none-linux-gnueabihf-gcc; do
    if command -v "$c" >/dev/null 2>&1; then CC="$c"; break; fi
  done
fi
if [ -z "$CC" ]; then
  echo "No encuentro el compilador cruzado." >&2
  echo "Ejecuta:  CC=/ruta/al/arm-...-gcc ./build-bench.sh" >&2
  echo "Pista para localizarlo:  grep -rhoE '[A-Za-z0-9_./-]*gnueabi[A-Za-z0-9_-]*gcc' ~/webos-ds | sort -u" >&2
  exit 1
fi
echo "Compilador: $CC"

# build SALIDA FUENTE MODO  -> prueba varias combinaciones de flags hasta que una compile
build() {
  out="$1"; src="$2"; mode="$3"
  for cpu in "-mcpu=cortex-a55" "-march=armv7-a -mtune=cortex-a53" "-march=armv7-a"; do
    for link in "-static" ""; do
      # shellcheck disable=SC2086
      if "$CC" -O3 -pthread -ffp-contract=off -fno-math-errno $mode $cpu ${EXTRA_CFLAGS:-} -o "$out" "$src" -lm $link 2>/dev/null; then
        echo "OK  $out  (flags: $mode $cpu $link)"
        return 0
      fi
    done
  done
  echo "FALLO  $out; ultimo error del compilador:" >&2
  # shellcheck disable=SC2086
  "$CC" -O3 -pthread -ffp-contract=off -fno-math-errno $mode -march=armv7-a -o "$out" "$src" -lm >&2 || true
  return 1
}

ok=0
build bench-arm   arm11bench.c -marm   && ok=1 || true
build bench-thumb arm11bench.c -mthumb && ok=1 || true
build benchjit    arm11jit.c   -marm   && ok=1 || true
build benchjit2   arm11jit2.c  -marm   && ok=1 || true
build benchjit3   arm11jit3.c  -marm   && ok=1 || true
build benchjit3b  arm11jit3b.c -marm   && ok=1 || true
build benchjit4   arm11jit4.c  -marm   && ok=1 || true
build benchjit5   arm11jit5.c  -marm   && ok=1 || true
build benchjit6   arm11jit6.c  -marm   && ok=1 || true
build benchjit7   arm11jit7.c  -marm   && ok=1 || true

[ "$ok" -eq 1 ] || exit 1
echo "Listo. Hito 2: ./run-bench.sh 1.0 benchjit2   |   Hito 3a: ./run-bench.sh 1.0 benchjit3   |   Hito 3b: ./run-bench.sh 1.0 benchjit3b   |   Hito 6 (todo): ./run-bench.sh 1.0 benchjit6 ; ./run-elf.sh ../tests/guest/out/*.elf   |   Hito 7/8: ./run-3dsx.sh ../tests/guest3dsx/out/*.3dsx   |   Hito 8 (Thumb): EXTRA=\"--mode thumb --trials 300000 --ptrials 100000\" ./run-bench.sh 1.0 benchjit7"
