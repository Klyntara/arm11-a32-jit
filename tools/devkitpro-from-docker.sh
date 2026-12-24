#!/bin/sh
# Saca devkitARM + libctru + 3dsxtool de la imagen oficial de Docker Hub (devkitpro/devkitarm) a una carpeta tuya.
# Util cuando pkg/apt/downloads.devkitpro.org dan 403 (Cloudflare) pero Docker Hub si responde.
# Uso: ./tools/devkitpro-from-docker.sh [destino]     (por defecto ~/devkitpro-docker)
# Necesita docker (con o sin sudo) o skopeo. No toca ~/.devkitPro.
set -eu
DEST="${1:-$HOME/devkitpro-docker}"
IMG="devkitpro/devkitarm"
mkdir -p "$DEST"
if command -v docker >/dev/null 2>&1; then
  D=docker; docker info >/dev/null 2>&1 || D="sudo docker"
  $D pull "$IMG"
  id=$($D create "$IMG")
  $D cp "$id:/opt/devkitpro/." "$DEST/" || echo "(aviso de docker cp ignorado: enlaces simbolicos de pacman fuera del arbol)"
  $D rm "$id" >/dev/null
  [ "$D" = docker ] || sudo chown -R "$(id -u):$(id -g)" "$DEST"
elif command -v skopeo >/dev/null 2>&1; then
  T="$(mktemp -d)"
  skopeo copy "docker://$IMG" "dir:$T/img"
  python3 -I - "$T/img" "$T/root" <<'PY'
import json, os, subprocess, sys
src, dst = sys.argv[1:3]
os.makedirs(dst, exist_ok=True)
m = json.load(open(os.path.join(src, 'manifest.json')))
for l in m['layers']:
    blob = os.path.join(src, l['digest'].split(':')[1])
    subprocess.run(['tar', '-xf', blob, '-C', dst, '--wildcards', 'opt/devkitpro/*', '--ignore-failed-read'], check=False)
PY
  cp -a "$T/root/opt/devkitpro/." "$DEST/"
  rm -rf "$T"
else
  echo "Instala docker (sudo apt install docker.io) o skopeo (sudo apt install skopeo) y repite." >&2; exit 1
fi
export DEVKITPRO="$DEST" DEVKITARM="$DEST/devkitARM"
ls "$DEVKITARM/bin/arm-none-eabi-gcc" "$DEST/tools/bin/3dsxtool"
if [ ! -f "$DEST/libctru/lib/libctru.a" ]; then
  echo "La imagen no trae libctru: lo compilo desde GitHub"
  T="$(mktemp -d)"; git clone --depth 1 https://github.com/devkitPro/libctru "$T/libctru"
  ( cd "$T/libctru/libctru" && make -j"$(nproc)" && make install )
fi
ls "$DEST/libctru/lib/libctru.a" "$DEST/libctru/include/3ds.h"
echo
echo "Listo. Antes de compilar:  export DEVKITPRO=$DEST DEVKITARM=$DEST/devkitARM"
