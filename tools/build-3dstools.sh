#!/bin/sh
# Compila 3dsxtool (y smdhtool) desde GitHub e instalalo en $DEVKITPRO/tools/bin (si la imagen de Docker no lo trae).
set -eu
: "${DEVKITPRO:?exporta DEVKITPRO primero}"
T="$(mktemp -d)"
git clone --depth 1 https://github.com/devkitPro/3dstools "$T/3dstools"
cd "$T/3dstools"
./autogen.sh
./configure --prefix="$DEVKITPRO/tools"
make -j"$(nproc)"
make install
ls "$DEVKITPRO/tools/bin/3dsxtool"
