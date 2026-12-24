#!/bin/sh
# Compila picasso (ensamblador de shaders de la PICA200) desde GitHub e instalalo en $DEVKITPRO/tools/bin.
set -eu
: "${DEVKITPRO:?exporta DEVKITPRO primero}"
T="$(mktemp -d)"
git clone --depth 1 https://github.com/devkitPro/picasso "$T/picasso"
cd "$T/picasso"
./autogen.sh
./configure --prefix="$DEVKITPRO/tools"
make -j"$(nproc)"
make install
ls "$DEVKITPRO/tools/bin/picasso"
