#!/bin/sh
# Instala devkitARM + libctru en la VPS (Debian/Ubuntu). Pide sudo.
# apt.devkitpro.org bloquea a wget con su User-Agent por defecto (403): se prueba con otro y, si no, con el .deb de GitHub.
set -eu
if [ -d /opt/devkitpro/devkitARM ] && [ -f /opt/devkitpro/libctru/lib/libctru.a ]; then echo "Ya instalado en /opt/devkitpro"; exit 0; fi
cd "$(mktemp -d)"
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
if curl -fsSL -A "$UA" -o install-devkitpro-pacman https://apt.devkitpro.org/install-devkitpro-pacman && head -c 2 install-devkitpro-pacman | grep -q '#!'; then
  chmod +x install-devkitpro-pacman
  sudo ./install-devkitpro-pacman
else
  echo "El instalador oficial no se pudo bajar; pruebo con el .deb de GitHub"
  curl -fsSL -o devkitpro-pacman.deb https://github.com/devkitPro/pacman/releases/latest/download/devkitpro-pacman.amd64.deb
  sudo dpkg -i devkitpro-pacman.deb
fi
sudo dkp-pacman -Sy --noconfirm 3ds-dev
echo
echo "Listo. Exporta antes de compilar:  export DEVKITPRO=/opt/devkitpro DEVKITARM=/opt/devkitpro/devkitARM"
ls /opt/devkitpro/libctru/lib/libctru.a /opt/devkitpro/tools/bin/3dsxtool
