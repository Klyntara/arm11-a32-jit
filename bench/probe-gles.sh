#!/bin/sh
# Compila glesprobe.c con el compilador del SDK de webOS (enlazado dinamico), lo sube al TV
# por SSH y lo ejecuta para averiguar la version real de OpenGL ES.
# Se ejecuta en la VPS.
#
# Uso:   ./probe-gles.sh
#        CC=/ruta/al/arm-webos-linux-gnueabi-gcc ./probe-gles.sh     (si no lo encuentra)
# Variables opcionales: TV_PORT (2222) TV_KEY (~/.ssh/webos_tv) TV_HOST (127.0.0.1) TV_DIR (/tmp/glesprobe)
set -eu
cd "$(dirname "$0")"

SDK="$HOME/webos-ds/arm-webos-linux-gnueabi_sdk-buildroot"
CC="${CC:-}"
if [ -z "$CC" ]; then
  for c in "$SDK/bin/arm-webos-linux-gnueabi-gcc" "$(command -v arm-webos-linux-gnueabi-gcc 2>/dev/null || true)"; do
    if [ -n "$c" ] && [ -x "$c" ]; then CC="$c"; break; fi
  done
fi
if [ -z "$CC" ]; then
  echo "No encuentro el compilador del SDK de webOS." >&2
  echo "Buscalo con:  find ~/webos-ds -name '*webos-linux-gnueabi-gcc*' | head" >&2
  echo "y ejecuta:    CC=/esa/ruta ./probe-gles.sh" >&2
  exit 1
fi
echo "Compilador: $CC"
"$CC" -O2 -o glesprobe glesprobe.c -ldl

PORT="${TV_PORT:-2222}"
KEY="${TV_KEY:-$HOME/.ssh/webos_tv}"
HOST="${TV_HOST:-127.0.0.1}"
DIR="${TV_DIR:-/tmp/glesprobe}"
tv() { ssh -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes "root@$HOST" "$@"; }

echo "== Subiendo la sonda al TV"
tv "mkdir -p '$DIR' && cat > '$DIR/glesprobe' && chmod +x '$DIR/glesprobe'" < glesprobe

echo "== Buscando las librerias EGL/GLES y el socket de Wayland en el TV"
tv 'find / \( -path /proc -o -path /sys \) -prune -o \( -name "libEGL.so*" -o -name "libGLESv2.so*" -o -name "libwayland-egl*" -o -name "libmali*" \) -print 2>/dev/null; echo "--- sockets wayland:"; ls -d /tmp/xdg/wayland-* /run/user/*/wayland-* /run/xdg/wayland-* /tmp/wayland-* 2>/dev/null || echo "(ninguno en las rutas habituales)"'

echo
echo "== Ejecutando la sonda"
tv "
E=/usr/lib/libEGL.so.1; [ -e \"\$E\" ] || E=\$(find / \\( -path /proc -o -path /sys \\) -prune -o -name 'libEGL.so*' -print 2>/dev/null | head -1)
G=/usr/lib/libGLESv2.so.2; [ -e \"\$G\" ] || G=\$(find / \\( -path /proc -o -path /sys \\) -prune -o -name 'libGLESv2.so*' -print 2>/dev/null | head -1)
[ -n \"\$E\" ] && export EGL_LIB=\"\$E\"
[ -n \"\$G\" ] && export GLES_LIB=\"\$G\"
for d in /tmp/xdg /run/xdg /run/user/0 /tmp; do
  S=\$(ls \"\$d\" 2>/dev/null | grep '^wayland-' | grep -v lock | head -1)
  if [ -n \"\$S\" ]; then export XDG_RUNTIME_DIR=\"\$d\"; export WAYLAND_DISPLAY=\"\$S\"; break; fi
done
echo \"EGL_LIB=\$EGL_LIB GLES_LIB=\$GLES_LIB XDG_RUNTIME_DIR=\$XDG_RUNTIME_DIR WAYLAND_DISPLAY=\$WAYLAND_DISPLAY\"
'$DIR/glesprobe'
"
