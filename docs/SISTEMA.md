# Sistema (todo lo que no es GPU)

Notas del agente de sistema. Lo de la PICA200 está en RESULTS.md.

## sistema 01: SD y RomFS (bench/fs.h)

- `fs:USER`: abrir, crear, leer, escribir, tamaño, borrar, renombrar, directorios (crear, listar, borrar recursivo) y espacio libre.
- La SD es una carpeta del host: `SDDIR` (por defecto `./sdmc`). En la TV, `run-video.sh` usa `/media/developer/arm11-sdmc` y `run-3dsx.sh` usa `/tmp/arm11bench/sdmc`.
- El programa recibe `argv[0] = sdmc:/3ds/<nombre>` (`SELFNAME` lo cambia). Esa ruta abre el propio .3dsx, en solo lectura; así monta libctru el RomFS.
- En modo comparación, la referencia escribe en una capa en memoria y solo el traductor toca la carpeta. Por eso con `--no-native` no queda nada escrito.
- Las rutas con `..` no salen de la SD. Los enlaces simbólicos que haya dentro de la carpeta sí se siguen.

Sin implementar: otros archivos (savedata, extdata, RomFS de título), `FSFILE_OpenSubFile`/`OpenLinkFile`, fechas.

Límites que aparecerán con homebrew grande: región de código de 1 MB y 8 MB de memoria para la aplicación.

### Pruebas

- `tests/guest3dsx/k_files.c` (órdenes IPC sin libctru): pasa en el arnés x86 y en qemu-arm (referencia y nativo).
- `tests/libctru/files.c` (stdio y RomFS con libctru): pendiente.
