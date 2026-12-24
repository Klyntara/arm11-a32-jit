# Sistema (todo lo que no es GPU)

Notas del agente de sistema. Lo de la PICA200 está en RESULTS.md.

## sistema 01: SD y RomFS (bench/fs.h)

- `fs:USER`: abrir, crear, leer, escribir, tamaño, borrar, renombrar, directorios (crear, listar, borrar recursivo) y espacio libre.
- La SD es una carpeta del host: `SDDIR` (por defecto `./sdmc`). En la TV, `run-video.sh` usa `/media/developer/arm11-sdmc` y `run-3dsx.sh` usa `/tmp/arm11bench/sdmc`.
- El programa recibe `argv[0] = sdmc:/3ds/<nombre>` (`SELFNAME` lo cambia). Esa ruta abre el propio .3dsx, en solo lectura; así monta libctru el RomFS.
- En modo comparación, la referencia escribe en una capa en memoria y solo el traductor toca la carpeta. La pasada del arnés también ejecuta el traductor, así que escribe en la carpeta.
- Las rutas con `..` no salen de la SD. Los enlaces simbólicos que haya dentro de la carpeta sí se siguen.

Sin implementar: otros archivos (savedata, extdata, RomFS de título), `FSFILE_OpenSubFile`/`OpenLinkFile`, fechas.

Límites que aparecerán con homebrew grande: región de código de 1 MB y 8 MB de memoria para la aplicación.

### Pruebas

- `tests/guest3dsx/k_files.c` (órdenes IPC sin libctru): pasa en el arnés x86 y en qemu-arm (referencia y nativo).
- `tests/libctru/files.c` (stdio y RomFS con libctru): pendiente.

## sistema 03: sonido ndsp (bench/dsp.h) y modo ancho

- `dsp::DSP` en HLE: no se ejecuta el firmware. Si la SD no tiene `3ds/dspfirm.cdc` se ofrece uno vacío, porque `ndspInit` lo exige.
- 24 canales, PCM8, PCM16 y DSPADPCM, frecuencia, volumen izquierdo/derecho, cola de búferes y repetición. Salida estéreo a 32728 Hz.
- `AUDIO=archivo.wav` graba la salida. En modo LIVE va por UDP al visor (0.2.0).
- Sin implementar: filtros IIR, mezclas auxiliares y sus efectos, surround, captura y `csnd`.
- La pantalla ancha (800) se reduce a 400 promediando columnas.

Probado con `audio/streaming` de 3ds-examples en x86 y qemu-arm: nota de 392 Hz y referencia igual que el traductor. ADPCM y PCM8 sin probar.

## sistema 04: fuente del sistema (APT GetSharedFont)

- `composite_scene` (y cualquier texto con citro2d) paraba con «lectura fuera de rango»: `APT GetSharedFont` se contestaba vacío y libctru leía un puntero basura.
- La fuente de la 3DS es de Nintendo y no se incluye. `bench/sysfont.h` construye una CFNT sustituta (fuente 8x8 de libctru, licencia zlib, ampliada a 16x30): ASCII y los acentos latinos de CP437. No hay glifos japoneses ni símbolos de botones, y las métricas no son las de la consola (monoespaciada).
- Vive en 128 KB añadidos al final de la memoria lineal; `ControlMemory` sigue repartiendo los mismos 6 MB.

- El intérprete de referencia ahora aplica `FPSCR.FZ` y `FPSCR.DN`. No lo hacía y la pasada «nativo» de programas citro3d daba «la RAM difiere» aunque el traductor (que usa la CPU real) estaba bien.
