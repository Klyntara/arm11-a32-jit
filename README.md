# arm11-a32-jit

**TL;DR (English):** experiments on running Nintendo 3DS (ARM11, ARMv6K) code on a **32-bit-only ARMv7 host**
(an LG webOS TV with Cortex-A55 cores running in AArch32). Existing 3DS emulators rely on dynarmic, whose host
backends are x86-64 and AArch64, so they cannot run here. This repo contains an interpreter baseline, an
ARM→ARM translator prototype (guest flags = host flags, guest r0-r7 = host r0-r7), a host-code interpreter
used as a test harness, and an OpenGL ES probe. **It is not an emulator**: no OS/HLE, no GPU, no audio.

---

## Qué es esto

Experimentos para ejecutar código de la CPU de la Nintendo 3DS (ARM11, ARMv6K) en un equipo ARM de **32 bits**
donde los emuladores actuales no funcionan: un TV LG con webOS (Cortex-A55 en modo AArch32, 1 GB de RAM,
GPU Mali-G31). La idea central es que ARMv6K es casi un subconjunto de ARMv7, así que se puede **traducir
ARM → ARM** copiando casi todas las instrucciones tal cual:

- los registros guest r0-r7 viven en los host r0-r7;
- los flags NZCV del guest **son** los flags NZCV del host (no se emulan);
- solo se reescriben los accesos a memoria (tabla de páginas), los saltos y las llamadas al sistema.

## Resultados medidos (TV LG 60UP7750PSB, 1.5 GHz)

| Prueba | MIPS guest | Instr. host por guest |
|---|---|---|
| Intérprete simplificado (referencia) | 31.6 | n/a |
| Traductor hito 1 (bucle ideal, memoria plana) | 922 | 1.3 |
| Traductor hito 2 (fibonacci recursivo, memoria paginada, pila, llamadas) | 233.5 | 4.2 |

Fuzzer diferencial del hito 3a: 100 000 pruebas en la CPU real del TV, 0 diferencias frente al intérprete de referencia.
Hito 3b (bloques): 20 000 programas aleatorios con saltos en la CPU real, 0 diferencias; fibonacci recursivo a 234 MIPS.
Hitos 4 y 5: 7 programas compilados por GCC (enteros, 64 bits, cadenas, coma flotante) y 60 000 pruebas VFP en la CPU real, 0 diferencias.

Una 3DS vieja necesita del orden de 200-270 MIPS en su núcleo de juego (estimación, no medida). Detalles,
método y GPU en [docs/RESULTS.md](docs/RESULTS.md).

## Contenido

- `bench/arm11bench.c` — intérprete ARMv6 (subconjunto) con dispatch threaded; mide MIPS.
- `bench/arm11jit.c` — hito 1: traductor ARM→ARM de un programa con bucle y memoria plana.
- `bench/arm11jit2.c` — hito 2: tabla de páginas, push/pop, BL/BX, despachador, **y un arnés**:
  un intérprete del código host generado que verifica el traductor en cualquier PC antes de ejecutarlo en ARM.
- `bench/arm11jit3.c` — hito 3a: cobertura de instrucciones (r0-r14, pc, shift por registro, medias palabras,
  LDM/STM, multiplicaciones, CLZ, cargas relativas al pc) y un **fuzzer diferencial** que compara el traductor
  contra un intérprete de referencia, primero en el arnés y después en la CPU real.
- `bench/arm11jit3b.c` — hito 3b: **traducción perezosa por bloques** siguiendo el flujo de control (B, BL, BX, BLX,
  `pop {..,pc}`, `mov pc`, `ldr pc`, SVC), caché de bloques con encadenado, despachador para saltos indirectos y
  tablas de constantes dentro del código. Incluye un **fuzzer de programas completos** y el benchmark de fibonacci.
- `bench/arm11jit4.c` — hito 4: más instrucciones (extensiones y REV de ARMv6, LDRD/STRD), la región de código
  también es legible como datos (tablas de saltos) y **ejecución de programas ELF compilados** con GCC comparando
  referencia y traductor. Los programas de prueba están en `tests/guest/`.
- `bench/arm11jit5.c` — hito 5: **coma flotante VFP** (aritmética simple y doble, comparaciones, conversiones, transferencias con
  registros enteros, VLDR/VSTR/VLDM/VSTM/VPUSH/VPOP y FPSCR). El estado VFP guest vive en los registros d0-d15 del host y
  se conserva en las llamadas a C. Incluye su propio fuzzer.
- `bench/arm11jit6.c` — hito 6: lo que usan las librerías de hilos y exclusión mutua: **puntero de hilo (CP15)**, barreras de memoria y
  **accesos exclusivos** (`ldrex`/`strex` de byte, media palabra, palabra y doble, `clrex`) con el monitor emulado por software.
- `bench/arm11jit7.c` — hitos 7 y 8 (Thumb: intérprete de referencia `tstep`, traductor `translate_thumb_one`, fuzzers `--mode thumb`); hito 7: **mini-kernel HLE** (llamadas al sistema `svc`: hilos, mutex, semáforos, eventos, plazos, memoria,
  tiempo virtual, salida de depuración) y **cargador `.3dsx`**. El mismo kernel atiende al intérprete de referencia y al traductor y
  se comparan salida, estado del kernel y memoria. Programas de prueba en `tests/guest3dsx/`.
- `bench/glesprobe.c` — sonda de EGL/OpenGL ES (sin ventana) para ver qué ofrece el driver.
- `bench/*.sh` — compilación cruzada y ejecución por SSH en el TV.

## Cómo reproducir

```sh
cd bench
./build-bench.sh        # necesita un compilador cruzado ARM de 32 bits (arm-linux-gnueabihf-gcc, o CC=...)
./run-bench.sh          # sube y ejecuta benchjit2 en el TV por SSH (ver variables TV_PORT, TV_KEY...)
./run-bench.sh 1.0 benchjit3   # fuzzer diferencial del hito 3a, en el arnés y en la CPU del TV
./run-bench.sh 1.0 benchjit3b  # hito 3b: programas aleatorios con saltos + fibonacci por bloques
# hito 6: ejecuta todos los fuzzers (instrucciones, VFP, sistema, programas) y fibonacci
./run-bench.sh 1.0 benchjit6
# hito 4: programas compilados por GCC (ARMv6K) comparados contra el interprete
( cd ../tests/guest && ./build.sh ) && ./run-elf.sh ../tests/guest/out/*.elf
# hito 7: mini-kernel y .3dsx
( cd ../tests/guest3dsx && ./build.sh ) && ./run-3dsx.sh ../tests/guest3dsx/out/*.3dsx
# hito 8: Thumb (fuzzers de instrucciones y de programas con BL/BLX/BX) y k_thumb.3dsx
EXTRA="--mode thumb --trials 300000 --ptrials 100000" ./run-bench.sh 1.0 benchjit7
# prueba del arnés en un PC cualquiera (sin ARM):
gcc -O2 -o /tmp/benchjit2 arm11jit2.c && /tmp/benchjit2 --selftest
gcc -O2 -o /tmp/benchjit3 arm11jit3.c && /tmp/benchjit3 --trials 100000
```

## Limitaciones (importante)

Esto **no es un emulador**: del sistema operativo de la 3DS solo hay un mini-kernel con unas pocas llamadas (sin servicios), ni GPU PICA200, ni audio, ni cargador
de juegos. El traductor es un prototipo de viabilidad: traduce todo el programa de una vez, solo soporta
r0-r7 y sp, no maneja fallos de página y asume accesos alineados. Los MIPS medidos son un techo, no lo que
daría un emulador completo.

## Aviso legal

Proyecto experimental, sin relación con Nintendo ni LG. No incluye ni pide ROMs, BIOS ni claves. "Nintendo 3DS"
es marca registrada de Nintendo Co., Ltd. Si se integra código de emuladores con licencia GPL (por ejemplo
Panda3DS o Tanuki3DS, ambos GPL-3.0), el resultado combinado deberá cumplir esa licencia.

## Licencia

MIT (ver `LICENSE`; pon tu nombre).
