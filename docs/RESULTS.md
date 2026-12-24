# Resultados

## Equipo de pruebas

| | |
|---|---|
| Modelo | LG 60UP7750PSB (webOS 6.0), rooteado |
| CPU | 4 núcleos Cortex-A55 (`CPU part 0xd05`) en **modo AArch32**: `uname -m` = `armv7l`, userland de 32 bits |
| Frecuencia | límite de 1.5 GHz (máximo del sistema 1.6 GHz), governor `performance` |
| RAM | ~1.1 GB en total, unos 350 MB disponibles con webOS en marcha |
| GPU | Mali-G31 (Bifrost), driver r17p0, EGL 1.4, OpenGL ES 3.2 (GLSL ES 3.20) |

## CPU: MIPS guest (instrucciones ARM de la 3DS emuladas por segundo)

Método: mejor de 3 pasadas de ~1 s, resultado verificado contra una versión nativa en cada pasada.

| Prueba | MIPS guest | Notas |
|---|---|---|
| Intérprete (arm11bench) | 31.6 | idéntico en modo ARM y Thumb-2 |
| Traductor hito 1 (arm11jit) | 922.2 | 10 instr. guest → 13 host; bucle que cabe en caché |
| Traductor hito 2 (arm11jit2) | 233.5 | fib(20) recursivo; 4.2 instr. host por guest |

El hito 2 mide el coste de: acceso a memoria por tabla de páginas (3 instrucciones, sin tocar flags),
push/pop, llamadas y retornos por un despachador que guarda y restaura los flags.

## GPU (glesprobe)

- GL_RENDERER: Mali-G31; GL_VERSION: OpenGL ES 3.2 v1.r17p0; 95 extensiones.
- Disponibles: texture_buffer, geometry_shader, copy_image, buffer_storage, KHR_debug,
  KHR_blend_equation_advanced, texture_cube_map_array, ARM_shader_framebuffer_fetch y las funciones de
  compute/imagen de GLES 3.1/3.2.
- No disponibles: EXT_shader_framebuffer_fetch, EXT_blend_func_extended, EXT_clip_cull_distance, EXT_depth_clamp.
- Límites: MAX_TEXTURE_SIZE 8192, 4 attachments de color, 128 invocaciones por grupo de compute,
  MAX_UNIFORM_BLOCK_SIZE 16384.

## Qué NO se ha medido

Rendimiento de un emulador completo, de la GPU emulando shaders de la PICA200, ni consumo de RAM real.

## Fuzzer diferencial (hito 3a)

`arm11jit3` traduce una instrucción ARMv6K a código host y la compara con un intérprete de referencia en C,
con instrucción, registros, flags y memoria aleatorios (condiciones incluidas).

- Clases: datos (inmediato, shift por inmediato y por registro), MUL/MLA, UMULL/UMLAL/SMULL/SMLAL, CLZ,
  LDR/STR/LDRB/STRB, cargas relativas al pc, LDRH/STRH/LDRSB/LDRSH, LDM/STM en los cuatro modos.
- **En el arnés (PC x86): 500 000 pruebas con 5 semillas, 0 diferencias** (una vez corregido el fallo que
  encontró el propio fuzzer: carga con postindexado cuyo destino es el registro de offset).
- **En la CPU del TV (Cortex-A55 en AArch32): 100 000 pruebas, 0 diferencias** en las 8 clases, con las mismas
  semillas que el arnés. Valida a la vez el traductor, las codificaciones de las instrucciones que emite
  (`movw`, `mrs`, `msr`, `ldm`...) y la semántica del intérprete de referencia, incluidos los flags C y V de las
  multiplicaciones que actualizan flags.
- Lo que el fuzzer NO cubre: `pc` como destino, LDRD/STRD, accesos desalineados o que crucen páginas,
  combinaciones impredecibles según el manual (se evitan a propósito) y secuencias de varias instrucciones.

## Traducción por bloques (hito 3b)

`arm11jit3b` traduce bajo demanda bloques de instrucciones siguiendo el flujo de control, con caché de bloques,
encadenado de saltos directos y despachador para los indirectos. Los programas de prueba se generan al azar
(segmentos con saltos hacia delante, bucles, llamadas con `bl`/`blx`, retornos con `bx lr`, `pop {pc}` o `mov pc,lr`,
saltos con `ldr pc,[pc,#n]` y tablas de constantes en medio del código) y se comparan con el intérprete de referencia.

- En el arnés (PC x86): 120 000 programas aleatorios con 3 semillas, 0 diferencias.
- Una mutación deliberada del traductor (no actualizar `lr` en `blx`) es detectada.
- Fibonacci recursivo por bloques en el arnés: resultado correcto, 7 bloques traducidos, 4.33 instrucciones host
  por instrucción guest (incluye la traducción inicial de la pasada corta).
- **En la CPU del TV (Cortex-A55 en AArch32): fuzzer de instrucciones (100 000 pruebas) y 20 000 programas aleatorios
  (501 087 instrucciones guest, 115 103 bloques traducidos), 0 diferencias.**
- Fibonacci recursivo por bloques en el TV: **234.0 MIPS guest** (mejor de 3 pasadas), igual que el hito 2 estático
  (~230). La traducción por bloques no acelera por sí sola: el coste dominante sigue siendo el despachador de los
  retornos y las 4.3 instrucciones host por instrucción guest.

## Programas compilados (hito 4)

`arm11jit4` añade instrucciones de ARMv6 (SXT/UXT con y sin acumulación, REV/REV16/REVSH, LDRD/STRD), lee la región
de código como datos (tablas de saltos) y ejecuta ELF compilados con GCC, comparando intérprete y traductor sobre
registros, flags y toda la RAM guest.

- En el arnés (x86): 200 000 pruebas de instrucciones (10 clases) y 60 000 programas aleatorios, 0 diferencias.
- Cargador de ELF probado con un ELF sintético (fibonacci): OK.
- Programas de `tests/guest/` compilados por GCC (`-march=armv6k`), en la CPU del TV y en el arnés: crc, matmul, sort, str y u64 pasan con 0 diferencias. `t_misc` se repite tras ajustar la alineación de LDRD/STRD (ARMv6 solo exige alineación de palabra).

## Coma flotante VFP (hito 5)

`arm11jit5` traduce las instrucciones VFPv2 de la ARM11 copiándolas casi tal cual: los registros S/D del guest son los
mismos del host (que es VFPv4, un superconjunto) y la condición usa los flags reales. Solo se reescriben las
instrucciones que mezclan registros enteros (VMOV, VMRS/VMSR) y las de memoria (VLDR, VSTR, VLDM, VSTM, VPUSH, VPOP).

- En el arnés (x86): 100 000 pruebas VFP en 5 clases (datos, comparaciones, conversiones, transferencias, memoria),
  0 diferencias; los fuzzers de instrucciones, programas, fibonacci y el cargador de ELF siguen igual.
- Limitación importante: en el arnés el intérprete es el mismo para la referencia y para el código host, así que solo
  valida la traducción. La comprobación de la semántica de coma flotante se hace en la CPU real, donde el código
  traducido lo ejecuta de verdad el Cortex-A55 y la referencia es el intérprete en C.
- Los fuzzers usan valores normales (sin NaN, infinitos ni denormales). Las diferencias de la VFP11 de la ARM11 con la
  del Cortex-A55 en esos casos extremos no se han comprobado.
- **En la CPU del TV (Cortex-A55 en AArch32): 60 000 pruebas VFP, 0 diferencias** en las 5 clases (datos 12 032, comparaciones 11 898,
  conversiones 12 107, transferencias 11 885, memoria 12 078). Esto valida las formas de VNMLA/VNMLS, las conversiones, los
  flags de VCMP y las transferencias de memoria contra el hardware real.
- **Programas ELF compilados por GCC (`-march=armv6k -mfpu=vfp`), en el arnés y en la CPU real: los 7 pasan con 0 diferencias**
  (crc, fp, matmul, misc, sort, str, u64). `t_fp` usa float, double, raíz cuadrada, conversiones y copia de estructuras de floats.
- Fibonacci por bloques con todo el estado VFP guardado en cada entrada y salida: 235.9 MIPS guest (sin cambio apreciable).

## Sistema: puntero de hilo, barreras y atómicos (hito 6)

`arm11jit6` añade `mrc p15,0,Rt,c13,c0,3` (puntero de hilo), las tres barreras de memoria de CP15 (se traducen a `dmb`) y
`ldrex`/`strex` en sus cuatro anchuras más `clrex`. El monitor exclusivo se emula por software con una palabra en el contexto
(la dirección guest o 0), porque el emulador planifica los hilos del guest y no necesita el monitor del hardware. `strex`
usa los flags internamente, así que guarda y restaura los del guest, y su condición se evalúa con un salto.

- En el arnés (x86): 100 000 pruebas de sistema (tls, barrera, exclusivos en secuencias de 1 a 3 instrucciones con el
  monitor inicial libre, igual o distinto de la dirección), 0 diferencias. Una mutación deliberada (estado de `strex` mal
  codificado) fue detectada.
- Pendiente de medir en la CPU del TV: `./run-bench.sh 1.0 benchjit6` y los programas `t_atomic` y `t_tls` de `tests/guest/`.

## Mini-kernel y .3dsx (hito 7)

`arm11jit7` ejecuta programas `.3dsx` con un mini-kernel HLE (ver DESIGN.md). Cada programa se ejecuta dos veces, con el intérprete
de referencia y con el traductor, y se comparan la salida de depuración, el estado del kernel (svc, ticks virtuales), toda la RAM
guest y el segmento de datos.

- En el arnés (x86): `k_hello` (12 svc) y `k_threads` (2 672 svc, 8 hilos creados, 87 bloques traducidos) pasan sin diferencias
  y sin llamadas sin implementar. Una mutación deliberada (el traductor no restaura r5 al reanudar tras un `svc`) fue detectada.
  Los fuzzers de instrucciones, VFP, sistema y programas y fibonacci siguen en 0 diferencias.
- Pendiente de medir en la CPU del TV: `./build-bench.sh` y `./run-3dsx.sh ../tests/guest3dsx/out/*.3dsx`.


## Thumb (hito 8)

En el arnés (x86): el fuzzer de instrucciones Thumb (14 clases, pc en dos alineaciones) hizo 200 000 pruebas y el de programas
(bloques con bucles, bcond, B, BL, BLX inmediato, BX/BLX por registro y `mov pc`, funciones ARM y Thumb, push/pop {pc}) 100 000 programas,
todo con 0 diferencias. Dos mutaciones deliberadas (constante de `rev16`, enlace de BL) fueron detectadas. Los fuzzers ARM, VFP,
sistema, programas, fibonacci y los `.3dsx` `k_hello`/`k_threads` siguen en 0 diferencias. `k_thumb.3dsx` (GCC/clang en Thumb, mezcla ARM/Thumb,
punteros a función de ambos modos, multiplicación de 64 bits) pasa y su hash coincide con el cálculo independiente.
- Pendiente de medir en la CPU del TV: `./build-bench.sh`, `EXTRA="--mode thumb --trials 300000 --ptrials 100000" ./run-bench.sh 1.0 benchjit7` y `./run-3dsx.sh ../tests/guest3dsx/out/*.3dsx`.

## Hito 9 (arnés x86)

`tests/libctru/hello.c`, compilado con devkitARM 16.1.0 + libctru, imprime su mensaje y sale: 100 svc, 2 hilos, 449 bloques, con la
referencia y el traductor idénticos (también la RAM). Falta medirlo en la CPU del TV.

## Hito 10

Arnés x86: `gfx.3dsx` (libctru) OK. 32/32 pantallas presentadas, 33 VBlank, suma del framebuffer inferior `ced0bc45`, igual a la calculada por separado a partir del patrón. Volcado revisado a la vista.
Regresión sin diferencias: k_hello, k_threads, k_thumb, hello.3dsx y los fuzzers ARM, VFP, sistema, Thumb y de programas.
Pendiente: ejecución nativa en el TV.

## Video

Probado en x86 (SDL2 sobre Xvfb) y la ruta nativa ARM con qemu-arm: 33 fotogramas, mismas cifras que sin video; regresión sin diferencias. Pendiente en el TV. `tests/libctru/demo.c` aún sin compilar.

### Accesos sin alinear
`demo.3dsx` en el TV mostró que la referencia rechazaba un STRH sin alinear. ARMv6 lo permite en LDR/STR/LDRH/STRH/LDRSH (ARM y Thumb): corregido, con `k_unaligned` y un bloque en `k_thumb`. LDM, LDRD, exclusivos y VFP siguen exigiendo alineación. Regresión sin diferencias (x86 y qemu-arm).

## Entrada

Probado en x86: el formato escrito se lee bien con `hidCheckSectionUpdateTime` de libctru; teclas y clic en el visor producen los paquetes esperados; los paquetes llegan a la memoria del guest. Regresión sin diferencias (x86 y qemu-arm). Pendiente en el TV, y `tests/libctru/input.c` sin compilar. Los códigos de los botones de color del control son una suposición.

## GX

Prueba en x86 llamando a las funciones: relleno, conversión, orden de mosaicos, ida y vuelta, TextureCopy con hueco y la cola circular: OK. Regresión sin diferencias (x86 y qemu-arm). `tests/libctru/gx.c` sin compilar; suma esperada `f44b3185` (calculada aparte). Pendiente en el TV.

## GPU: primer renderizador PICA200 por software (bench/pica.h)

`UADD8`, `SEL` y los bits GE (por hilo) añadidos en la referencia y el traductor; clase `uadd8/sel` en el fuzzer de sistema.
`pica.h` ejecuta las listas de ordenes: vertex shader, triangulos, 6 etapas de combinacion, test alfa, profundidad y mezcla.
Sin texturas, iluminacion, niebla, stencil, geometry shader ni modo inmediato: se para con un mensaje.
Probado en x86 y qemu-arm: el ejemplo `simple_tri` de citro3d da 59 dibujos, 59 triangulos y 944000 pixeles, con la imagen
esperada. Fuzzers, ELF de `tests/guest/` y `.3dsx` de `tests/guest3dsx/` sin diferencias. Pendiente en el TV.
De `pica.h` solo `simple_tri` ejercita una parte; texturas aparte, la mezcla, la profundidad con varios objetos, las tiras,
los abanicos, los indices y el flujo de control del shader no estan probados.

### Rendimiento del renderizador
En el TV, la primera version dio 32.07 ms por fotograma con `simple_tri`. Optimizado: etapas de combinacion que no cambian
nada omitidas, rasterizado incremental, color plano sin interpolar, rellenos y conversion RGBA8->RGB8 directos.
En x86, 900 fotogramas (referencia y traductor) pasan de 9.0 s a 1.0 s con la misma imagen. Pendiente de medir en el TV.

### Texturas
3 unidades 2D, los 14 formatos (ETC1 y ETC1A4 incluidos), mas cercano y bilineal, 4 modos de repeticion. Sin mipmaps.
`textured_cube` de citro3d (ETC1, bilineal) se ve correcto en x86 y da la misma imagen en qemu-arm. Los demas formatos y
los modos de repeticion no estan probados. Pendiente en el TV.

### Sonda de la GPU del TV (bench/glesbench.c, ./bench-gles.sh)
Mide dibujar en un FBO de 240x400 y traer la imagen a memoria del guest, sincronizado a 16,7 ms. Probada en x86 con Mesa.
Pendiente en el TV. Nota: para usar la Mali, benchjit7 tendra que compilarse dinamico con el SDK de webOS (softfp); compilado
en softfp ya pasa los fuzzers y textured_cube en qemu-arm.

### Dibujo con la GPU (bench/pica_gl.h, ./build-gl.sh, GL=1 ./run-video.sh)
Sonda en el TV (Mali-G31): pantalla llena 4 veces 1.03 ms dibujando y 3.07 ms con lectura directa; la lectura con un
fotograma de retraso sale peor (8.53 ms), asi que se lee directa.
En x86 con Mesa: simple_tri identica al software; textured_cube difiere en 2003 pixeles, 27 en mas de 8 niveles.
Sin implementar en GL: bufer W y tijera invertida (usar PICA_GL=0). La profundidad no vuelve a la memoria del guest.
La cuenta de pixeles sale 0 en modo GL. Pendiente en el TV.

## Iluminacion por fragmento de la PICA200 (software y Mali)

- Instrucciones SSAT/USAT en referencia y traductor (clase `ssat/usat` del fuzzer de sistema, 0 diferencias en x86 y qemu-arm).
- `bench/pica_light.h` (referencia por software) y su equivalente GLSL en `bench/pica_gl.h`. Sin sombras; relieve,
  tangente y Fresnel implementados pero sin ningun programa que los haya ejercitado.
- Probado con lenny y fragment_light. Mali simulada (Mesa llvmpipe) frente a software: 55 y 121 pixeles distintos,
  12 en cada caso por mas de 8. Pendiente de probar en el TV.

## Traductor del vertex shader de la PICA200 (`bench/pica_jit.h`)

- lenny (unos 3300 vertices por fotograma) tardaba 15,94 ms de dibujo en el TV, frente a 5 ms de fragment_light (36).
- El vertex shader se traduce a ARMv7 + NEON; el interprete queda como referencia y para lo no soportado (saltos
  hacia atras). `PICA_VJIT=0` lo desactiva.
- `bench/vshfuzz.c`: 60000 shaders aleatorios en qemu-arm, 0 diferencias con el mismo modo de denormales (NEON los
  redondea a cero). Imagenes identicas en simple_tri, textured_cube, fragment_light y lenny. Falta medir en el TV.

## Modo inmediato, textura procedural y niebla (con los 20 ejemplos de graphics/gpu)

- Antes fallaban por GPU: 2d_shapes, gpusprites, stereoscopic_2d, proctex (textura procedural, la usa citro2d),
  immediate (modo inmediato) y mipmap_fog (niebla). Ahora se ejecutan por software y en la Mali (simulada con Mesa).
  Sin mipmaps. Pendiente de probar en el TV.
- Faltan: geometry shader (geoshader, loop_subdivision, particles) y cubemap.
- Fuera de la GPU: composite_scene para con "lectura fuera de rango" (pc=0x18df8, 0x3c4d7f54) y el modo ancho de
  800 pixeles (wide_mode_3d) se ve recortado.

## Fragment shader de la Mali en coma flotante

- gpusprites en el TV: dibujo 24 ms; la espera de la GPU pasaba de 16-27 ms a 2-3 ms con un shader minimo.
- La combinacion TEV se calcula ahora en mediump y la textura procedural solo consulta lo que se lee.
  `PICA_GL=3` vuelve a la version entera. En Mesa las imagenes apenas cambian (alli mediump no es de 16 bits).
  Pendiente de medir en el TV.
