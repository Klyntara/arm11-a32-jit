# Diseño del traductor ARM → ARM

Guest: ARMv6K (ARM11 de la 3DS). Host: ARMv7-A en AArch32 (Cortex-A55 de 32 bits).

## Asignación de registros

| Host | Uso |
|---|---|
| r0-r7 | guest r0-r7 |
| r8 | guest sp |
| r9 | base de la tabla de páginas (contexto) |
| r10 | pc guest de destino en saltos indirectos |
| r11, r12, r14 | temporales |
| memoria [r9-4] | guest lr |

## Idea clave: los flags son los del host

Las instrucciones de datos y la multiplicación se copian reescribiendo solo los campos de registro. Las
condiciones (`ne`, `lt`...) y el bit S funcionan con los flags reales de la CPU. Ninguna secuencia de
traducción toca los flags, salvo el despachador, que los guarda con `mrs` y restaura con `msr`.

## Memoria guest

Tabla de páginas plana de 4 MB (una entrada de 4 bytes por página de 4 KB) con la diferencia host-guest:

    lsr r12, addr, #12
    ldr r12, [r9, r12, lsl #2]
    ldr/str rd, [addr, r12]

Las páginas sin mapear tendrían un valor que provoque un fallo (SIGSEGV); aún no se gestiona.

## Saltos

- Directos (B, BL, condicionales): saltos host directos, ya resueltos al traducir.
- Indirectos (`bx lr`, `pop {.., pc}`): despachador con tabla de bloques directa (256 entradas),
  que guarda y restaura los flags. Si no encuentra el bloque, ejecuta una instrucción indefinida.

## Pila

`push`/`pop` se traducen a una traducción de dirección más un `stm`/`ldm` host. En `pop {.., pc}` el pc se
carga en r10 y se salta al despachador.

## Arnés de pruebas

`arm11jit2.c` incluye un intérprete del código HOST generado (solo las instrucciones que emite el traductor).
Corre en cualquier PC: ejecuta el programa traducido, comprueba el resultado y cuenta instrucciones guest.
En ARM se ejecuta primero el arnés y después el código nativo.

## Limitaciones actuales

Solo r0-r7 y sp; sin shift por registro; sin LDM/STM genéricos ni medias palabras; sin Thumb ni VFP;
traducción estática de todo el programa; sin fallos de página; accesos desalineados que crucen páginas
no soportados; ARMv7 trata distinto que ARMv6 los accesos desalineados.

## Hito 3a: registros, spills y condiciones

- Asignación: guest r0-r7 -> host r0-r7, guest sp -> r8; guest r8-r12 y lr viven en memoria
  (`greg[n]` en `[r9-0x100+4n]`) y se cargan/guardan con temporales (r10, r11, r12, r14).
- El `pc` como operando se convierte en una constante (pc+8, o pc+12 con shift por registro).
- `ldr rX,[pc,#n]` (tablas de constantes dentro del código; en el histograma de código real de GCC salían
  149 palabras `.word` de este tipo) se convierte en `movw`/`movt` con el valor leído del código guest al traducir.
  Consecuencia: el traductor definitivo debe seguir el flujo de control para no traducir datos como código.
- Condición y flags: las instrucciones condicionales se copian con su condición. Si una instrucción que
  actualiza flags tiene que guardar un resultado en memoria, la condición se evalúa con un salto que rodea la
  secuencia, porque el almacenamiento posterior vería ya los flags nuevos.
- Fallo encontrado por el fuzzer: en una carga con postindexado y registro de offset cuyo destino es ese
  mismo registro, la base nueva debe calcularse antes de la carga.

## Hito 3b: bloques, encadenado y despachador

- **Bloque**: se traduce desde un pc guest hasta una transferencia de control incondicional (B, BL, BX, BLX, `pop {..,pc}`,
  DP con destino pc, `ldr pc`, SVC) o 96 instrucciones. Las transferencias condicionales son salidas laterales: el
  bloque sigue traduciendo la instrucción siguiente.
- **Tablas de constantes**: no se traducen porque el traductor solo sigue el flujo de ejecución. Las cargas
  `ldr rX,[pc,#n]` se convierten en constantes leídas del código guest al traducir; `ldr pc,[pc,#n]` se convierte
  en un salto directo.
- **Encadenado**: una salida directa hacia un bloque ya traducido es un salto host directo. Si no existe, apunta a un
  stub que pide la traducción; al traducir el destino se parchean todas las salidas pendientes. El parcheo exige
  escribir código ejecutable: el ayudante pone la región en lectura/escritura, parchea, sincroniza la caché de
  instrucciones y la vuelve a poner en lectura/ejecución.
- **Saltos indirectos**: `DISPATCH` busca el pc en una tabla directa de 256 entradas (guarda y restaura los flags);
  si falla, `MISS` guarda el estado guest en el contexto y llama a una función en C que devuelve la dirección host.
- **Llamada de código generado a C**: en ARM es un `blx` real (el ayudante preserva r4-r11 por convenio). En el
  arnés, el mismo `blx` a una dirección mágica se intercepta y llama al ayudante en C.
- **Paradas**: SVC, instrucción no soportada, fallo de captura o pc no válido guardan el motivo en el contexto y
  vuelven a C. Una instrucción no soportada solo detiene la ejecución si llega a ejecutarse.
- **Limitaciones**: no hay invalidación por código automodificable, no se detectan accesos a memoria no mapeada
  más que por señal, y no hay Thumb.

## Hito 5: coma flotante

- Los registros VFP del guest (s0-s31 = d0-d15) están en los mismos registros del host y no se reasignan. Las operaciones de
  datos, comparaciones y conversiones son copias literales (con la condición del guest).
- `vmrs APSR_nzcv,fpscr` también se copia tal cual: los flags del guest son los flags reales del host.
- Memoria VFP: la dirección guest se traduce con la tabla de páginas y la instrucción se rehace con la dirección host
  como base (sin desplazamiento). En VLDM/VSTM se asume que el bloque no cruza páginas.
- Estado entre bloques y llamadas a C: `ENTER` y `EXIT` cargan y guardan d0-d15 y FPSCR en el contexto, y conservan
  d8-d15 del llamador (`vpush`/`vpop`), porque el convenio de llamadas de C los exige. `MISS` guarda d0-d7 y FPSCR
  antes de llamar al traductor en C y los restaura después.
- Limitaciones: sin modo vectorial de VFPv2 (LEN/STRIDE), sin FSTMX/FLDMX, sin instrucciones de VFPv3.

## Hito 6: hilo, barreras y atómicos

- Puntero de hilo: el valor del guest vive en el contexto (`OFF_TLS`); `mrc` lo carga en el registro destino.
- Barreras: las tres formas con `mcr p15,0,Rt,c7,...` (DMB, DSB y vaciado del buffer de captura) se emiten como un `dmb ish`.
- Exclusivos: `ldrex` carga con una lectura normal y guarda la dirección guest en el contexto. `strex` compara esa dirección
  con la suya: si coincide, guarda y devuelve 0; si no, devuelve 1; en ambos casos deja el monitor libre. Para comparar sin
  perder los flags del guest los guarda con `mrs` y los restaura con `msr`. La condición de un `strex` condicional se
  evalúa con un salto que rodea toda la secuencia.
- Hipótesis de diseño: los hilos del sistema emulado se planifican dentro del emulador, así que no hay accesos concurrentes
  reales a la memoria del guest. Si más adelante se usan varios hilos del host habría que volver al monitor del hardware.

## Hito 7: mini-kernel (HLE) y cargador .3dsx

- **Bucle de ejecución**: el guest corre en el traductor hasta un `svc`, que ya salía a C con el motivo 1 y el número en el
  argumento. El mini-kernel atiende la llamada y reanuda en la instrucción siguiente (`jit_run` con el pc guardado más 4).
  El estado del guest viaja entre el contexto del traductor y el kernel con `jit_get`/`jit_set`: r0-r14, flags, s0-s31, FPSCR,
  puntero de hilo y monitor exclusivo. El monitor se libera en cada `svc`.
- **Un solo kernel para dos máquinas**: el mismo código C del kernel atiende al intérprete de referencia (`ref_get`/`ref_set`)
  y al traductor. Se ejecuta primero con la referencia y luego con el traductor, y se comparan la salida de depuración, el
  recuento de `svc`, los ticks virtuales, toda la RAM guest y el segmento de datos del programa. Una diferencia en la traducción
  entre dos `svc` (o en el traspaso de estado) cambia alguno de esos valores.
- **Planificación**: cooperativa con prioridades (número menor, prioridad mayor, hilo principal a 0x30). Tras cada `svc` se elige
  el hilo listo con menor (prioridad, orden de llegada); crear o despertar a un hilo de mayor prioridad lo ejecuta de inmediato.
  `SleepThread(0)` cede el turno. Si ningún hilo está listo se avanza el tiempo virtual hasta el primer plazo; si no hay plazos,
  se informa de interbloqueo.
- **Tiempo virtual**: no usa el reloj del host (así es reproducible). Cada `svc` cuesta 400 ticks y las esperas con plazo y
  `SleepThread` avanzan el reloj lo que piden (268 111 856 ticks por segundo). Un emulador completo tendrá que enlazar este
  reloj con el tiempo real o con las instrucciones ejecutadas.
- **Llamadas implementadas** (números y convenio de registros de 3dbrew/Kernel ABI; los de objetos de sincronización
  siguen el convenio de libctru, sin comprobar contra una 3DS): 0x01 ControlMemory (reservar y liberar en el montículo de 0x08000000),
  0x03 ExitProcess, 0x08 CreateThread, 0x09 ExitThread, 0x0A SleepThread, 0x0B/0x0C prioridad, 0x11, 0x13/0x14 mutex (recursivo),
  0x15/0x16 semáforo, 0x17/0x18/0x19 evento (un disparo, pegajoso, pulso), 0x23 CloseHandle, 0x24 WaitSynchronization1,
  0x28 GetSystemTick, 0x35, 0x37, 0x3C Break y 0x3D OutputDebugString. Cualquier otra devuelve el error de SVC inválido
  y el arnés la anota y marca el programa como fallido, para saber qué falta.
- **Memoria**: el montículo es la RAM guest (1 MB) a partir de 0x08000000. Los últimos 128 KB están reservados: 8 KB de TLS
  (0x200 por hilo) y la pila del hilo principal (64 KB).
- **Cargador .3dsx**: cabecera, tres segmentos (código, rodata, datos+bss) alineados a 4 KB desde 0x00100000, y reubicaciones
  absolutas y relativas por segmento (cada tabla recorre el segmento desde el principio). El código y rodata quedan en la región
  de código y los datos+bss en la misma región, a continuación, con escritura permitida solo en ese rango. La última página de
  la región contiene dos trampolines: `svc 3` (retorno del hilo principal) y `svc 9` (retorno de la función de un hilo).
  Entrada: r0 = 0, lr = trampolín de salida, sp = pila principal, TLS del hilo principal.
- **Programas de prueba**: `tests/guest3dsx/` (sin libctru): `k_hello` (cadenas, tiempo, `ControlMemory`, TLS, punteros reubicados en
  datos) y `k_threads` (mutex, semáforos, eventos, plazos, prioridades, `__sync_*`). `mk3dsx.py` convierte el ELF enlazado con
  `link.ld` y `--emit-relocs` a `.3dsx` (reubicaciones R_ARM_ABS32).
- **Limitaciones**: sin servicios (`srv:`, GSP, HID, FS...) ni IPC, así que libctru no arranca todavía; sin memoria lineal ni
  `MapMemoryBlock`; una sola CPU lógica; sin Thumb; sin invalidación de código automodificable; RAM guest de 1 MB.
  Las reubicaciones se comprobaron con las que genera `mk3dsx.py` (absolutas); el camino de las relativas está implementado
  pero sin probar con un fichero real de devkitPro.


## Hito 8: Thumb

- **Estado**: el bit 0 del pc indica Thumb. Los bloques se identifican por el pc completo (con el bit), así que el mismo código puede
  traducirse en ambos modos. `BX`/`BLX reg`/`MOV pc`/`LDR pc`/`LDM pc`/`POP {pc}` cambian de modo según el bit 0 del destino; `BLX inmediato`
  (ARM y pareja Thumb) cambia siempre de modo. Un destino ARM debe estar alineado a 4.
- **Referencia**: `tstep` es un intérprete directo e independiente de Thumb-1 (no pasa por el decodificador ARM); `rstep` elige ARM o Thumb.
- **Traductor**: `translate_thumb_one` convierte cada instrucción Thumb en la palabra ARM equivalente (cond = AL, S como en Thumb) y reutiliza
  `translate_insn`, con `cur_pc = pc - 4` para que el `pc+8` ARM sea el `pc+4` Thumb. A mano: `LDR` literal y `ADD rd,pc` (constantes), saltos,
  parejas BL/BLX, SVC. El enlace de BL/BLX es `(pc+4)|1`.
- **Fuera de alcance** (GCC para ARMv6K no los genera o no existen en Thumb-1): CPS, SETEND, BKPT, UDF; `ADD pc,rm` y `CMP pc,rm` se rechazan.

## Hito 9: arranque de libctru

- **Memoria** (solo con `.3dsx`): RAM principal 6 MB en 0x08000000, lineal 6 MB en 0x14000000, ventana compartida 1 MB en 0x10000000 y páginas de
  configuración en 0x1FF80000 (rellenadas con valores fijos). libctru ve 8 MB de límite y los reparte entre heap y lineal.
- **svc nuevas**: QueryMemory, ControlMemory lineal, Create/Map/UnmapMemoryBlock, árbitros de dirección, WaitSynchronizationN (waitAny),
  DuplicateHandle, ConnectToPort, SendSyncRequest y límites de recursos.
- **Servicios** (lo justo para arrancar y salir): `srv:`, APT, `ptm:sysm`, `hid:USER` (sin entrada) y `fs:USER` (sin ficheros). Una orden
  desconocida detiene la prueba y la nombra. `KTRACE=1` traza cada svc y cada orden IPC.
- **CPU**: STM con `pc` en la lista (guarda pc+8).
- **No hecho**: GSP/gráficos, DSP/audio, entrada real y lectura de ficheros.

## Hito 10: gráficos (gsp::Gpu)

- `gsp::Gpu`: memoria compartida de 4 KB, cola de interrupciones y cabecera de framebuffers. La cola de órdenes GX (GPU) no está implementada; `TriggerCmdReqQueue` falla de forma explícita.
- VBlank en tiempo virtual (cada 4481136 ticks): presenta los framebuffers pendientes, encola PDC0/PDC1 y señala el evento. Si ningún hilo está listo, el planificador avanza hasta el siguiente VBlank.
- Las pantallas están giradas: el píxel (x, y) está en `x*stride + (239-y)*bpp`.
- Volcado: con `DUMP=prefijo` se escribe `prefijo-<ejecutor>.bmp` (400x480, superior arriba e inferior centrada).

## Video en el TV (tv/)

El emulador y la ventana van separados: con `VIDEO=archivo` el traductor copia cada fotograma a un archivo mapeado y avanza a 60 Hz reales; `tv/viewer` (SDL2, app nativa `com.india.arm11view`) lo lee y lo muestra. El archivo está en la carpeta de la app para que sea visible desde su jaula. La copia solo lee memoria del guest.

## Entrada (hid)

El visor envía por UDP (127.0.0.1:38530) botones, circle pad y toque; en cada VBlank el emulador los escribe en la memoria compartida de `hid:USER` y señala los eventos PAD. Con `LIVE=1` no se ejecuta la referencia (no recibiría la misma entrada). Para comparar con entrada: `INPUT="vblank:botones_hex[:x:y],..."`, que se aplica igual a las dos ejecuciones. Salir en el visor detiene el emulador.

## GX y VRAM (primer paso de la GPU)

Se mapea la VRAM (6 MB en 0x1F000000). `TriggerCmdReqQueue` ejecuta la cola al instante: RequestDma, MemoryFill, DisplayTransfer (mosaico <-> lineal, conversión de formato, volteo), TextureCopy y FlushCacheRegions, con sus interrupciones (PSC0/1, PPF, DMA). No implementado, con error explícito: listas de órdenes PICA200, escalado, copia cruda y bloques de 32x32 en DisplayTransfer. La orientación del volteo sigue a otros emuladores y no está verificada en hardware.

El video convierte los fotogramas en otro hilo; la emulación solo copia los framebuffers en crudo.
