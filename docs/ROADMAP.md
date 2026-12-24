# Hoja de ruta

1. **Cobertura de instrucciones** (hito 3). Hecho en el hito 3a, con fuzzer: todos los registros (r8-r12, lr, pc),
   shift por registro, LDRH/LDRSB, LDM/STM genéricos, multiplicaciones, CLZ, cargas relativas al pc.
   Hito 4: LDRD/STRD, extensiones (SXT/UXT), REV. Pendiente: resto de ARMv6 (SSAT/USAT, PKH...), SWP/exclusivos,
   MRS/MSR, Thumb. CP15 (puntero de hilo, barreras) y exclusivos hechos en el hito 6. VFPv2 hecho en el hito 5 (falta comprobarlo en la CPU real).
2. **Pruebas diferenciales**: el fuzzer del hito 3a cubre instrucciones sueltas; falta ampliarlo a secuencias,
   saltos y programas compilados con `-march=armv6k` comparados contra el intérprete de referencia.
3. **Traducción perezosa por bloques**, caché de bloques, encadenado y gestión de memoria ejecutable. Hecho en el hito 3b (falta invalidación de código modificado).
4. **Memoria completa**: mapa de la 3DS, fallos de página, accesos desalineados.
5. **Integración** en un emulador HLE existente (Tanuki3DS o Panda3DS, ambos GPL-3.0) como backend de CPU
   para hosts de 32 bits, y portar el resto (renderizador a GLES 3.2, 32 bits, poca RAM).
6. Medir en juego real y publicar resultados.
7. **Mini-kernel y cargador de homebrew** (hito 7): `svc` mínimos, hilos, sincronización, tiempo virtual y `.3dsx`. Hecho y
   validado en el arnés y en la CPU del TV.
8. **Thumb** (hito 8): ARMv6 Thumb-1 completo salvo lo que GCC no genera, parejas BL/BLX, interworking ARM↔Thumb. Hecho en el arnés;
   falta medirlo en la CPU del TV. Siguiente: servicios HLE (`srv:`, GSP, HID, FS) para que arranque libctru, y más memoria.
