/* Prueba del mini-kernel: salida de depuracion, tiempo, memoria dinamica y reubicaciones (punteros en datos). */
#include "k3ds.h"

static const char *volatile names[3] = { "uno", "dos", "tres" };            /* punteros en .data.rel.ro: reubicacion absoluta */
static int f_double(int x) { return 2 * x; }
static int f_square(int x) { return x * x; }
static int (*volatile fns[2])(int) = { f_double, f_square };                /* punteros a funcion en datos */
static int counter = 5;                                                  /* .data */
static int zeros[64];                                                    /* .bss */
static int fails;

#define CHECK(c, m) do { if (!(c)) { fails++; dbg("FALLO " m); } } while (0)

int main(void) {
    dbg("hola desde un .3dsx");
    for (int i = 0; i < 3; i++) dbg(names[i]);
    CHECK(fns[0](21) == 42, "puntero a funcion 0");
    CHECK(fns[1](7) == 49, "puntero a funcion 1");
    CHECK(counter == 5, ".data inicial");
    for (int i = 0; i < 64; i++) CHECK(zeros[i] == 0, ".bss a cero");
    counter += 37;
    CHECK(counter == 42, ".data modificable");

    u64 t0 = svcGetSystemTick();
    svcSleepThread(1000000);                                             /* 1 ms */
    u64 t1 = svcGetSystemTick();
    CHECK(t1 - t0 >= 268111u, "el tiempo avanza al dormir");
    CHECK(t1 > t0, "el tiempo es creciente");

    u32 heap = 0;
    u32 r = svcControlMemory(&heap, 0x08000000u, 0, 0x4000, 3, 3);
    CHECK(r == 0 && heap == 0x08000000u, "ControlMemory reserva el monticulo");
    volatile u32 *p = (volatile u32 *)heap;
    for (u32 i = 0; i < 0x1000; i++) p[i] = i * 2654435761u;
    u32 sum = 0;
    for (u32 i = 0; i < 0x1000; i++) sum += p[i] ^ (i * 2654435761u);
    CHECK(sum == 0, "el monticulo guarda datos");

    u32 tls;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(tls));
    *(volatile u32 *)tls = 0xCAFE0001u;
    CHECK(*(volatile u32 *)tls == 0xCAFE0001u, "TLS del hilo principal");

    u32 id = 0;
    CHECK(svcGetThreadId(&id, CUR_THREAD) == 0 && id == 1, "id del hilo principal");
    dbg_hex("tick final: ", (u32)(t1 >> 8));
    dbg(fails ? "FALLO k_hello" : "TEST OK k_hello");
    return fails;
}
