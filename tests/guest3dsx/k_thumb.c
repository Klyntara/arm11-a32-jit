/* Prueba de Thumb: este fichero se compila en Thumb (el runtime krt.c es ARM) y mezcla funciones ARM y Thumb. */
#include "k3ds.h"

#define CHECK(c, m) do { if (!(c)) { fails++; dbg("FALLO " m); } } while (0)
static int fails;

__attribute__((noinline, target("arm"))) static unsigned arm_mix(unsigned a, unsigned b) { return (a ^ (b << 3)) + (a >> 2) * 5u; }
__attribute__((noinline, target("thumb"))) static unsigned thumb_mix(unsigned a, unsigned b) { return (a * 31u + b) ^ (b >> 1); }
static unsigned (*volatile fp[2])(unsigned, unsigned) = { arm_mix, thumb_mix };      /* punteros a funciones de ambos modos */

__attribute__((noinline)) static unsigned collatz(unsigned n) { unsigned s = 0; while (n != 1) { n = (n & 1) ? 3 * n + 1 : n / 2; s++; } return s; }
__attribute__((noinline)) static int sum16(const short *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
__attribute__((noinline)) static unsigned long long mul64(unsigned a, unsigned b) { return (unsigned long long)a * b; }

static short arr[40];
static char buf[33];

int main(void) {
    dbg("hola desde Thumb");
    {   /* sin alinear tambien en Thumb */
        static unsigned char u[16] __attribute__((aligned(4)));
        unsigned w, h;
        __asm__ volatile("str %0, [%1]" : : "l"(0x44332211u), "l"(u + 1) : "memory");
        __asm__ volatile("ldr %0, [%1]" : "=l"(w) : "l"(u + 1) : "memory");
        __asm__ volatile("strh %0, [%1]" : : "l"(0xbeefu), "l"(u + 7) : "memory");
        __asm__ volatile("ldrh %0, [%1]" : "=l"(h) : "l"(u + 7) : "memory");
        CHECK(w == 0x44332211u && u[1] == 0x11 && u[4] == 0x44, "ldr/str sin alinear");
        CHECK(h == 0xbeefu && u[7] == 0xef && u[8] == 0xbe, "ldrh/strh sin alinear");
    }
    unsigned x = 12345, y = 678;
    unsigned e0 = (x ^ (y << 3)) + (x >> 2) * 5u, e1 = (x * 31u + y) ^ (y >> 1);
    CHECK(fp[0](x, y) == e0, "funcion ARM por puntero");
    CHECK(fp[1](x, y) == e1, "funcion Thumb por puntero");
    CHECK(thumb_mix(x, y) == e1, "llamada directa Thumb");   /* las llamadas directas Thumb->ARM generan veneers en GCC: solo por puntero */
    CHECK(collatz(27) == 111, "collatz(27)");
    for (int i = 0; i < 40; i++) arr[i] = (short)(i * 77 - 1000);
    int want = 0; for (int i = 0; i < 40; i++) want += i * 77 - 1000;
    CHECK(sum16(arr, 40) == want, "suma de halfwords con signo");
    CHECK(mul64(0xFFFFFFFFu, 3u) == 0x2FFFFFFFDull, "multiplicacion de 64 bits");
    { int c = 0; for (int i = 0; i < 32; i++) { buf[i] = (char)('a' + c); if (++c == 26) c = 0; } }   /* sin division: el guest no enlaza libgcc */
    buf[32] = 0;
    dbg(buf);
    unsigned h = 5381; for (int i = 0; buf[i]; i++) h = h * 33 + (unsigned char)buf[i];
    dbg_hex("hash", h);
    svcSleepThread(1000);
    if (fails) { dbg("hay fallos"); return 1; }
    dbg("Thumb OK");
    return 0;
}
