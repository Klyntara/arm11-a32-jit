/* Accesos sin alinear de ARMv6: LDR/STR/LDRH/STRH/LDRSH (GCC los genera al juntar escrituras de bytes). */
#include "k3ds.h"

static u8 buf[64] __attribute__((aligned(8)));
static int fails;
#define CHECK(c, m) do { if (!(c)) { fails++; dbg("FALLO " m); } } while (0)

int main(void) {
    for (int off = 1; off < 4; off++) {
        for (int i = 0; i < 64; i++) buf[i] = (u8)(0x80 + i);
        u8 *p = buf + 8 + off;
        u32 w, h, sh;
        __asm__ volatile("ldr %0, [%1]" : "=r"(w) : "r"(p) : "memory");
        __asm__ volatile("ldrh %0, [%1]" : "=r"(h) : "r"(p) : "memory");
        __asm__ volatile("ldrsh %0, [%1]" : "=r"(sh) : "r"(p) : "memory");
        u32 b = 0x88u + (u32)off;
        CHECK(w == (b | (b + 1) << 8 | (b + 2) << 16 | (b + 3) << 24), "ldr");
        CHECK(h == (b | (b + 1) << 8), "ldrh");
        CHECK(sh == (0xffff0000u | h), "ldrsh");
        __asm__ volatile("str %0, [%1]" : : "r"(0x44332211u), "r"(p) : "memory");
        CHECK(p[0] == 0x11 && p[1] == 0x22 && p[2] == 0x33 && p[3] == 0x44 && p[-1] == b - 1 && p[4] == b + 4, "str");
        __asm__ volatile("strh %0, [%1, #8]!" : "+r"(w), "+r"(p) : : "memory");
        CHECK(p[0] == (w & 0xff) && p[1] == ((w >> 8) & 0xff), "strh con writeback");
    }
    dbg(fails ? "TEST FALLO k_unaligned" : "TEST OK k_unaligned");
    return 0;
}
