/* Fuzzer del traductor de vertex shaders: programas aleatorios, interprete contra codigo NEON.
 * arm-linux-gnueabi-gcc -O2 -static -pthread -ffp-contract=off -marm -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
 *     -o vshfuzz vshfuzz.c -lm      (o con el SDK, para la TV)        ./vshfuzz [pruebas] */
#define main emu_main
#include "arm11jit7.c"
#undef main
static u32 rs = 12345;
static u32 r32x(void) { rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5; return rs; }
static u32 R(u32 n) { return r32x() % n; }
static float rf(void) {
    static const float sp[] = { 0, -0.0f, 1, -1, 0.5f, 2, 127.5f, -200, INFINITY, -INFINITY, NAN, 1e20f, 1e-10f };
    return R(4) ? (float)((int)R(2001) - 1000) / (float)(1 + R(100)) : sp[R(sizeof sp / sizeof *sp)];
}
static u32 alu(void) {
    static const u8 ops[] = { 0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B, 0x2E, 0x2F };
    if (!R(4)) return (0x30u + R(16)) << 26 | (r32x() & 0x03FFFFFFu);
    u32 op = ops[R(sizeof ops)];
    u32 w = op << 26 | (r32x() & 0x03FFFFFFu);
    if (op >= 0x2E) w = 0x2Eu << 26 | (r32x() & 0x07FFFFFFu);
    return w;
}
/* rellena [at, at+n) con un bloque estructurado */
static void block(u32 at, u32 n, int depth, int inloop) {
    u32 i = 0;
    while (i < n) {
        u32 pc = at + i, left = n - i, kind = R(12);
        if (kind == 0 && depth < 3 && left >= 4) {                             /* IFU / IFC */
            u32 a = 1 + R(left / 2), b = R(left - a - 1);
            pica.code[pc] = (R(2) ? 0x27u : 0x28u) << 26 | R(16) << 22 | (pc + 1 + a) << 10 | b;
            block(pc + 1, a, depth + 1, inloop); block(pc + 1 + a, b, depth + 1, inloop);
            i += 1 + a + b;
        } else if (kind == 1 && depth < 2 && left >= 3) {                      /* LOOP */
            u32 a = 1 + R(left - 2);
            pica.code[pc] = 0x29u << 26 | R(4) << 22 | (pc + a) << 10;
            block(pc + 1, a, depth + 1, 1);
            i += 1 + a;
        } else if (kind == 2 && inloop) { pica.code[pc] = 0x23u << 26 | R(16) << 22; i++; }
        else if (kind == 3 && left >= 3) {                                     /* JMPC / JMPU sobre instrucciones sueltas */
            u32 a = 1 + R(left - 1 > 4 ? 4 : left - 1);
            pica.code[pc] = (R(2) ? 0x2Cu : 0x2Du) << 26 | R(16) << 22 | (pc + 1 + a) << 10 | R(2);
            for (u32 k = 1; k <= a; k++) pica.code[pc + k] = alu();
            i += 1 + a;
        } else if (kind == 4 && depth < 3) {                                   /* CALL a una subrutina del final */
            pica.code[pc] = (0x24u + R(3)) << 26 | R(16) << 22 | (300 + 8 * R(8)) << 10 | 8;
            i++;
        } else { pica.code[pc] = alu(); i++; }
    }
}
static int same(float a, float b) {
    u32 x, y;
    memcpy(&x, &a, 4); memcpy(&y, &b, 4);
    return x == y || (a != a && b != b) || (fabsf(a) < 1.2e-38f && fabsf(b) < 1.2e-38f);
}
int main(int argc, char **argv) {
    u32 trials = argc > 1 ? (u32)atoi(argv[1]) : 20000, done = 0, interp = 0, fails = 0;
    static Vsh a, b;
    for (u32 t = 0; t < trials && fails < 5; t++) {
        for (u32 i = 0; i < 128; i++) pica.desc[i] = r32x();
        for (u32 i = 0; i < 512; i++) pica.code[i] = 0x21u << 26;
        u32 n = 1 + R(60);
        block(0, n, 0, 0);
        pica.code[n] = 0x22u << 26;
        for (u32 s = 0; s < 8; s++) { for (u32 k = 0; k < 8; k++) pica.code[300 + 8 * s + k] = alu(); }
        for (int i = 0; i < 96; i++) for (int k = 0; k < 4; k++) pica.fu[i][k] = rf();
        pica.r[0x2B0] = r32x(); pica.r[0x2BA] = 0;
        for (int i = 0; i < 4; i++) pica.r[0x2B1 + i] = R(4) | R(8) << 8 | R(4) << 16;
        memset(&a, 0, sizeof a);
        for (int i = 0; i < 16; i++) for (int k = 0; k < 4; k++) { a.in[i][k] = rf(); a.tmp[i][k] = rf(); }
        a.a[0] = (int)R(9) - 4; a.a[1] = (int)R(9) - 4; a.cond[0] = (int)R(2); a.cond[1] = (int)R(2);
        b = a;
        vj.dirty = 1;
        VjFn fn = vj_get();
        if (!fn) { interp++; continue; }
        /* NEON trata los denormales como cero: se pone el mismo modo (FZ) para las dos ejecuciones */
        u32 fpscr, fz;
        __asm__ volatile("vmrs %0, fpscr" : "=r"(fpscr));
        fz = fpscr | (1u << 24);
        __asm__ volatile("vmsr fpscr, %0" : : "r"(fz));
        vsh_run(&a); fn(&b, pica.fu); done++;
        __asm__ volatile("vmsr fpscr, %0" : : "r"(fpscr));
        int bad = a.a[0] != b.a[0] || a.a[1] != b.a[1] || a.cond[0] != b.cond[0] || a.cond[1] != b.cond[1];
        for (int i = 0; i < 16; i++) for (int k = 0; k < 4; k++) if (!same(a.out[i][k], b.out[i][k]) || !same(a.tmp[i][k], b.tmp[i][k])) bad = 1;
        if (bad) { fails++; printf("DIFERENCIA en la prueba %u (%u instrucciones): 0x%08x 0x%08x\n", t, n, pica.code[0], pica.code[1]); }
    }
    printf("vertex shader: %u comparados, %u sin traducir, %u diferencias\n", done, interp, fails);
    return fails != 0;
}
