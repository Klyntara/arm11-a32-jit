/*
 * arm11jit.c - prototipo de traductor ARM -> ARM (guest ARMv6K -> host ARMv7 en modo AArch32).
 *
 * Idea: el TV ejecuta codigo ARMv7 de 32 bits y la ARM11 de la 3DS es ARMv6K, casi un
 * subconjunto. Por eso las instrucciones de datos (ADD, EOR, TST, MUL...) se COPIAN tal cual:
 * los registros guest r0-r7 viven en los registros host r0-r7 y los flags NZCV guest son los
 * flags NZCV del host. Solo hay que reescribir:
 *    - LDR/STR: la direccion guest se enmascara y se suma a la base de memoria guest (r8)
 *    - saltos B: se recalculan hacia el codigo host
 *    - SWI: vuelve al programa en C
 *
 * Registros host:  r0-r7 = guest r0-r7 | r8 = base memoria guest | r9 = contexto
 *                  r10, r11 = temporales
 *
 * Esto es un PROTOTIPO DE VIABILIDAD: traduce de una vez el mismo programa guest de arm11bench
 * (sin bloques, sin cache de traducciones, sin tabla de paginas, sin conteo de ciclos).
 * Sirve para medir el techo de velocidad de la idea, no es un emulador.
 *
 * Uso: ./benchjit [segundos_por_pasada]
 *      ./benchjit --dump      (solo traduce e imprime el codigo host; funciona en cualquier PC)
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef __arm__
#include <ucontext.h>
#endif

typedef uint8_t u8;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;

#define MEM_SIZE (1u << 20)
#define MASK_BITS 20
#define IN_BASE 0x1000u
#define OUT_BASE 0x2000u
#define N_ELEMS 256u
#define AL 14u
#define NE 1u

static u8 mem[MEM_SIZE] __attribute__((aligned(4096)));
static u32 code[64];
static int code_len;

/* ---------- Codificadores de instrucciones ARM (host) ---------- */
static u32 e_dp_imm(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 imm8) {
    return (c << 28) | (1u << 25) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | imm8;
}
static u32 e_dp_imm_rot(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 rot, u32 imm8) {
    return e_dp_imm(c, op, s, rn, rd, imm8) | (rot << 8);
}
static u32 e_dp_reg(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 shi, u32 sht, u32 rm) {
    return (c << 28) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | (shi << 7) | (sht << 5) | rm;
}
static u32 e_mul(u32 c, u32 rd, u32 rm, u32 rs) { return (c << 28) | (rd << 16) | (rs << 8) | 0x90u | rm; }
static u32 e_ls_imm(u32 c, u32 l, u32 p, u32 rn, u32 rd, u32 off) {
    return (c << 28) | (1u << 26) | (p << 24) | (1u << 23) | (l << 20) | (rn << 16) | (rd << 12) | off;
}
static u32 e_br(u32 c, u32 idx, u32 target) {
    return (c << 28) | (5u << 25) | (((u32)((s32)target - (s32)idx - 2)) & 0xFFFFFFu);
}
static u32 e_ubfx(u32 c, u32 rd, u32 rn, u32 lsb, u32 width) {
    return (c << 28) | 0x07E00000u | ((width - 1) << 16) | (rd << 12) | (lsb << 7) | 0x50u | rn;
}
/* ldr/str rt, [r8, r11]  (b=1 -> byte) */
static u32 e_ldst(u32 c, u32 l, u32 b, u32 rt) {
    return (c << 28) | 0x07800000u | (b << 22) | (l << 20) | (8u << 16) | (rt << 12) | 11u;
}
static u32 e_movw(u32 c, u32 rd, u32 imm16) {
    return (c << 28) | 0x03000000u | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF);
}
static u32 e_b(u32 c, s32 words) { return (c << 28) | 0x0A000000u | ((u32)words & 0xFFFFFFu); }

enum { OP_SUB = 2, OP_ADD = 4, OP_TST = 8, OP_MOV = 13 };
enum { LSL, LSR, ASR, ROR };

static int selftest(void) {
    struct { const char *n; u32 got, want; } t[] = {
        { "mov r9,r0",          e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, 0, 0), 0xE1A09000u },
        { "mov r8,r1",          e_dp_reg(AL, OP_MOV, 0, 0, 8, 0, 0, 1), 0xE1A08001u },
        { "ldr r3,[r8,r11]",    e_ldst(AL, 1, 0, 3),                    0xE798300Bu },
        { "str r0,[r8,r11]",    e_ldst(AL, 0, 0, 0),                    0xE788000Bu },
        { "ubfx r11,r10,#0,#20", e_ubfx(AL, 11, 10, 0, MASK_BITS),      0xE7F3B05Au },
        { "movw r11,#0x1234",   e_movw(AL, 11, 0x1234),                 0xE301B234u },
        { "ldr r3,[r1],#4",     e_ls_imm(AL, 1, 0, 1, 3, 4),            0xE4913004u },
        { "mul r6,r3,r0",       e_mul(AL, 6, 3, 0),                     0xE0060093u },
    };
    int ok = 1;
    for (unsigned k = 0; k < sizeof t / sizeof t[0]; k++)
        if (t[k].got != t[k].want) {
            printf("autotest codificacion FALLO: %s dio %08x, esperado %08x\n", t[k].n, t[k].got, t[k].want);
            ok = 0;
        }
    return ok;
}

/* ---------- Programa guest (identico al de arm11bench) ---------- */
static void emit(u32 w) { code[code_len++] = w; }
static void build_program(void) {
    code_len = 0;
    emit(e_dp_imm_rot(AL, OP_MOV, 0, 0, 1, 10, 1));        /* mov r1,#0x1000 */
    emit(e_dp_imm_rot(AL, OP_MOV, 0, 0, 2, 12, 1));        /* mov r2,#0x100  */
    emit(e_dp_imm_rot(AL, OP_MOV, 0, 0, 5, 10, 2));        /* mov r5,#0x2000 */
    emit(e_ls_imm(AL, 1, 0, 1, 3, 4));                                  /* 3 ldr r3,[r1],#4 */
    emit(e_dp_reg(AL, 1, 0, 0, 0, 0, LSL, 3));                          /* eor r0,r0,r3 */
    emit(e_dp_reg(AL, OP_ADD, 0, 0, 0, 5, LSL, 0));                     /* add r0,r0,r0,lsl #5 */
    emit(e_mul(AL, 6, 3, 0));                                           /* mul r6,r3,r0 */
    emit(e_dp_reg(AL, OP_ADD, 0, 0, 0, 11, LSR, 6));                    /* add r0,r0,r6,lsr #11 */
    emit(e_dp_imm(AL, OP_TST, 1, 3, 0, 1));                             /* tst r3,#1 */
    emit(e_dp_imm(NE, OP_ADD, 0, 0, 0, 3));                             /* addne r0,r0,#3 */
    emit(e_ls_imm(AL, 0, 0, 5, 0, 4));                                  /* str r0,[r5],#4 */
    emit(e_dp_imm(AL, OP_SUB, 1, 2, 2, 1));                             /* subs r2,r2,#1 */
    emit(e_br(NE, 12, 3));                                              /* bne inner */
    emit(e_dp_imm(AL, OP_SUB, 1, 4, 4, 1));                             /* subs r4,r4,#1 */
    emit(e_br(NE, 14, 0));                                              /* bne outer */
    emit(0xEF000000u);                                                  /* swi 0 */
}

/* ---------- Traductor ---------- */
static u32 hbuf[512];
static int hn;
static int hostidx[65];
static int fix_at[64], fix_tgt[64], nfix;

static void hemit(u32 w) { hbuf[hn++] = w; }
static void bad(int k, u32 w, const char *why) {
    fprintf(stderr, "No puedo traducir la instruccion guest %d (0x%08x): %s\n", k, (unsigned)w, why);
    exit(2);
}

/* dst = src +/- offset (el offset sale de la instruccion LDR/STR guest); r11 = temporal */
static void emit_addr(u32 c, u32 up, int isreg, u32 rm, u32 sht, u32 shi, u32 imm, u32 dst, u32 src) {
    u32 op = up ? OP_ADD : OP_SUB;
    if (isreg) hemit(e_dp_reg(c, op, 0, src, dst, shi, sht, rm));
    else if (imm <= 255) hemit(e_dp_imm(c, op, 0, src, dst, imm));
    else { hemit(e_movw(c, 11, imm)); hemit(e_dp_reg(c, op, 0, src, dst, 0, 0, 11)); }
}

static void translate(void) {
    hn = 0; nfix = 0;
    hemit(0xE92D4FF0u);                       /* push {r4-r11,lr}      */
    hemit(e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, 0, 0)); /* mov r9,r0 (contexto) */
    hemit(e_dp_reg(AL, OP_MOV, 0, 0, 8, 0, 0, 1)); /* mov r8,r1 (memoria)  */
    hemit(0xE328F000u);                       /* msr APSR_nzcvq,#0     */
    hemit(0xE89900FFu);                       /* ldm r9,{r0-r7}        */

    for (int k = 0; k < code_len; k++) {
        u32 w = code[k], c = w >> 28, top = (w >> 25) & 7;
        hostidx[k] = hn;
        if ((w & 0x0FC000F0u) == 0x90u) {                       /* MUL/MLA: copia directa */
            if (((w >> 16) & 15) > 7 || ((w >> 12) & 15) > 7 || ((w >> 8) & 15) > 7 || (w & 15) > 7)
                bad(k, w, "MUL usa registros fuera de r0-r7");
            hemit(w);
        } else if (top == 0 || top == 1) {                      /* datos: copia directa */
            u32 opc = (w >> 21) & 15, s = (w >> 20) & 1, isimm = (w >> 25) & 1;
            if (!isimm && (w & 0x10)) bad(k, w, "shift por registro no soportado");
            if (opc >= 8 && opc <= 11 && !s) bad(k, w, "MRS/MSR no soportado");
            if (((w >> 16) & 15) > 7 || ((w >> 12) & 15) > 7 || (!isimm && (w & 15) > 7))
                bad(k, w, "usa registros fuera de r0-r7");
            hemit(w);
        } else if (top == 2 || top == 3) {                      /* LDR/STR */
            u32 p = (w >> 24) & 1, u = (w >> 23) & 1, b = (w >> 22) & 1, wb = (w >> 21) & 1, l = (w >> 20) & 1;
            u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, sht = (w >> 5) & 3, shi = (w >> 7) & 31;
            u32 imm = w & 0xFFF;
            int isreg = (top == 3);
            if (rn > 7 || rd > 7 || (isreg && (rm > 7 || (w & 0x10)))) bad(k, w, "LDR/STR no soportado");
            if (p) {
                emit_addr(c, u, isreg, rm, sht, shi, imm, 10, rn);             /* r10 = rn +/- off */
                if (wb) hemit(e_dp_reg(c, OP_MOV, 0, 0, rn, 0, 0, 10));        /* rn = r10 */
                hemit(e_ubfx(c, 11, 10, 0, MASK_BITS));
            } else {
                hemit(e_ubfx(c, 11, rn, 0, MASK_BITS));
            }
            hemit(e_ldst(c, l, b, rd));
            if (!p) emit_addr(c, u, isreg, rm, sht, shi, imm, rn, rn);         /* post-indexado */
        } else if (top == 5) {                                  /* B */
            s32 off = ((s32)(w << 8)) >> 8;
            if ((w >> 24) & 1) bad(k, w, "BL no soportado en el prototipo");
            fix_at[nfix] = hn; fix_tgt[nfix++] = k + 2 + off;
            hemit(e_b(c, 0));
        } else if (top == 7 && ((w >> 24) & 1)) {               /* SWI -> fin */
            fix_at[nfix] = hn; fix_tgt[nfix++] = -1;
            hemit(e_b(c, 0));
        } else bad(k, w, "instruccion no soportada");
    }
    hostidx[code_len] = hn;
    hemit(0xE88900FFu);                       /* stm r9,{r0-r7} */
    hemit(0xE8BD8FF0u);                       /* pop {r4-r11,pc} */
    for (int f = 0; f < nfix; f++) {
        int t = fix_tgt[f] < 0 ? hostidx[code_len] : hostidx[fix_tgt[f]];
        u32 c = hbuf[fix_at[f]] >> 28;
        hbuf[fix_at[f]] = e_b(c, t - (fix_at[f] + 2));
    }
}

/* ---------- Referencia nativa y utilidades ---------- */
static __attribute__((unused)) void fill_input(void) {
    u32 x = 12345u;
    for (u32 k = 0; k < N_ELEMS; k++) { x = x * 1664525u + 1013904223u; memcpy(mem + IN_BASE + 4 * k, &x, 4); }
    memset(mem + OUT_BASE, 0, 4 * N_ELEMS);
}
static __attribute__((unused)) u32 ref_run(u32 iters, u32 *out) {
    u32 in[N_ELEMS], sum = 0;
    memcpy(in, mem + IN_BASE, sizeof in);
    for (u32 it = 0; it < iters; it++)
        for (u32 k = 0; k < N_ELEMS; k++) {
            u32 r3 = in[k];
            sum ^= r3; sum += sum << 5;
            u32 r6 = r3 * sum; sum += r6 >> 11;
            if (r3 & 1) sum += 3;
            out[k] = sum;
        }
    return sum;
}
static __attribute__((unused)) double now(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec * 1e-9; }

#ifdef __arm__
typedef void (*jitfn)(u32 *ctx, u8 *m);
static u32 ctx[8];
static void *g_code;
static size_t g_len;

static void on_sig(int s, siginfo_t *si, void *uc_) {
    ucontext_t *uc = (ucontext_t *)uc_;
    unsigned long pc = uc->uc_mcontext.arm_pc;
    fprintf(stderr, "\nSENAL %d en pc=0x%08lx, direccion=%p\n", s, pc, si->si_addr);
    if (pc >= (unsigned long)g_code && pc < (unsigned long)g_code + g_len)
        fprintf(stderr, "  dentro del codigo traducido, palabra host #%lu\n", (pc - (unsigned long)g_code) / 4);
    else
        fprintf(stderr, "  fuera del codigo traducido\n");
    _exit(4);
}

static jitfn make_jit(void) {
    g_len = 4096;
    void *p = mmap(NULL, g_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(3); }
    memcpy(p, hbuf, (size_t)hn * 4);
    __builtin___clear_cache((char *)p, (char *)p + (size_t)hn * 4);
    if (mprotect(p, g_len, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect(PROT_EXEC) -> el sistema NO deja memoria ejecutable");
        exit(3);
    }
    g_code = p;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sig; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGBUS, &sa, NULL);
    return (jitfn)p;
}
static void guest_run(jitfn fn, u32 iters) { memset(ctx, 0, sizeof ctx); ctx[4] = iters; fn(ctx, mem); }
#endif

int main(int argc, char **argv) {
    int dump = argc > 1 && strcmp(argv[1], "--dump") == 0;
    double target = (argc > 1 && !dump) ? atof(argv[1]) : 1.0;
    if (target < 0.1) target = 0.1;

    printf("arm11jit: puntero de %d bits, compilador %s\n", (int)(sizeof(void *) * 8), __VERSION__);
    if (!selftest()) return 1;
    printf("autotest de codificaciones conocidas: OK\n");
    build_program();
    translate();
    printf("traduccion: %d instrucciones guest -> %d palabras host\n", code_len, hn);
    if (dump) {
        for (int k = 0; k < hn; k++) printf("host[%02d] = 0x%08x\n", k, (unsigned)hbuf[k]);
        return 0;
    }
#ifndef __arm__
    printf("Este binario solo ejecuta el codigo traducido en ARM. Usa --dump aqui.\n");
    return 0;
#else
    fill_input();
    jitfn fn = make_jit();

    u32 ref_out[N_ELEMS], got_out[N_ELEMS];
    u32 ref_sum = ref_run(3, ref_out);
    guest_run(fn, 3);
    memcpy(got_out, mem + OUT_BASE, sizeof got_out);
    int ok = (ctx[0] == ref_sum) && memcmp(ref_out, got_out, sizeof ref_out) == 0;
    printf("verificacion contra referencia nativa: %s\n", ok ? "OK" : "FALLO");
    if (!ok) { printf("  r0 guest=0x%08x, esperado=0x%08x\n", ctx[0], ref_sum); return 1; }

    u32 iters = 50;
    for (;;) {
        double t0 = now();
        guest_run(fn, iters);
        double dt = now() - t0;
        if (dt >= 0.05) { iters = (u32)((double)iters * target / dt); if (iters < 1) iters = 1; break; }
        iters *= 4;
    }
    double best = 0;
    for (int pass = 1; pass <= 3; pass++) {
        double t0 = now();
        guest_run(fn, iters);
        double dt = now() - t0;
        double minstr = ((double)iters * 2565.0 + 1.0) / dt / 1e6;
        if (minstr > best) best = minstr;
        printf("pasada %d: %.2f s, %.1f MIPS guest\n", pass, dt, minstr);
    }
    printf("MEJOR (traductor ARM->ARM): %.1f MIPS guest\n", best);
    printf("Para comparar: el interprete dio 31.6 MIPS en este TV; la 3DS vieja necesita ~200-270.\n");
    printf("Es un techo: un traductor real anade busqueda de bloques, traduccion de memoria y ciclos.\n");
    return 0;
#endif
}
