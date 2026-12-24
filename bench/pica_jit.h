/* Traductor del vertex shader de la PICA200 a ARMv7 con NEON. Lo incluye pica.h (solo en ARM).
 * Cada instruccion carga sus fuentes de la estructura Vsh, opera en registros q y guarda el resultado; lo poco
 * frecuente (CMP, MOVA, DST, EX2, LG2, FLR y condiciones) llama a C. El interprete (vsh_run) es la referencia:
 * lo que no se sepa traducir se interpreta. PICA_VJIT=0 en el entorno desactiva el traductor.
 * NEON redondea los denormales a cero; por lo demas los resultados son los del interprete (bench/vshfuzz.c). */
#include <stddef.h>
#include <sys/mman.h>

#define VJ_WORDS  16384
#define VJ_CACHE  16

typedef void (*VjFn)(Vsh *, float (*)[4]);
typedef struct { u32 entry, code[512], desc[128]; VjFn fn; u32 *mem; int used; } VjProg;
static struct { VjProg p[VJ_CACHE]; int n, next, off, dirty; VjFn cur; u32 entry; } vj = { .dirty = 1 };

static struct { u32 *w; int n, bad, npc; int exits[256], nexit; int loop; } va;

static void vj_e(u32 x) { if (va.n < VJ_WORDS) va.w[va.n++] = x; else va.bad = 1; }
static void vj_imm(u32 r, u32 v) {                                            /* movw/movt */
    vj_e(0xE3000000u | ((v >> 12) & 15) << 16 | r << 12 | (v & 0xFFF));
    if (v >> 16) vj_e(0xE3400000u | (v >> 28) << 16 | r << 12 | ((v >> 16) & 0xFFF));
}
static void vj_addr(u32 r, u32 base, u32 off) { vj_imm(r, off); vj_e(0xE0800000u | base << 16 | r << 12 | r); }
static void vj_call(uintptr_t fn) { vj_imm(12, (u32)fn); vj_e(0xE12FFF3Cu); }
/* NEON de 128 bits: d, n y m son numeros de registro q */
static u32 vj_q3(u32 op, u32 d, u32 n, u32 m) {
    d *= 2; n *= 2; m *= 2;
    return op | (d >> 4) << 22 | (d & 15) << 12 | (n >> 4) << 7 | (n & 15) << 16 | (m >> 4) << 5 | (m & 15);
}
static void vj_vld(u32 q, u32 rn) { vj_e(0xF4200A8Fu | ((2 * q) >> 4) << 22 | rn << 16 | ((2 * q) & 15) << 12); }
static void vj_vst(u32 q, u32 rn) { vj_e(0xF4000A8Fu | ((2 * q) >> 4) << 22 | rn << 16 | ((2 * q) & 15) << 12); }
/* VFP escalar: registros s */
static u32 vj_s(u32 op, u32 d, u32 n, u32 m) {
    return op | (d & 1) << 22 | (d >> 1) << 12 | (n & 1) << 7 | (n >> 1) << 16 | (m & 1) << 5 | (m >> 1);
}
#define VJ_VADD 0xF2000D40u
#define VJ_VMUL 0xF3000D50u
#define VJ_VCEQ 0xF2000E40u
#define VJ_VCGE 0xF3000E40u
#define VJ_VCGT 0xF3200E40u
#define VJ_VAND 0xF2000150u
#define VJ_VBIC 0xF2100150u
#define VJ_VBSL 0xF3100150u
#define VJ_OFF_IN  ((u32)offsetof(Vsh, in))
#define VJ_OFF_TMP ((u32)offsetof(Vsh, tmp))
#define VJ_OFF_OUT ((u32)offsetof(Vsh, out))
#define VJ_OFF_SCR ((u32)offsetof(Vsh, scratch))

/* fuente en el registro q 'q' (0..2), con seleccion de componentes y signo. r4 = Vsh, r5 = uniformes */
static void vj_src(u32 q, u32 reg, u32 idx, u32 neg, u32 swz) {
    static const float zero[4] = { 0, 0, 0, 0 };
    if (reg < 0x20) vj_addr(1, 4, reg < 0x10 ? VJ_OFF_IN + 16 * reg : VJ_OFF_TMP + 16 * (reg - 0x10));
    else if (!idx) {
        if (reg - 0x20 < 96) vj_addr(1, 5, 16 * (reg - 0x20)); else vj_imm(1, (u32)(uintptr_t)zero);
    } else {
        vj_addr(0, 4, (u32)offsetof(Vsh, a) + 4 * (idx - 1));
        vj_e(0xE5900000u);                                                    /* ldr r0,[r0] */
        vj_imm(2, reg - 0x20);
        vj_e(0xE0800002u);                                                    /* add r0,r0,r2 */
        vj_e(0xE3500060u);                                                    /* cmp r0,#96 */
        vj_imm(1, (u32)(uintptr_t)zero);
        vj_e(0x30851200u);                                                    /* addlo r1,r5,r0,lsl#4 */
    }
    if (swz == 0x1B) vj_vld(q, 1);
    else {
        vj_vld(3, 1);
        for (u32 i = 0; i < 4; i++) vj_e(vj_s(0xEEB00A40u, 4 * q + i, 0, 12 + ((swz >> (6 - 2 * i)) & 3)));
    }
    if (neg) vj_e(vj_q3(0xF3B907C0u, q, 0, q));
}
static void vj_store(u32 q, u32 dst, u32 mask) {
    vj_addr(1, 4, dst < 0x10 ? VJ_OFF_OUT + 16 * dst : VJ_OFF_TMP + 16 * ((dst - 0x10) & 15));
    if (mask == 15) vj_vst(q, 1);
    else for (u32 i = 0; i < 4; i++) if (mask & (8u >> i)) vj_e(vj_s(0xED810A00u, 4 * q + i, 0, 0) + i);
}
/* d = n * m con 0 * inf = 0; d distinto de n y m. Usa q8..q10 */
static void vj_mul(u32 d, u32 n, u32 m) {
    vj_e(vj_q3(VJ_VMUL, d, n, m));
    vj_e(vj_q3(VJ_VCEQ, 8, d, d));
    vj_e(vj_q3(VJ_VCEQ, 9, n, n));
    vj_e(vj_q3(VJ_VCEQ, 10, m, m));
    vj_e(vj_q3(VJ_VAND, 9, 9, 10));
    vj_e(vj_q3(VJ_VBIC, 9, 9, 8));                                            /* entradas validas y producto NaN */
    vj_e(vj_q3(VJ_VBIC, d, d, 9));
}
/* las instrucciones poco frecuentes: fuentes en scratch[0] y [1], resultado en scratch[2] */
static void vj_slow(Vsh *s, u32 w) {
    u32 op = w >> 26;
    float *a = s->scratch[0], *b = s->scratch[1], *v = s->scratch[2];
    switch (op) {
    case 0x04: case 0x19: v[0] = 1.0f; v[1] = pica_mul(a[1], b[1]); v[2] = a[2]; v[3] = b[3]; break;
    case 0x05: { float t = exp2f(a[0]); for (int i = 0; i < 4; i++) v[i] = t; break; }
    case 0x06: { float t = log2f(a[0]); for (int i = 0; i < 4; i++) v[i] = t; break; }
    case 0x0B: for (int i = 0; i < 4; i++) v[i] = floorf(a[i]); break;
    case 0x12: {
        u32 d = pica.desc[w & 127];
        for (int i = 0; i < 2; i++) if (d & (8u >> i)) s->a[i] = (a[i] > -128.0f && a[i] < 128.0f) ? (int)a[i] : 0;
        break;
    }
    default:
        s->cond[0] = vsh_cmp((w >> 24) & 7, a[0], b[0]);
        s->cond[1] = vsh_cmp((w >> 21) & 7, a[1], b[1]);
    }
}
static void vj_alu(u32 w) {
    u32 op = w >> 26;
    if (op >= 0x30) {                                                         /* MADI y MAD */
        int inv = op < 0x38;
        u32 d = pica.desc[w & 31], idx = (w >> 22) & 3;
        u32 s1 = (w >> 17) & 31, s2 = inv ? (w >> 12) & 31 : (w >> 10) & 127, s3 = inv ? (w >> 5) & 127 : (w >> 5) & 31;
        vj_src(0, s1, 0, (d >> 4) & 1, (d >> 5) & 255);
        vj_src(1, s2, inv ? 0 : idx, (d >> 13) & 1, (d >> 14) & 255);
        vj_src(2, s3, inv ? idx : 0, (d >> 22) & 1, (d >> 23) & 255);
        vj_mul(3, 0, 1);
        vj_e(vj_q3(VJ_VADD, 3, 3, 2));
        vj_store(3, (w >> 24) & 31, d & 15);
        return;
    }
    int inv = op >= 0x18 && op <= 0x1B;
    u32 d = pica.desc[w & 127], idx = (w >> 19) & 3;
    u32 s1 = inv ? (w >> 14) & 31 : (w >> 12) & 127, s2 = inv ? (w >> 7) & 127 : (w >> 7) & 31, dst = (w >> 21) & 31;
    int unary = op == 0x05 || op == 0x06 || op == 0x0B || op == 0x0E || op == 0x0F || op == 0x12 || op == 0x13;
    vj_src(0, s1, inv ? 0 : idx, (d >> 4) & 1, (d >> 5) & 255);
    if (!unary) vj_src(1, s2, inv ? idx : 0, (d >> 13) & 1, (d >> 14) & 255);
    u32 res = 3;
    switch (op) {
    case 0x00: vj_e(vj_q3(VJ_VADD, 3, 0, 1)); break;
    case 0x01: case 0x02: case 0x03: case 0x18:                              /* DP3, DP4, DPH, DPHI */
        if (op == 0x03 || op == 0x18) vj_e(vj_s(0xEEB70A00u, 3, 0, 0));       /* a.w = 1 */
        vj_mul(3, 0, 1);
        vj_e(vj_s(0xEE300A00u, 12, 12, 13));
        vj_e(vj_s(0xEE300A00u, 12, 12, 14));
        if (op != 0x01) vj_e(vj_s(0xEE300A00u, 12, 12, 15));
        vj_e(0xF3B40C40u | 6u | 6u << 12);                                    /* vdup.32 q3,d6[0] */
        break;
    case 0x08: vj_mul(3, 0, 1); break;
    case 0x09: case 0x1A: case 0x0A: case 0x1B:                              /* SGE, SLT */
        vj_e(op == 0x09 || op == 0x1A ? vj_q3(VJ_VCGE, 3, 0, 1) : vj_q3(VJ_VCGT, 3, 1, 0));
        vj_e(0xF2C70F50u | (16 & 15) << 12);                                  /* vmov.f32 q8,#1.0 */
        vj_e(vj_q3(VJ_VAND, 3, 3, 8));
        break;
    case 0x0C: case 0x0D:                                                    /* MAX, MIN como en C: a > b ? a : b */
        vj_e(op == 0x0C ? vj_q3(VJ_VCGT, 3, 0, 1) : vj_q3(VJ_VCGT, 3, 1, 0));
        vj_e(vj_q3(VJ_VBSL, 3, 0, 1));
        break;
    case 0x0E: case 0x0F:                                                    /* RCP, RSQ */
        vj_e(vj_s(0xEEB70A00u, 4, 0, 0));                                     /* s4 = 1 */
        if (op == 0x0F) vj_e(vj_s(0xEEB10AC0u, 0, 0, 0));
        vj_e(vj_s(0xEE800A00u, 12, 4, 0));
        vj_e(0xF3B40C40u | 6u | 6u << 12);
        break;
    case 0x13: res = 0; break;
    case 0x04: case 0x19: case 0x05: case 0x06: case 0x0B: case 0x12: case 0x2E: case 0x2F:
        vj_addr(1, 4, VJ_OFF_SCR); vj_vst(0, 1);
        if (!unary) { vj_addr(1, 4, VJ_OFF_SCR + 16); vj_vst(1, 1); }
        vj_e(0xE1A00004u);                                                    /* mov r0,r4 */
        vj_imm(1, w);
        vj_call((uintptr_t)vj_slow);
        if (op == 0x12 || op >= 0x2E) return;
        vj_addr(1, 4, VJ_OFF_SCR + 32); vj_vld(3, 1);
        break;
    default: va.bad = 1; return;
    }
    vj_store(res, dst, d & 15);
}
/* salto hacia delante: se emite con condicion y se completa despues */
static int vj_branch(u32 cond) { vj_e(cond << 28 | 0x0A000000u); return va.n - 1; }
static void vj_patch(int at, int to) { if (!va.bad) va.w[at] |= (u32)(to - at - 2) & 0xFFFFFFu; }
/* deja Z = 1 si NO se cumple la condicion de la instruccion de control w */
static void vj_test(u32 w) {
    u32 op = w >> 26;
    if (op == 0x23 || op == 0x25 || op == 0x28 || op == 0x2C) {
        vj_e(0xE1A00004u);
        vj_imm(1, w);
        vj_call((uintptr_t)vsh_cond);
        vj_e(0xE3500000u);                                                    /* cmp r0,#0 */
    } else {
        vj_imm(0, (u32)(uintptr_t)&pica.r[0x2B0]);
        vj_e(0xE5900000u);
        vj_imm(1, 1u << ((w >> 22) & 15));
        vj_e(0xE1100001u);                                                    /* tst r0,r1 */
    }
}
/* traduce [pc, end). top: la region principal, que acaba en END. brk: saltos pendientes al final del bucle */
static void vj_region(u32 pc, u32 end, int depth, int top, int *brk, int *nbrk) {
    int at[513];
    struct { int insn; u32 target; } fix[64];
    int nfix = 0;
    u32 far = pc;
    if (depth > 6 || end > 512 || pc > end) { va.bad = 1; return; }
    while (pc < end && !va.bad) {
        u32 w = pica.code[pc], op = w >> 26, num = w & 0xFF, dst = (w >> 10) & 0xFFF;
        if (++va.npc > 2000) { va.bad = 1; return; }
        at[pc] = va.n;
        if (op >= 0x30 || op < 0x20 || op == 0x2E || op == 0x2F) { vj_alu(w); pc++; continue; }
        switch (op) {
        case 0x21: pc++; break;
        case 0x22:
            if (va.nexit >= 256) { va.bad = 1; return; }
            va.exits[va.nexit++] = vj_branch(14);
            pc++;
            if (top && far <= pc - 1) end = pc;                               /* nadie salta mas alla */
            break;
        case 0x20: case 0x23: {
            if (!brk || *nbrk >= 32) { va.bad = 1; return; }
            int skip = -1;
            if (op == 0x23) { vj_test(w); skip = vj_branch(0); }
            brk[(*nbrk)++] = vj_branch(14);
            if (skip >= 0) vj_patch(skip, va.n);
            pc++;
            break;
        }
        case 0x24: case 0x25: case 0x26: {
            int skip = -1;
            if (op != 0x24) { vj_test(w); skip = vj_branch(0); }
            vj_region(dst, dst + num, depth + 1, 0, NULL, NULL);
            if (skip >= 0) vj_patch(skip, va.n);
            pc++;
            break;
        }
        case 0x27: case 0x28: {
            if (dst <= pc || dst + num > end) { va.bad = 1; return; }
            vj_test(w);
            int other = vj_branch(0);
            vj_region(pc + 1, dst, depth + 1, 0, brk, nbrk);
            int out = vj_branch(14);
            vj_patch(other, va.n);
            vj_region(dst, dst + num, depth + 1, 0, brk, nbrk);
            vj_patch(out, va.n);
            pc = dst + num;
            break;
        }
        case 0x29: {                                                          /* r6 = vueltas restantes, r7 = paso */
            if (dst < pc || dst + 1 > end || va.loop >= 4) { va.bad = 1; return; }
            vj_e(0xE92D00C0u);                                                /* push {r6,r7} */
            vj_imm(0, (u32)(uintptr_t)&pica.r[0x2B1 + ((w >> 22) & 3)]);
            vj_e(0xE5900000u);
            vj_e(0xE20060FFu);                                                /* and r6,r0,#255 */
            vj_e(0xE7E77850u);                                                /* ubfx r7,r0,#16,#8 */
            vj_e(0xE7E71450u);                                                /* ubfx r1,r0,#8,#8 */
            vj_addr(2, 4, (u32)offsetof(Vsh, a) + 8);
            vj_e(0xE5821000u);                                                /* str r1,[r2] */
            int head = va.n, mine[32], nmine = 0;
            va.loop++;
            vj_region(pc + 1, dst + 1, depth + 1, 0, mine, &nmine);
            va.loop--;
            vj_e(0xE3560000u);                                                /* cmp r6,#0 */
            int done = vj_branch(0);
            vj_e(0xE2466001u);                                                /* sub r6,r6,#1 */
            vj_addr(2, 4, (u32)offsetof(Vsh, a) + 8);
            vj_e(0xE5921000u); vj_e(0xE0811007u); vj_e(0xE5821000u);          /* a[2] += paso */
            int back = vj_branch(14);
            vj_patch(back, head);
            vj_patch(done, va.n);
            for (int i = 0; i < nmine; i++) vj_patch(mine[i], va.n);
            vj_e(0xE8BD00C0u);                                                /* pop {r6,r7} */
            pc = dst + 1;
            break;
        }
        case 0x2C: case 0x2D: {                                               /* JMPC, JMPU: solo hacia delante */
            if (dst <= pc || dst > end || nfix >= 64) { va.bad = 1; return; }
            vj_test(w);
            fix[nfix].insn = vj_branch(op == 0x2C || !(num & 1) ? 1 : 0);
            fix[nfix++].target = dst;
            if (dst > far) far = dst;
            /* las marcas de las posiciones intermedias se rellenan al pasar por ellas */
            for (u32 k = pc + 1; k <= dst && k <= 512; k++) at[k] = -1;
            pc++;
            break;
        }
        default: va.bad = 1; return;
        }
    }
    for (int i = 0; i < nfix && !va.bad; i++) {
        u32 t = fix[i].target;
        if (t == end) vj_patch(fix[i].insn, va.n);
        else if (t < end && at[t] >= 0) vj_patch(fix[i].insn, at[t]);
        else va.bad = 1;                                                      /* salto al interior de un bloque */
    }
}
static VjFn vj_compile(u32 *mem, u32 entry) {
    if (mprotect(mem, VJ_WORDS * 4, PROT_READ | PROT_WRITE)) return NULL;
    va.w = mem; va.n = 0; va.bad = 0; va.npc = 0; va.nexit = 0; va.loop = 0;
    vj_e(0xE92D4FF8u);                                                        /* push {r3-r11,lr} */
    vj_e(0xE1A04000u); vj_e(0xE1A05001u); vj_e(0xE1A0B00Du);                  /* r4 = Vsh, r5 = uniformes, fp = sp */
    vj_region(entry, 512, 0, 1, NULL, NULL);
    for (int i = 0; i < va.nexit; i++) vj_patch(va.exits[i], va.n);
    vj_e(0xE1A0D00Bu);                                                        /* sp = fp (END dentro de un bucle) */
    vj_e(0xE8BD8FF8u);                                                        /* pop {r3-r11,pc} */
    if (mprotect(mem, VJ_WORDS * 4, PROT_READ | PROT_EXEC) || va.bad) return NULL;
    __builtin___clear_cache((char *)mem, (char *)(mem + va.n));
    return (VjFn)(void *)mem;
}
/* funcion para el shader cargado, o NULL si hay que interpretarlo */
static VjFn vj_get(void) {
    u32 entry = pica.r[0x2BA] & 0xFFFF;
    if (!vj.dirty && entry == vj.entry) return vj.cur;
    static int off = -1;
    if (off < 0) { const char *e = getenv("PICA_VJIT"); off = e && e[0] == '0'; }
    vj.dirty = 0; vj.entry = entry; vj.cur = NULL;
    if (off || entry >= 512) return NULL;
    for (int i = 0; i < vj.n; i++) {
        VjProg *p = &vj.p[i];
        if (p->used && p->entry == entry && !memcmp(p->code, pica.code, sizeof p->code) && !memcmp(p->desc, pica.desc, sizeof p->desc))
            return vj.cur = p->fn;
    }
    int slot = vj.n < VJ_CACHE ? vj.n++ : (vj.next++ % VJ_CACHE);
    VjProg *p = &vj.p[slot];
    if (!p->mem) {
        void *m = mmap(NULL, VJ_WORDS * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) return NULL;
        p->mem = m;
    }
    p->used = 1; p->entry = entry;
    memcpy(p->code, pica.code, sizeof p->code); memcpy(p->desc, pica.desc, sizeof p->desc);
    p->fn = vj_compile(p->mem, entry);
    return vj.cur = p->fn;
}
