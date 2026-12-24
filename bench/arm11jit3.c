/*
 * arm11jit3.c - HITO 3a: cobertura de instrucciones + FUZZER DIFERENCIAL.
 *
 * Traduce UNA instruccion ARMv6K a codigo host ARMv7 (AArch32) y la prueba contra un interprete de
 * referencia con miles de instrucciones y estados aleatorios (como hizo el fuzzer del JIT x64 de Citra).
 *
 * Cobertura: datos (imm, shift por inmediato y por REGISTRO), MUL/MLA/UMULL/UMLAL/SMULL/SMLAL, CLZ,
 * LDR/STR/LDRB/STRB, LDRH/STRH/LDRSB/LDRSH, LDM/STM (IA/IB/DA/DB), registros r0-r14 y pc como operando,
 * cargas relativas al pc (ldr rX,[pc,#n]) convertidas en constantes.
 *
 * Mapa de registros host: guest r0-r7 -> r0-r7 | guest sp(r13) -> r8 | r9 = contexto (tabla de paginas)
 * temporales r10,r11,r12,r14 | guest r8-r12 y lr viven en memoria (spill) en [r9-0x100+4*n].
 *
 * Dos sujetos: (1) el ARNES (interprete del codigo host, corre en cualquier PC) y (2) en ARM, el codigo
 * ejecutado de verdad en la CPU. La referencia es siempre el interprete en C.
 *
 * Uso: ./benchjit3 [--trials N] [--seed S] [--only dp|mul|mull|clz|ls|lit|half|ldm] [--no-native] [--maxfail K]
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <signal.h>
#include <unistd.h>
#ifdef __arm__
#include <ucontext.h>
#endif

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef int16_t s16;
typedef int8_t s8;
typedef uint64_t u64;
typedef int64_t s64;

#define AL 14u
enum { OP_AND, OP_EOR, OP_SUB, OP_RSB, OP_ADD, OP_ADC, OP_SBC, OP_RSC,
       OP_TST, OP_TEQ, OP_CMP, OP_CMN, OP_ORR, OP_MOV, OP_BIC, OP_MVN };
enum { LSL, LSR, ASR, ROR };

/* ---- mapa de memoria guest de las pruebas ---- */
#define GRAM_T   0x08000000u
#define GRAM_SZ  0x00010000u
#define GCODE_T  0x00100000u
#define GCODE_SZ 0x00004000u
#define GPC      (GCODE_T + 0x2000u)      /* pc guest de la instruccion probada */
#define WIN_LO   0x6000u
#define WIN_HI   0xC000u
#define WIN_SZ   (WIN_HI - WIN_LO)

/* ---- contexto host (offsets respecto a r9) ---- */
#define OFF_GREG  0x100u   /* greg[n] en r9-0x100+4n */
#define OFF_FLAGS 0xC0u    /* flags en r9-0xC0 */
#define PT_BYTES  (4u << 20)
#define BLK_PRE   0x1000u

/* ---------- codificadores ARM ---------- */
static u32 e_dp_imm(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 imm8) {
    return (c << 28) | (1u << 25) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | imm8;
}
static u32 e_dp_imm_rot(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 rot, u32 imm8) {
    return e_dp_imm(c, op, s, rn, rd, imm8) | (rot << 8);
}
static u32 e_dp_reg(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 shi, u32 sht, u32 rm) {
    return (c << 28) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | (shi << 7) | (sht << 5) | rm;
}
/* LDR/STR con offset inmediato de 12 bits */
static u32 e_lsi(u32 c, u32 l, u32 b, u32 p, u32 u, u32 rn, u32 rd, u32 off) {
    return (c << 28) | (1u << 26) | (p << 24) | (u << 23) | (b << 22) | (l << 20) | (rn << 16) | (rd << 12) | off;
}
/* LDR/STR [rn, rm, lsl #shi] pre-indexado, suma */
static u32 e_lsr(u32 c, u32 l, u32 b, u32 rn, u32 rd, u32 rm, u32 shi) {
    return (c << 28) | 0x07800000u | (b << 22) | (l << 20) | (rn << 16) | (rd << 12) | (shi << 7) | rm;
}
/* LDRH/STRH/LDRSB/LDRSH [rn, rm] ; sh: 1=H 2=SB 3=SH */
static u32 e_mode3(u32 c, u32 l, u32 sh, u32 rt, u32 rn, u32 rm) {
    return (c << 28) | 0x01800000u | (l << 20) | (rn << 16) | (rt << 12) | 0x90u | (sh << 5) | rm;
}
static u32 e_b(u32 c, s32 words) { return (c << 28) | 0x0A000000u | ((u32)words & 0xFFFFFFu); }
static u32 e_ubfx(u32 c, u32 rd, u32 rn, u32 lsb, u32 width) {
    return (c << 28) | 0x07E00000u | ((width - 1) << 16) | (rd << 12) | (lsb << 7) | 0x50u | rn;
}
static u32 e_movw(u32 c, u32 rd, u32 imm16) {
    return (c << 28) | 0x03000000u | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF);
}
static u32 e_movt(u32 c, u32 rd, u32 imm16) {
    return (c << 28) | 0x03400000u | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF);
}
static u32 e_ldm(u32 c, u32 l, u32 rn, u32 list) { return (c << 28) | 0x08800000u | (l << 20) | (rn << 16) | list; }
static u32 e_mrs(u32 c, u32 rd) { return (c << 28) | 0x010F0000u | (rd << 12); }
static u32 e_msr(u32 c, u32 rm) { return (c << 28) | 0x0128F000u | rm; }
#define UDF 0xE7F000F0u

static int enc_selftest(void) {
    struct { const char *n; u32 got, want; } t[] = {
        { "ldrh r3,[r1,r2]",  e_mode3(AL, 1, 1, 3, 1, 2), 0xE19130B2u },
        { "strh r3,[r1,r2]",  e_mode3(AL, 0, 1, 3, 1, 2), 0xE18130B2u },
        { "ldrsb r3,[r1,r2]", e_mode3(AL, 1, 2, 3, 1, 2), 0xE19130D2u },
        { "ldrsh r3,[r1,r2]", e_mode3(AL, 1, 3, 3, 1, 2), 0xE19130F2u },
        { "ldr r12,[r9,r12,lsl#2]", e_lsr(AL, 1, 0, 9, 12, 12, 2), 0xE799C10Cu },
        { "ubfx r11,r10,#2,#8", e_ubfx(AL, 11, 10, 2, 8), 0xE7E7B15Au },
        { "movw r11,#0x1234", e_movw(AL, 11, 0x1234), 0xE301B234u },
        { "movt r10,#0x10", e_movt(AL, 10, 0x10), 0xE340A010u },
        { "ldm r10,{r0-r7}", e_ldm(AL, 1, 10, 0xFF), 0xE89A00FFu },
        { "mrs r11,APSR", e_mrs(AL, 11), 0xE10FB000u },
        { "msr APSR_nzcvq,r10", e_msr(AL, 10), 0xE128F00Au },
        { "ldr r10,[r9,#-0xC0]", e_lsi(AL, 1, 0, 1, 0, 9, 10, 0xC0), 0xE519A0C0u },
    };
    int ok = 1;
    for (unsigned k = 0; k < sizeof t / sizeof t[0]; k++)
        if (t[k].got != t[k].want) {
            printf("autotest codificacion FALLO: %s dio %08x, esperado %08x\n", t[k].n, t[k].got, t[k].want);
            ok = 0;
        }
    return ok;
}

/* =====================================================================
 *  INTERPRETE (referencia para el guest y arnes para el codigo host)
 * ===================================================================== */
typedef struct { u32 R[16]; u32 nzcv; } Cpu;
typedef u8 *(*Xlat)(u32 addr, u32 size, int wr);
static Xlat xl;
static int host_mode;           /* 1 mientras se ejecuta codigo HOST (permite pop {..,pc}) */
static u16 cmask[16];

static void init_cond(void) {
    for (int cond = 0; cond < 16; cond++) {
        u16 m = 0;
        for (int f = 0; f < 16; f++) {
            int N = (f >> 3) & 1, Z = (f >> 2) & 1, C = (f >> 1) & 1, V = f & 1, p;
            switch (cond) {
            case 0: p = Z; break;  case 1: p = !Z; break;
            case 2: p = C; break;  case 3: p = !C; break;
            case 4: p = N; break;  case 5: p = !N; break;
            case 6: p = V; break;  case 7: p = !V; break;
            case 8: p = C && !Z; break;  case 9: p = !C || Z; break;
            case 10: p = (N == V); break;  case 11: p = (N != V); break;
            case 12: p = !Z && (N == V); break;  case 13: p = Z || (N != V); break;
            case 14: p = 1; break;
            default: p = 0; break;
            }
            if (p) m |= (u16)(1u << f);
        }
        cmask[cond] = m;
    }
}
static void ifail(const char *m, u32 pc, u32 w) {
    printf("INTERPRETE: %s (pc=0x%x, palabra/dato=0x%08x)\n", m, pc, w);
    exit(5);
}
static u32 mrd(u32 a, u32 sz, u32 pc) {
    u8 *p = xl(a, sz, 0);
    if (!p) ifail("lectura fuera de rango", pc, a);
    u32 v = 0;
    memcpy(&v, p, sz);
    return v;
}
static void mwr(u32 a, u32 v, u32 sz, u32 pc) {
    u8 *p = xl(a, sz, 1);
    if (!p) ifail("escritura fuera de rango", pc, a);
    memcpy(p, &v, sz);
}

static u32 shift_imm(u32 v, u32 type, u32 n, u32 cin, u32 *cout) {
    switch (type) {
    case 0: if (n == 0) { *cout = cin; return v; } *cout = (v >> (32 - n)) & 1; return v << n;
    case 1: if (n == 0) { *cout = v >> 31; return 0; } *cout = (v >> (n - 1)) & 1; return v >> n;
    case 2: if (n == 0) { *cout = v >> 31; return (u32)((s32)v >> 31); } *cout = (v >> (n - 1)) & 1; return (u32)((s32)v >> n);
    default: if (n == 0) { *cout = v & 1; return (cin << 31) | (v >> 1); } *cout = (v >> (n - 1)) & 1; return (v >> n) | (v << (32 - n));
    }
}
/* shift controlado por registro: n = byte bajo de Rs */
static u32 shift_reg(u32 v, u32 type, u32 n, u32 cin, u32 *cout) {
    if (n == 0) { *cout = cin; return v; }
    switch (type) {
    case 0: if (n < 32) { *cout = (v >> (32 - n)) & 1; return v << n; } *cout = (n == 32) ? (v & 1) : 0; return 0;
    case 1: if (n < 32) { *cout = (v >> (n - 1)) & 1; return v >> n; } *cout = (n == 32) ? (v >> 31) : 0; return 0;
    case 2: if (n < 32) { *cout = (v >> (n - 1)) & 1; return (u32)((s32)v >> n); } *cout = v >> 31; return (u32)((s32)v >> 31);
    default: n &= 31; if (n == 0) { *cout = v >> 31; return v; } *cout = (v >> (n - 1)) & 1; return (v >> n) | (v << (32 - n));
    }
}

static void i_dp(Cpu *s, u32 w, u32 pc) {
    u32 opc = (w >> 21) & 15, S = (w >> 20) & 1, I = (w >> 25) & 1, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15;
    u32 cin = (s->nzcv >> 1) & 1, b, sc = cin;
    int rsf = !I && (w & 0x10);
    if (rsf && (w & 0x80)) ifail("espacio de extension", pc, w);
    if (opc >= 8 && opc <= 11 && !S) ifail("MRS/MSR no soportado", pc, w);
    if (rd == 15) ifail("Rd=pc no soportado", pc, w);
    u32 a = rn == 15 ? pc + (rsf ? 12 : 8) : s->R[rn];
    if (I) {
        u32 rot = ((w >> 8) & 15) * 2, imm = w & 0xFF;
        b = rot ? ((imm >> rot) | (imm << (32 - rot))) : imm;
        if (rot) sc = b >> 31;
    } else {
        u32 v = rm == 15 ? pc + (rsf ? 12 : 8) : s->R[rm];
        if (rsf) {
            u32 rs = (w >> 8) & 15;
            if (rs == 15) ifail("Rs=pc", pc, w);
            b = shift_reg(v, (w >> 5) & 3, s->R[rs] & 0xFF, cin, &sc);
        } else b = shift_imm(v, (w >> 5) & 3, (w >> 7) & 31, cin, &sc);
    }
    u32 res = 0, x = 0, y = 0, ci = 0;
    int arith = 0, wr = 1;
    switch (opc) {
    case OP_AND: res = a & b; break;
    case OP_EOR: res = a ^ b; break;
    case OP_TST: res = a & b; wr = 0; break;
    case OP_TEQ: res = a ^ b; wr = 0; break;
    case OP_ORR: res = a | b; break;
    case OP_MOV: res = b; break;
    case OP_BIC: res = a & ~b; break;
    case OP_MVN: res = ~b; break;
    case OP_SUB: arith = 1; x = a; y = ~b; ci = 1; break;
    case OP_RSB: arith = 1; x = b; y = ~a; ci = 1; break;
    case OP_ADD: arith = 1; x = a; y = b; break;
    case OP_ADC: arith = 1; x = a; y = b; ci = cin; break;
    case OP_SBC: arith = 1; x = a; y = ~b; ci = cin; break;
    case OP_RSC: arith = 1; x = b; y = ~a; ci = cin; break;
    case OP_CMP: arith = 1; x = a; y = ~b; ci = 1; wr = 0; break;
    default:     arith = 1; x = a; y = b; wr = 0; break;
    }
    if (arith) {
        u64 t = (u64)x + y + ci;
        res = (u32)t;
        if (S) s->nzcv = ((res >> 31) << 3) | ((u32)(res == 0) << 2) | ((u32)(t >> 32) << 1) | (((x ^ res) & (y ^ res)) >> 31);
    } else if (S) {
        s->nzcv = ((res >> 31) << 3) | ((u32)(res == 0) << 2) | (sc << 1) | (s->nzcv & 1);
    }
    if (wr) s->R[rd] = res;
}

/* ejecuta una instruccion; devuelve el siguiente pc */
static u32 istep(Cpu *s, u32 w, u32 pc) {
    u32 *R = s->R, next = pc + 4, c = w >> 28, top = (w >> 25) & 7;
    if (!((cmask[c] >> s->nzcv) & 1)) return next;
    if ((w & 0x0F8000F0u) == 0x00800090u) {                                   /* UMULL/UMLAL/SMULL/SMLAL */
        u32 hi = (w >> 16) & 15, lo = (w >> 12) & 15, rs = (w >> 8) & 15, rm = w & 15;
        u32 A = (w >> 21) & 1, U = (w >> 22) & 1, S = (w >> 20) & 1;
        if (hi == 15 || lo == 15 || rs == 15 || rm == 15 || hi == lo) ifail("mul largo no soportado", pc, w);
        u64 p = U ? (u64)((s64)(s32)R[rm] * (s64)(s32)R[rs]) : (u64)R[rm] * R[rs];
        if (A) p += ((u64)R[hi] << 32) | R[lo];
        R[lo] = (u32)p; R[hi] = (u32)(p >> 32);
        if (S) s->nzcv = ((u32)(p >> 63) << 3) | ((u32)(p == 0) << 2) | (s->nzcv & 3);
    } else if ((w & 0x0FC000F0u) == 0x90u) {                                  /* MUL/MLA */
        u32 rd = (w >> 16) & 15, rn = (w >> 12) & 15, rs = (w >> 8) & 15, rm = w & 15;
        if (rd == 15 || rn == 15 || rs == 15 || rm == 15) ifail("mul no soportado", pc, w);
        u32 r = R[rm] * R[rs];
        if (w & (1u << 21)) r += R[rn];
        R[rd] = r;
        if (w & (1u << 20)) s->nzcv = ((r >> 31) << 3) | ((u32)(r == 0) << 2) | (s->nzcv & 3);
    } else if ((w & 0x0FFF0FF0u) == 0x016F0F10u) {                            /* CLZ */
        u32 rd = (w >> 12) & 15, rm = w & 15;
        if (rd == 15 || rm == 15) ifail("clz con pc", pc, w);
        R[rd] = R[rm] ? (u32)__builtin_clz(R[rm]) : 32;
    } else if ((w & 0x0FE00070u) == 0x07E00050u) {                            /* UBFX (solo host) */
        u32 rd = (w >> 12) & 15, lsb = (w >> 7) & 31, wd = ((w >> 16) & 31) + 1, rn = w & 15;
        u32 v = R[rn] >> lsb;
        R[rd] = wd >= 32 ? v : (v & ((1u << wd) - 1));
    } else if ((w & 0x0FF00000u) == 0x03000000u) {                            /* MOVW (solo host) */
        R[(w >> 12) & 15] = (((w >> 16) & 15) << 12) | (w & 0xFFF);
    } else if ((w & 0x0FF00000u) == 0x03400000u) {                            /* MOVT (solo host) */
        u32 rd = (w >> 12) & 15;
        R[rd] = (R[rd] & 0xFFFFu) | (((((w >> 16) & 15) << 12) | (w & 0xFFF)) << 16);
    } else if ((w & 0x0FFF0FFFu) == 0x010F0000u) {                            /* MRS (solo host) */
        R[(w >> 12) & 15] = s->nzcv << 28;
    } else if ((w & 0x0FFFF000u) == 0x0328F000u) {                            /* MSR imm (solo host) */
        u32 rot = ((w >> 8) & 15) * 2, imm = w & 0xFF;
        s->nzcv = (rot ? ((imm >> rot) | (imm << (32 - rot))) : imm) >> 28;
    } else if ((w & 0x0FFFFFF0u) == 0x0128F000u) {                            /* MSR reg (solo host) */
        s->nzcv = R[w & 15] >> 28;
    } else if (top == 0 && (w & 0x90) == 0x90 && (w & 0x60)) {               /* LDRH/STRH/LDRSB/LDRSH */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, Ii = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, rt = (w >> 12) & 15, rm = w & 15, sh = (w >> 5) & 3;
        if (rt == 15 || (!L && sh != 1) || (!P && W) || (!Ii && rm == 15) || (rn == 15 && (!P || W)))
            ifail("acceso halfword no soportado", pc, w);
        u32 off = Ii ? (((w >> 4) & 0xF0) | (w & 0xF)) : R[rm];
        u32 base = rn == 15 ? pc + 8 : R[rn];
        u32 res = U ? base + off : base - off, addr = P ? res : base;
        int wb = (!P) || W;
        if (sh != 2 && (addr & 1)) ifail("halfword desalineado", pc, addr);
        if (L) {
            u32 v = sh == 2 ? (u32)(s32)(s8)mrd(addr, 1, pc) : sh == 3 ? (u32)(s32)(s16)mrd(addr, 2, pc) : mrd(addr, 2, pc);
            if (wb) R[rn] = res;
            R[rt] = v;
        } else {
            mwr(addr, R[rt] & 0xFFFF, 2, pc);
            if (wb) R[rn] = res;
        }
    } else if (top == 0 || top == 1) {
        if (w == 0xE12FFF1Eu) ifail("BX no soportado en este hito", pc, w);
        i_dp(s, w, pc);
    } else if (top == 2 || top == 3) {                                        /* LDR/STR/LDRB/STRB */
        u32 isreg = (w >> 25) & 1, P = (w >> 24) & 1, U = (w >> 23) & 1, B = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, off, dummy;
        if (rd == 15 || (rn == 15 && (!P || W))) ifail("LDR/STR con pc no soportado", pc, w);
        if (isreg) {
            u32 rm = w & 15;
            if (rm == 15 || (w & 0x10)) ifail("offset por registro no soportado", pc, w);
            off = shift_imm(R[rm], (w >> 5) & 3, (w >> 7) & 31, (s->nzcv >> 1) & 1, &dummy);
        } else off = w & 0xFFF;
        u32 base = rn == 15 ? pc + 8 : R[rn], res = U ? base + off : base - off, addr = P ? res : base;
        int wb = (!P) || W;
        if (!B && (addr & 3)) ifail("LDR/STR desalineado", pc, addr);
        if (L) {
            u32 v = mrd(addr, B ? 1 : 4, pc);
            if (wb) R[rn] = res;
            R[rd] = v;
        } else {
            mwr(addr, R[rd], B ? 1 : 4, pc);
            if (wb) R[rn] = res;
        }
    } else if (top == 4) {                                                    /* LDM/STM */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, S = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, list = w & 0xFFFF, n = (u32)__builtin_popcount(list);
        if (S || rn == 15 || !list || ((list & 0x8000) && !(host_mode && L))) ifail("LDM/STM no soportado", pc, w);
        u32 base = R[rn];
        u32 start = U ? (P ? base + 4 : base) : (P ? base - 4 * n : base - 4 * n + 4), cnt = 0;
        for (u32 i = 0; i < 16; i++) {
            if (!(list & (1u << i))) continue;
            u32 a = start + 4 * cnt++;
            if (i == 15) next = mrd(a, 4, pc) & ~1u;           /* solo codigo host: pop {..,pc} */
            else if (L) R[i] = mrd(a, 4, pc); else mwr(a, R[i], 4, pc);
        }
        if (W) R[rn] = U ? base + 4 * n : base - 4 * n;
    } else if (top == 5) {                                                    /* B (solo host) */
        if ((w >> 24) & 1) ifail("BL en codigo host", pc, w);
        next = pc + 8 + 4u * (u32)(((s32)(w << 8)) >> 8);
    } else if ((w & 0x0FFFFFF0u) == 0x012FFF10u) {
        next = R[w & 15] & ~1u;
    } else if (w == UDF) {
        ifail("UDF", pc, w);
    } else ifail("instruccion no soportada", pc, w);
    return next;
}

/* =====================================================================
 *  TRADUCTOR (una instruccion)
 * ===================================================================== */
static const int HM[16] = { 0, 1, 2, 3, 4, 5, 6, 7, -1, -1, -1, -1, -1, 8, -1, -1 };
static const u32 TREG[4] = { 10, 11, 12, 14 };
static int tmask, gtemp[16];
static u32 gwritten, cc;
static u32 hbuf[256];
static int hn, skip_at = -1;
static u32 saved_cc;
static u8 gcode_mem[GCODE_SZ];

static void E(u32 w) { hbuf[hn++] = w; }
static void tfail(const char *m, u32 w) { fprintf(stderr, "traductor: %s (0x%08x)\n", m, w); exit(2); }
static int t_alloc(void) {
    for (int i = 0; i < 4; i++)
        if (!(tmask & (1 << i))) { tmask |= 1 << i; return (int)TREG[i]; }
    tfail("sin registros temporales", 0);
    return -1;
}
static void t_free(int r) { for (int i = 0; i < 4; i++) if ((int)TREG[i] == r) tmask &= ~(1 << i); }
static void t_reset(void) { tmask = 0; gwritten = 0; for (int i = 0; i < 16; i++) gtemp[i] = -1; }
static void econst(int r, u32 v) { E(e_movw(cc, (u32)r, v & 0xFFFF)); if (v >> 16) E(e_movt(cc, (u32)r, v >> 16)); }
static u32 slot(u32 g) { return OFF_GREG - 4 * g; }

/* registro host con el valor del registro guest g */
static int rsrc(u32 g, int rs_form) {
    if (g == 15) {
        if (gtemp[15] < 0) { gtemp[15] = t_alloc(); econst(gtemp[15], GPC + (rs_form ? 12u : 8u)); }
        return gtemp[15];
    }
    if (HM[g] >= 0) return HM[g];
    if (gtemp[g] >= 0) return gtemp[g];
    int t = t_alloc();
    E(e_lsi(cc, 1, 0, 1, 0, 9, (u32)t, slot(g)));
    gtemp[g] = t;
    return t;
}
/* registro host donde escribir el registro guest g */
static int rdst(u32 g) {
    if (HM[g] >= 0) return HM[g];
    if (gtemp[g] < 0) gtemp[g] = t_alloc();
    gwritten |= 1u << g;
    return gtemp[g];
}
static void drop(u32 g) {
    if (g < 16 && gtemp[g] >= 0 && !((gwritten >> g) & 1)) { t_free(gtemp[g]); gtemp[g] = -1; }
}
static void commit(void) {
    for (u32 g = 0; g < 16; g++)
        if ((gwritten >> g) & 1) E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)gtemp[g], slot(g)));
}
/* si la instruccion pone flags y escribe un registro en memoria, la condicion se evalua con un salto */
static void cond_begin(int need_skip, u32 c) {
    cc = c; skip_at = -1;
    if (need_skip && c != AL) { skip_at = hn; E(0); saved_cc = c; cc = AL; }
}
static void cond_end(void) {
    if (skip_at >= 0) { hbuf[skip_at] = e_b(saved_cc ^ 1u, hn - (skip_at + 2)); skip_at = -1; }
}

static void tr_dp(u32 w, u32 c) {
    u32 opc = (w >> 21) & 15, S = (w >> 20) & 1, I = (w >> 25) & 1, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, rs = (w >> 8) & 15;
    int rsf = !I && (w & 0x10);
    if (rsf && (w & 0x80)) tfail("espacio de extension", w);
    if (opc >= 8 && opc <= 11 && !S) tfail("MRS/MSR/BX no soportado", w);
    int writes = !(opc >= 8 && opc <= 11), uses_rn = !(opc == OP_MOV || opc == OP_MVN);
    if (writes && rd == 15) tfail("destino pc no soportado", w);
    if (rsf && (rn == 15 || rm == 15 || rs == 15)) tfail("pc en shift por registro", w);
    cond_begin(S && writes && HM[rd] < 0, c);
    int hrn = uses_rn ? rsrc(rn, rsf) : 0, hrm = 0, hrs = 0;
    if (!I) hrm = rsrc(rm, rsf);
    if (rsf) hrs = rsrc(rs, 0);
    int hrd = writes ? rdst(rd) : 0;
    u32 op2 = I ? (w & 0xFFF) : rsf ? (((u32)hrs << 8) | (w & 0xF0) | (u32)hrm) : ((w & 0xFF0) | (u32)hrm);
    E((cc << 28) | (w & 0x03F00000u) | ((u32)hrn << 16) | ((u32)hrd << 12) | op2);
    commit();
    cond_end();
}

static void tr_mul(u32 w, u32 c) {
    u32 rd = (w >> 16) & 15, rn = (w >> 12) & 15, rs = (w >> 8) & 15, rm = w & 15, A = (w >> 21) & 1, S = (w >> 20) & 1;
    if (rd == 15 || rn == 15 || rs == 15 || rm == 15) tfail("mul con pc", w);
    cond_begin(S && HM[rd] < 0, c);
    int hrm = rsrc(rm, 0), hrs = rsrc(rs, 0), hrn = A ? rsrc(rn, 0) : 0, hrd = rdst(rd);
    E((cc << 28) | (w & 0x00300090u) | ((u32)hrd << 16) | ((u32)hrn << 12) | ((u32)hrs << 8) | (u32)hrm);
    commit();
    cond_end();
}

static void tr_mull(u32 w, u32 c) {
    u32 hi = (w >> 16) & 15, lo = (w >> 12) & 15, rs = (w >> 8) & 15, rm = w & 15, A = (w >> 21) & 1, S = (w >> 20) & 1;
    if (hi == 15 || lo == 15 || rs == 15 || rm == 15 || hi == lo) tfail("mul largo no soportado", w);
    cond_begin(S && (HM[hi] < 0 || HM[lo] < 0), c);
    int hrm = rsrc(rm, 0), hrs = rsrc(rs, 0);
    if (A) { rsrc(lo, 0); rsrc(hi, 0); }
    int hlo = rdst(lo), hhi = rdst(hi);
    E((cc << 28) | (w & 0x00F00090u) | ((u32)hhi << 16) | ((u32)hlo << 12) | ((u32)hrs << 8) | (u32)hrm);
    commit();
    cond_end();
}

static void tr_clz(u32 w, u32 c) {
    u32 rd = (w >> 12) & 15, rm = w & 15;
    if (rd == 15 || rm == 15) tfail("clz con pc", w);
    cond_begin(0, c);
    int hrm = rsrc(rm, 0), hrd = rdst(rd);
    E((cc << 28) | 0x016F0F10u | ((u32)hrd << 12) | (u32)hrm);
    commit();
    cond_end();
}

typedef struct { u32 up, isreg, rm, sht, shi, imm, half; } Off;
/* dst = base +/- offset */
static void emit_off(const Off *o, u32 dst, u32 base, int offreg) {
    u32 op = o->up ? OP_ADD : OP_SUB;
    if (o->isreg) E(e_dp_reg(cc, op, 0, base, dst, o->shi, o->sht, (u32)offreg));
    else if (o->imm <= 255) E(e_dp_imm(cc, op, 0, base, dst, o->imm));
    else { int t = t_alloc(); E(e_movw(cc, (u32)t, o->imm)); E(e_dp_reg(cc, op, 0, base, dst, 0, 0, (u32)t)); t_free(t); }
}

static void tr_mem(u32 w, u32 c, int half) {
    u32 P = (w >> 24) & 1, U = (w >> 23) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
    u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, B = 0, sh = 0;
    Off o = { U, 0, rm, 0, 0, 0, (u32)half };
    if (half) {
        sh = (w >> 5) & 3; o.isreg = !((w >> 22) & 1); o.imm = ((w >> 4) & 0xF0) | (w & 0xF);
        if (!L && sh != 1) tfail("LDRD/STRD no soportado", w);
        if (!P && W) tfail("acceso no privilegiado no soportado", w);
    } else {
        B = (w >> 22) & 1; o.isreg = (w >> 25) & 1; o.sht = (w >> 5) & 3; o.shi = (w >> 7) & 31; o.imm = w & 0xFFF;
        if (o.isreg && (w & 0x10)) tfail("offset por registro no valido", w);
    }
    if (rd == 15 || (rn == 15 && (!P || W)) || (o.isreg && rm == 15)) tfail("LDR/STR con pc no soportado", w);
    int wb = (!P) || W;

    /* carga relativa al pc: se convierte en una constante leida del codigo guest */
    if (!half && L && !B && rn == 15 && !o.isreg && P && !W) {
        u32 addr = U ? GPC + 8 + o.imm : GPC + 8 - o.imm;
        if (addr >= GCODE_T && addr + 4 <= GCODE_T + GCODE_SZ) {
            u32 v;
            memcpy(&v, gcode_mem + (addr - GCODE_T), 4);
            cond_begin(0, c);
            econst(rdst(rd), v);
            commit();
            cond_end();
            return;
        }
    }

    cond_begin(0, c);
    int base = rsrc(rn, 0), off = o.isreg ? rsrc(rm, 0) : -1, ea;
    if (P) {
        ea = t_alloc();
        emit_off(&o, (u32)ea, (u32)base, off);
        if (L || rd != rn) drop(rn);
        if (o.isreg && (L || rd != rm)) drop(rm);
        if (wb) {
            if (HM[rn] >= 0) E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)HM[rn], 0, LSL, (u32)ea));
            else E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)ea, slot(rn)));
        }
    } else ea = base;
    /* post-indexado con carga cuyo destino es el propio registro de offset: la base nueva se calcula antes */
    int nb = -1;
    if (!P && o.isreg && L && rd == rm) { nb = t_alloc(); emit_off(&o, (u32)nb, (u32)base, off); }
    int pg = t_alloc();
    E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)ea));
    E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
    int reg = L ? rdst(rd) : rsrc(rd, 0);
    if (half) E(e_mode3(cc, L, sh, (u32)reg, (u32)ea, (u32)pg));
    else E(e_lsr(cc, L, B, (u32)ea, (u32)reg, (u32)pg, 0));
    if (nb >= 0) {
        if (HM[rn] >= 0) E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)HM[rn], 0, LSL, (u32)nb));
        else E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)nb, slot(rn)));
    } else if (!P) {                                                   /* post-indexado: actualizar la base */
        if (HM[rn] >= 0) emit_off(&o, (u32)HM[rn], (u32)HM[rn], off);
        else { emit_off(&o, (u32)base, (u32)base, off); E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)base, slot(rn))); }
    }
    commit();
    cond_end();
}

static void tr_ldm(u32 w, u32 c) {
    u32 P = (w >> 24) & 1, U = (w >> 23) & 1, S = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
    u32 rn = (w >> 16) & 15, list = w & 0xFFFF;
    int n = __builtin_popcount(list);
    if (S || rn == 15 || (list & 0x8000) || !list) tfail("LDM/STM no soportado", w);
    cond_begin(0, c);
    int base = rsrc(rn, 0);
    int soff = U ? (P ? 4 : 0) : (P ? -4 * n : -4 * n + 4), A = base;
    if (soff) {
        A = t_alloc();
        if (soff > 0) E(e_dp_imm(cc, OP_ADD, 0, (u32)base, (u32)A, (u32)soff));
        else E(e_dp_imm(cc, OP_SUB, 0, (u32)base, (u32)A, (u32)-soff));
    }
    int pg = t_alloc();
    E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)A));
    E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
    E(e_dp_reg(cc, OP_ADD, 0, (u32)A, (u32)pg, 0, LSL, (u32)pg));
    if (A != base) t_free(A);
    if (!(list & ~0xFFu)) {
        E(e_ldm(cc, L, (u32)pg, list));                                /* solo r0-r7: una sola ldm/stm */
    } else {
        u32 k = 0;
        for (u32 i = 0; i < 15; i++) {
            if (!(list & (1u << i))) continue;
            if (HM[i] >= 0) E(e_lsi(cc, L, 0, 1, 1, (u32)pg, (u32)HM[i], 4 * k));
            else {
                int v = t_alloc();
                if (L) { E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, (u32)v, 4 * k)); E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)v, slot(i))); }
                else   { E(e_lsi(cc, 1, 0, 1, 0, 9, (u32)v, slot(i))); E(e_lsi(cc, 0, 0, 1, 1, (u32)pg, (u32)v, 4 * k)); }
                t_free(v);
            }
            k++;
        }
    }
    if (W) {
        u32 op = U ? OP_ADD : OP_SUB;
        if (HM[rn] >= 0) E(e_dp_imm(cc, op, 0, (u32)HM[rn], (u32)HM[rn], 4u * (u32)n));
        else { E(e_dp_imm(cc, op, 0, (u32)base, (u32)base, 4u * (u32)n)); E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)base, slot(rn))); }
    }
    cond_end();
}

static void translate_insn(u32 w) {
    t_reset();
    u32 c = w >> 28, top = (w >> 25) & 7;
    if (c == 15) tfail("cond=0xF no soportada", w);
    if ((w & 0x0F8000F0u) == 0x00800090u) tr_mull(w, c);
    else if ((w & 0x0FC000F0u) == 0x90u) tr_mul(w, c);
    else if ((w & 0x0FFF0FF0u) == 0x016F0F10u) tr_clz(w, c);
    else if (top == 0 && (w & 0x90) == 0x90 && (w & 0x60)) tr_mem(w, c, 1);
    else if (top == 0 || top == 1) tr_dp(w, c);
    else if (top == 2 || top == 3) tr_mem(w, c, 0);
    else if (top == 4) tr_ldm(w, c);
    else tfail("instruccion no soportada", w);
}

static void emit_prologue(void) {
    E(0xE92D4FF0u);                                       /* push {r4-r11,lr} */
    E(e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, LSL, 0));          /* mov r9,r0 */
    E(e_lsi(AL, 1, 0, 1, 0, 9, 10, OFF_FLAGS));           /* ldr r10,[r9,#-0xC0] */
    E(e_msr(AL, 10));                                     /* msr APSR_nzcvq,r10 */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));         /* sub r10,r9,#0x100 */
    E(e_ldm(AL, 1, 10, 0xFF));                            /* ldm r10,{r0-r7} */
    E(e_lsi(AL, 1, 0, 1, 1, 10, 8, 52));                  /* ldr r8,[r10,#52] (guest sp) */
}
static void emit_epilogue(void) {
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));         /* sub r10,r9,#0x100 */
    E(e_ldm(AL, 0, 10, 0xFF));                            /* stm r10,{r0-r7} */
    E(e_lsi(AL, 0, 0, 1, 1, 10, 8, 52));                  /* str r8,[r10,#52] */
    E(e_mrs(AL, 11));                                     /* mrs r11,APSR */
    E(e_lsi(AL, 0, 0, 1, 0, 9, 11, OFF_FLAGS));           /* str r11,[r9,#-0xC0] */
    E(0xE8BD8FF0u);                                       /* pop {r4-r11,pc} */
}

/* =====================================================================
 *  MAQUINA HOST: memoria real (ARM) o simulada (arnes)
 * ===================================================================== */
#define HMEM_SIZE  0x600000u
#define CODE_OFF   0x001000u
#define BLOCK_OFF  0x010000u
#define RAM_OFF    0x430000u
#define HSTACK_TOP 0x5FFFF0u
#define HMAGIC     0xFFFF0000u

static int use_harness = 1;
static u8 *hmem;
static u32 h_code, h_ctx, h_ram;
static void *nat_code, *nat_blk, *nat_ram;
static u8 gram[GRAM_SZ];

static u8 *P(u32 a) { return use_harness ? hmem + a : (u8 *)(uintptr_t)a; }
static void w32(u32 a, u32 v) { memcpy(P(a), &v, 4); }
static u32 r32(u32 a) { u32 v; memcpy(&v, P(a), 4); return v; }
static void die(const char *m) { perror(m); exit(3); }

static u8 *xl_ref(u32 a, u32 size, int wr) {
    if (a >= GRAM_T && a - GRAM_T + size <= GRAM_SZ) return gram + (a - GRAM_T);
    if (!wr && a >= GCODE_T && a - GCODE_T + size <= GCODE_SZ) return gcode_mem + (a - GCODE_T);
    return NULL;
}
static u8 *xl_h(u32 a, u32 size, int wr) {
    (void)wr;
    if (a + size > HMEM_SIZE || a + size < a) return NULL;
    return hmem + a;
}

static void setup_machine(void) {
    if (use_harness) {
        free(hmem);
        hmem = calloc(1, HMEM_SIZE);
        if (!hmem) die("calloc");
        h_code = CODE_OFF; h_ctx = BLOCK_OFF + BLK_PRE; h_ram = RAM_OFF;
    } else {
        nat_blk = mmap(NULL, PT_BYTES + BLK_PRE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_ram = mmap(NULL, GRAM_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_code = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nat_blk == MAP_FAILED || nat_ram == MAP_FAILED || nat_code == MAP_FAILED) die("mmap");
        h_ctx = (u32)(uintptr_t)nat_blk + BLK_PRE;
        h_ram = (u32)(uintptr_t)nat_ram;
        h_code = (u32)(uintptr_t)nat_code;
    }
    for (u32 p = 0; p < (GRAM_SZ >> 12); p++)                  /* tabla de paginas */
        w32(h_ctx + ((GRAM_T >> 12) + p) * 4, h_ram - GRAM_T);
}

static void install_code(void) {
    if (use_harness) { memcpy(P(h_code), hbuf, (size_t)hn * 4); return; }
    if (mprotect(nat_code, 4096, PROT_READ | PROT_WRITE) != 0) die("mprotect(RW)");
    memcpy(nat_code, hbuf, (size_t)hn * 4);
    __builtin___clear_cache((char *)nat_code, (char *)nat_code + (size_t)hn * 4);
    if (mprotect(nat_code, 4096, PROT_READ | PROT_EXEC) != 0) die("mprotect(PROT_EXEC)");
}

#ifdef __arm__
static void on_sig(int sg, siginfo_t *si, void *uc_) {
    ucontext_t *uc = (ucontext_t *)uc_;
    unsigned long pc = uc->uc_mcontext.arm_pc;
    fprintf(stderr, "\nSENAL %d en pc=0x%08lx direccion=%p", sg, pc, si->si_addr);
    if (pc >= h_code && pc < h_code + 4096) fprintf(stderr, " (palabra host #%lu)", (pc - h_code) / 4);
    fprintf(stderr, "\n");
    _exit(4);
}
static void native_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sig; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGBUS, &sa, NULL);
}
static void native_call(void) { ((void (*)(void *))(uintptr_t)h_code)((void *)(uintptr_t)h_ctx); }
#endif

static void harness_run(void) {
    Cpu s;
    memset(&s, 0, sizeof s);
    s.R[0] = h_ctx; s.R[13] = HSTACK_TOP; s.R[14] = HMAGIC; s.R[15] = h_code;
    u64 steps = 0;
    Xlat saved = xl;
    xl = xl_h;
    host_mode = 1;
    while (s.R[15] != HMAGIC) {
        if (++steps > 100000) ifail("demasiados pasos", s.R[15], 0);
        u32 pc = s.R[15], w = mrd(pc, 4, pc);
        s.R[15] = istep(&s, w, pc);
    }
    xl = saved;
    host_mode = 0;
}

/* =====================================================================
 *  FUZZER
 * ===================================================================== */
static u32 rs_ = 0x2545F491u;
static u32 rnd(void) { rs_ ^= rs_ << 13; rs_ ^= rs_ >> 17; rs_ ^= rs_ << 5; return rs_; }
static u32 rn_(u32 n) { return rnd() % n; }

typedef struct { u32 w, R[16], nzcv; u8 win[WIN_SZ]; int cls; } Trial;
enum { C_DP, C_MUL, C_MULL, C_CLZ, C_LS, C_LIT, C_HALF, C_LDM, C_N };
static const char *cname[C_N] = { "dp", "mul", "mull", "clz", "ls", "lit", "half", "ldm" };

static u32 rcond(void) { return rn_(15); }
static u32 rbase(void) { return GRAM_T + 0x8000u + rn_(0x800) * 4; }           /* alineada, en el centro de la ventana */

static void gen(Trial *t, int cls) {
    t->cls = cls;
    for (int i = 0; i < 15; i++) t->R[i] = rnd();
    t->R[15] = 0;
    t->nzcv = rnd() & 15;
    for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t->win + i, &v, 4); }
    u32 c = rcond(), w = 0;
    for (;;) {
        switch (cls) {
        case C_DP: {
            u32 opc = rn_(16), S = rnd() & 1, form = rn_(3), rd = rn_(15), rn = rn_(16), rm = rn_(16), rs = rn_(15);
            if (opc >= 8 && opc <= 11) { S = 1; rd = 0; }
            if (opc == OP_MOV || opc == OP_MVN) rn = 0;
            w = (c << 28) | (opc << 21) | (S << 20) | (rn << 16) | (rd << 12);
            if (form == 0) w |= (1u << 25) | (rn_(16) << 8) | rn_(256);
            else if (form == 1) w |= (rn_(32) << 7) | (rn_(4) << 5) | rm;
            else { if (rn == 15 && opc != OP_MOV && opc != OP_MVN) rn = rn_(15); if (rm == 15) rm = rn_(15);
                   w = (w & ~(15u << 16)) | (rn << 16);
                   w |= (rs << 8) | (rn_(4) << 5) | 0x10u | rm; }
            break;
        }
        case C_MUL: {
            u32 A = rnd() & 1, S = rnd() & 1, rd = rn_(15), rn = A ? rn_(15) : 0, rs = rn_(15), rm = rn_(15);
            w = (c << 28) | (A << 21) | (S << 20) | (rd << 16) | (rn << 12) | (rs << 8) | 0x90u | rm;
            break;
        }
        case C_MULL: {
            u32 hi = rn_(15), lo = rn_(15), rs = rn_(15), rm = rn_(15);
            if (hi == lo) continue;
            w = (c << 28) | (1u << 23) | ((rnd() & 1) << 22) | ((rnd() & 1) << 21) | ((rnd() & 1) << 20) | (hi << 16) | (lo << 12) | (rs << 8) | 0x90u | rm;
            break;
        }
        case C_CLZ: {
            w = (c << 28) | 0x016F0F10u | (rn_(15) << 12) | rn_(15);
            if (rnd() % 4 == 0) t->R[w & 15] = rnd() >> rn_(32);
            break;
        }
        case C_LS: case C_LIT: {
            u32 L = rnd() & 1, B = rnd() & 1, P = rnd() & 1, U = rnd() & 1, W = rnd() & 1, isreg = rnd() & 1;
            u32 rn = rn_(15), rd = rn_(15), rm = rn_(15);
            if (cls == C_LIT) { L = 1; P = 1; W = 0; isreg = 0; rn = 15; B = 0; }
            if (!P) W = 0;
            u32 wb = !P || W;
            if (wb && rn == rd) continue;
            if (isreg && (rm == rn || (wb && rm == rd && 0))) continue;
            w = (c << 28) | (1u << 26) | (isreg << 25) | (P << 24) | (U << 23) | (B << 22) | (W << 21) | (L << 20) | (rn << 16) | (rd << 12);
            if (isreg) {
                u32 shi = rn_(B ? 4 : 3);
                w |= (shi << 7) | rm;
                if (rn != 15) t->R[rm] = rn_(0x40) * 4;
            } else w |= (B ? rn_(4096) : rn_(1024) * 4);
            if (rn != 15) t->R[rn] = rbase();
            break;
        }
        case C_HALF: {
            u32 L = rnd() & 1, sh = L ? 1 + rn_(3) : 1, P = rnd() & 1, U = rnd() & 1, W = rnd() & 1, Ii = rnd() & 1;
            u32 rn = rn_(15), rd = rn_(15), rm = rn_(15);
            if (!P) W = 0;
            u32 wb = !P || W;
            if (wb && rn == rd) continue;
            if (!Ii && rm == rn) continue;
            u32 imm = sh == 2 ? rn_(256) : rn_(128) * 2;
            w = (c << 28) | (P << 24) | (U << 23) | (Ii << 22) | (W << 21) | (L << 20) | (rn << 16) | (rd << 12) | 0x90u | (sh << 5);
            if (Ii) w |= ((imm & 0xF0) << 4) | (imm & 0xF); else w |= rm;
            t->R[rn] = rbase();
            if (!Ii) t->R[rm] = sh == 2 ? rn_(0x100) : rn_(0x80) * 2;
            break;
        }
        default: { /* C_LDM */
            u32 P = rnd() & 1, U = rnd() & 1, W = rnd() & 1, L = rnd() & 1, rn = rn_(15), list = 0;
            u32 want = 1 + rn_(8);
            while ((u32)__builtin_popcount(list) < want) list |= 1u << rn_(15);
            if (W && (list >> rn & 1)) continue;
            w = (c << 28) | (1u << 27) | (P << 24) | (U << 23) | (W << 21) | (L << 20) | (rn << 16) | list;
            t->R[rn] = rbase();
            break;
        }
        }
        break;
    }
    t->w = w;
}

static void describe_regs(const char *tag, const u32 *R, u32 nzcv) {
    printf("  %s: ", tag);
    for (int i = 0; i < 15; i++) printf("r%d=%08x ", i, R[i]);
    printf("nzcv=%x\n", nzcv);
}

typedef struct { u32 R[16], nzcv; u8 win[WIN_SZ]; } Out;

static void run_ref(const Trial *t, Out *o) {
    Cpu s;
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv;
    memset(gram, 0, sizeof gram);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref;
    istep(&s, t->w, GPC);
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
}

static void run_subject(const Trial *t, Out *o) {
    hn = 0;
    emit_prologue();
    translate_insn(t->w);
    emit_epilogue();
    install_code();
    for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, t->R[i]);
    w32(h_ctx - OFF_FLAGS, t->nzcv << 28);
    memcpy(P(h_ram + WIN_LO), t->win, WIN_SZ);
    if (use_harness) harness_run();
#ifdef __arm__
    else native_call();
#endif
    for (u32 i = 0; i < 15; i++) o->R[i] = r32(h_ctx - OFF_GREG + 4 * i);
    o->R[15] = 0;
    o->nzcv = r32(h_ctx - OFF_FLAGS) >> 28;
    memcpy(o->win, P(h_ram + WIN_LO), WIN_SZ);
}

static int fuzz(const char *label, u32 trials, u32 seed, int only, int maxfail) {
    rs_ = seed ? seed : 1;
    u32 count[C_N] = { 0 }, fails[C_N] = { 0 };
    int total_fail = 0;
    static Trial t;
    static Out ref, got;
    for (u32 k = 0; k < trials && total_fail < maxfail; k++) {
        int cls = only >= 0 ? only : (int)rn_(C_N);
        gen(&t, cls);
        run_ref(&t, &ref);
        run_subject(&t, &got);
        count[cls]++;
        int bad = 0;
        for (int i = 0; i < 15; i++) if (ref.R[i] != got.R[i]) bad = 1;
        if ((ref.nzcv & 15) != (got.nzcv & 15)) bad = 1;
        if (memcmp(ref.win, got.win, WIN_SZ) != 0) bad = 1;
        if (bad) {
            fails[cls]++; total_fail++;
            printf("[%s] DIFERENCIA en prueba %u, clase %s, instruccion 0x%08x (cond %u)\n", label, k, cname[cls], t.w, t.w >> 28);
            describe_regs("inicial ", t.R, t.nzcv);
            describe_regs("esperado", ref.R, ref.nzcv);
            describe_regs("obtenido", got.R, got.nzcv);
            for (u32 i = 0; i < WIN_SZ; i++)
                if (ref.win[i] != got.win[i]) { printf("  memoria difiere en guest 0x%08x: esperado %02x, obtenido %02x\n", GRAM_T + WIN_LO + i, ref.win[i], got.win[i]); break; }
            printf("  (para desensamblar: printf '\\x%02x\\x%02x\\x%02x\\x%02x' > /tmp/i.bin; arm-linux-gnueabihf-objdump -D -b binary -m arm /tmp/i.bin)\n",
                   t.w & 0xFF, (t.w >> 8) & 0xFF, (t.w >> 16) & 0xFF, t.w >> 24);
        }
    }
    printf("[%s] resultados por clase (pruebas / diferencias):", label);
    for (int i = 0; i < C_N; i++) printf(" %s %u/%u", cname[i], count[i], fails[i]);
    printf("\n[%s] %s\n", label, total_fail ? "HAY DIFERENCIAS" : "TODO OK");
    return total_fail;
}

int main(int argc, char **argv) {
    u32 trials = 100000, seed = 12345;
    int only = -1, native = 1, maxfail = 5;
    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "--trials") && a + 1 < argc) trials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--seed") && a + 1 < argc) seed = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--maxfail") && a + 1 < argc) maxfail = atoi(argv[++a]);
        else if (!strcmp(argv[a], "--no-native")) native = 0;
        else if (!strcmp(argv[a], "--only") && a + 1 < argc) {
            ++a;
            for (int i = 0; i < C_N; i++) if (!strcmp(argv[a], cname[i])) only = i;
            if (only < 0) { fprintf(stderr, "clase desconocida: %s\n", argv[a]); return 1; }
        }
    }
    init_cond();
    printf("arm11jit3: puntero de %d bits, compilador %s\n", (int)(sizeof(void *) * 8), __VERSION__);
    if (!enc_selftest()) return 1;
    printf("autotest de codificaciones conocidas: OK\n");
    { u32 x = 0x9E3779B9u; for (u32 i = 0; i < GCODE_SZ; i += 4) { x = x * 1664525u + 1013904223u; memcpy(gcode_mem + i, &x, 4); } }

    use_harness = 1;
    setup_machine();
    int bad = fuzz("arnes", trials, seed, only, maxfail);
#ifdef __arm__
    if (native) {
        use_harness = 0;
        setup_machine();
        native_signals();
        bad += fuzz("nativo", trials, seed, only, maxfail);
    }
#else
    (void)native;
    printf("(en esta maquina solo se ejecuta el arnes; el codigo nativo requiere ARM)\n");
#endif
    return bad ? 1 : 0;
}
