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
#include <setjmp.h>
#include <time.h>
#include <math.h>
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
#define GRAM_SZ  0x00100000u
#define GCODE_T  0x00100000u
#define GCODE_SZ 0x00100000u
#define GPC      (GCODE_T + 0x2000u)      /* pc guest de la instruccion probada */
#define WIN_LO   0x6000u
#define WIN_HI   0xC000u
#define WIN_SZ   (WIN_HI - WIN_LO)
static u32 g_ram_sz = 0x10000;   /* tamano de RAM guest en uso (64 KB en los fuzzers, 1 MB para ELF) */

/* ---- contexto host (offsets respecto a r9) ---- */
#define OFF_GREG  0x100u   /* greg[n] en r9-0x100+4n */
#define OFF_TLS   0xACu    /* puntero de hilo guest (CP15 c13) en r9-0xAC */
#define OFF_EXCL  0xA8u    /* monitor exclusivo: direccion guest o 0 en r9-0xA8 */
#define OFF_VFP   0x300u   /* estado VFP guest: d0-d15 en r9-0x300 y FPSCR en r9-0x300+0x80 */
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
/* VLDMIA/VSTMIA de dobles sin writeback: vd = primer registro, imm8 = numero de palabras (2 por doble) */
static u32 e_vldm(u32 c, u32 l, u32 rn, u32 vd, u32 imm8) { return (c << 28) | 0x0C800B00u | (l << 20) | (rn << 16) | (vd << 12) | imm8; }
static u32 e_vmrs(u32 c, u32 rt) { return (c << 28) | 0x0EF10A10u | (rt << 12); }
static u32 e_vmsr(u32 c, u32 rt) { return (c << 28) | 0x0EE10A10u | (rt << 12); }
#define VPUSH_D8_D15 0xED2D8B10u
#define VPOP_D8_D15  0xECBD8B10u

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
        { "vldmia r10,{d0-d15}", e_vldm(AL, 1, 10, 0, 32), 0xEC9A0B20u },
        { "vstmia r10,{d0-d7}", e_vldm(AL, 0, 10, 0, 16), 0xEC8A0B10u },
        { "vmrs r11,fpscr", e_vmrs(AL, 11), 0xEEF1BA10u },
        { "vmsr fpscr,r12", e_vmsr(AL, 12), 0xEEE1CA10u },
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
typedef struct { u32 R[16]; u32 nzcv; u32 stop, svc; u32 S[32], fpscr, tls, excl; } Cpu;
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
static jmp_buf if_jmp;
static int if_active;
static char if_msg[200];
static void ifail(const char *m, u32 pc, u32 w) {
    if (if_active) {
        snprintf(if_msg, sizeof if_msg, "%s (pc=0x%x, palabra/dato=0x%08x)", m, pc, w);
        longjmp(if_jmp, 1);
    }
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

#define HYPER 0xFFFF2000u
static u64 h_steps;
static u32 helper_miss(u32 pc);
static u32 hyper_call(u32 ctx, u32 pc) { (void)ctx; return helper_miss(pc); }

static void i_dp(Cpu *s, u32 w, u32 pc, u32 *next) {
    u32 opc = (w >> 21) & 15, S = (w >> 20) & 1, I = (w >> 25) & 1, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15;
    u32 cin = (s->nzcv >> 1) & 1, b, sc = cin;
    int rsf = !I && (w & 0x10);
    int writes = !(opc >= 8 && opc <= 11);
    if (rsf && (w & 0x80)) ifail("espacio de extension", pc, w);
    if (!writes && !S) ifail("MRS/MSR no soportado", pc, w);
    if (rd == 15 && writes && (S || host_mode)) ifail("Rd=pc no soportado", pc, w);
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
    if (wr) {
        if (rd == 15) {
            if (!host_mode && (res & 1)) ifail("Thumb no soportado", pc, res);
            *next = res & ~3u;
        } else s->R[rd] = res;
    }
}

/* ---------- VFP (VFPv2 de la ARM11): registros S/D, FPSCR ---------- */
static inline float fget(const Cpu *s, u32 i) { float f; memcpy(&f, &s->S[i], 4); return f; }
static inline void fset(Cpu *s, u32 i, float f) { memcpy(&s->S[i], &f, 4); }
static inline double dget(const Cpu *s, u32 i) { u64 b = (u64)s->S[2 * i] | ((u64)s->S[2 * i + 1] << 32); double d; memcpy(&d, &b, 8); return d; }
static inline void dset(Cpu *s, u32 i, double d) { u64 b; memcpy(&b, &d, 8); s->S[2 * i] = (u32)b; s->S[2 * i + 1] = (u32)(b >> 32); }

static u32 sat_to_int(double r, int uns) {
    if (r != r) return 0;
    if (uns) { if (r <= 0.0) return 0; if (r >= 4294967296.0) return 0xFFFFFFFFu; return (u32)(u64)r; }
    if (r >= 2147483648.0) return 0x7FFFFFFFu;
    if (r < -2147483648.0) return 0x80000000u;
    return (u32)(s32)r;
}

static void i_vfp(Cpu *s, u32 w, u32 pc) {
    u32 *R = s->R;
    if ((w & 0x0FE00F7Fu) == 0x0E000A10u) {                                   /* VMOV Rt <-> Sn */
        u32 L = (w >> 20) & 1, sn = (((w >> 16) & 15) << 1) | ((w >> 7) & 1), rt = (w >> 12) & 15;
        if (rt == 15) ifail("vmov con pc", pc, w);
        if (L) R[rt] = s->S[sn]; else s->S[sn] = R[rt];
        return;
    }
    if ((w & 0x0FEF0FFFu) == 0x0EE10A10u) {                                   /* VMRS / VMSR */
        u32 L = (w >> 20) & 1, rt = (w >> 12) & 15;
        if (L) { if (rt == 15) s->nzcv = s->fpscr >> 28; else R[rt] = s->fpscr; }
        else { if (rt == 15) ifail("vmsr con pc", pc, w); s->fpscr = R[rt]; }
        return;
    }
    if ((w & 0x0FE00ED0u) == 0x0C400A10u) {                                   /* VMOV dos registros */
        u32 L = (w >> 20) & 1, rt2 = (w >> 16) & 15, rt = (w >> 12) & 15, sz = (w >> 8) & 1, m = (w >> 5) & 1, vm = w & 15;
        if (rt == 15 || rt2 == 15 || (L && rt == rt2) || (sz && m)) ifail("vmov doble no soportado", pc, w);
        u32 idx = sz ? 2 * vm : ((vm << 1) | m);
        if (idx > 30) ifail("vmov doble fuera de rango", pc, w);
        if (L) { R[rt] = s->S[idx]; R[rt2] = s->S[idx + 1]; } else { s->S[idx] = R[rt]; s->S[idx + 1] = R[rt2]; }
        return;
    }
    if ((w & 0x0F200E00u) == 0x0D000A00u) {                                   /* VLDR / VSTR */
        u32 U = (w >> 23) & 1, Dd = (w >> 22) & 1, L = (w >> 20) & 1, rn = (w >> 16) & 15, vd = (w >> 12) & 15, sz = (w >> 8) & 1, off = (w & 0xFF) * 4;
        u32 base = rn == 15 ? ((pc + 8) & ~3u) : R[rn];
        u32 addr = U ? base + off : base - off;
        if (addr & 3) ifail("VLDR/VSTR desalineado", pc, addr);
        if (sz) {
            if (Dd) ifail("registro D>15", pc, w);
            if (L) { u32 lo = mrd(addr, 4, pc), hi = mrd(addr + 4, 4, pc); s->S[2 * vd] = lo; s->S[2 * vd + 1] = hi; }
            else { mwr(addr, s->S[2 * vd], 4, pc); mwr(addr + 4, s->S[2 * vd + 1], 4, pc); }
        } else {
            u32 sd = (vd << 1) | Dd;
            if (L) s->S[sd] = mrd(addr, 4, pc); else mwr(addr, s->S[sd], 4, pc);
        }
        return;
    }
    if ((w & 0x0E000E00u) == 0x0C000A00u) {                                   /* VLDM / VSTM / VPUSH / VPOP */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, Dd = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, vd = (w >> 12) & 15, sz = (w >> 8) & 1, imm = w & 0xFF;
        int ia = (!P && U), db = (P && !U && W);
        if (!(ia || db) || rn == 15 || imm == 0) ifail("VLDM/VSTM modo no soportado", pc, w);
        u32 first;
        if (sz) { if ((imm & 1) || Dd || vd + imm / 2 > 16) ifail("VLDM/VSTM doble no soportado", pc, w); first = 2 * vd; }
        else { first = (vd << 1) | Dd; if (first + imm > 32) ifail("VLDM/VSTM fuera de rango", pc, w); }
        u32 base = R[rn], bytes = imm * 4, start = ia ? base : base - bytes;
        if (start & 3) ifail("VLDM/VSTM desalineado", pc, start);
        for (u32 k = 0; k < imm; k++) {
            u32 a = start + 4 * k;
            if (L) s->S[first + k] = mrd(a, 4, pc); else mwr(a, s->S[first + k], 4, pc);
        }
        if (W) R[rn] = ia ? base + bytes : base - bytes;
        return;
    }
    if ((w & 0x0F000E10u) != 0x0E000A00u) ifail("instruccion VFP no soportada", pc, w);
    /* procesamiento de datos */
    u32 p = (w >> 23) & 1, q = (w >> 21) & 1, r = (w >> 20) & 1, sb = (w >> 6) & 1, Dd = (w >> 22) & 1;
    u32 vn = (w >> 16) & 15, vd = (w >> 12) & 15, sz = (w >> 8) & 1, Nb = (w >> 7) & 1, Mb = (w >> 5) & 1, vm = w & 15;
    u32 pqr = (p << 2) | (q << 1) | r;
    u32 sd = (vd << 1) | Dd, sn = (vn << 1) | Nb, sm = (vm << 1) | Mb;
    if (pqr != 7) {
        if (pqr == 4 && sb) ifail("VFP no soportado", pc, w);
        if (pqr == 5 || pqr == 6) ifail("VFP no soportado", pc, w);
        if (sz) {
            if (Dd || Nb || Mb) ifail("registro D>15", pc, w);
            double a = dget(s, vn), b = dget(s, vm), d = dget(s, vd), res;
            volatile double t = a * b;
            switch (pqr) {
            case 0: res = sb ? d - t : d + t; break;
            case 1: res = sb ? -d - t : -d + t; break;
            case 2: res = sb ? -t : t; break;
            case 3: res = sb ? a - b : a + b; break;
            default: res = a / b; break;
            }
            dset(s, vd, res);
        } else {
            float a = fget(s, sn), b = fget(s, sm), d = fget(s, sd), res;
            volatile float t = a * b;
            switch (pqr) {
            case 0: res = sb ? d - t : d + t; break;
            case 1: res = sb ? -d - t : -d + t; break;
            case 2: res = sb ? -t : t; break;
            case 3: res = sb ? a - b : a + b; break;
            default: res = a / b; break;
            }
            fset(s, sd, res);
        }
        return;
    }
    if (!sb) ifail("VMOV inmediato (VFPv3) no soportado", pc, w);
    switch (vn) {
    case 0: case 1: {                                                         /* VMOV, VABS, VNEG, VSQRT */
        u32 op = (vn << 1) | Nb;
        if (sz) {
            if (Dd || Mb) ifail("registro D>15", pc, w);
            double m = dget(s, vm), res = op == 0 ? m : op == 1 ? fabs(m) : op == 2 ? -m : sqrt(m);
            dset(s, vd, res);
        } else {
            float m = fget(s, sm), res = op == 0 ? m : op == 1 ? fabsf(m) : op == 2 ? -m : sqrtf(m);
            fset(s, sd, res);
        }
        return;
    }
    case 4: case 5: {                                                         /* VCMP / VCMPE (registro o cero) */
        int zero = (vn == 5);
        double a, b;
        if (sz) {
            if (Dd || Mb) ifail("registro D>15", pc, w);
            a = dget(s, vd); b = zero ? 0.0 : dget(s, vm);
        } else { a = fget(s, sd); b = zero ? 0.0 : fget(s, sm); }
        u32 f = (a == b) ? 6u : (a < b) ? 8u : (a > b) ? 2u : 3u;
        s->fpscr = (s->fpscr & 0x0FFFFFFFu) | (f << 28);
        return;
    }
    case 7: {                                                                 /* VCVT entre simple y doble */
        if (!Nb) ifail("VFP no soportado", pc, w);
        if (sz) { if (Mb) ifail("registro D>15", pc, w); fset(s, sd, (float)dget(s, vm)); }       /* doble -> simple */
        else { if (Dd) ifail("registro D>15", pc, w); dset(s, vd, (double)fget(s, sm)); }     /* simple -> doble */
        return;
    }
    case 8: {                                                                 /* entero -> coma flotante */
        u32 v = s->S[sm];
        if (sz) { if (Dd) ifail("registro D>15", pc, w); dset(s, vd, Nb ? (double)(s32)v : (double)v); }
        else fset(s, sd, Nb ? (float)(s32)v : (float)v);
        return;
    }
    case 12: case 13: {                                                       /* coma flotante -> entero */
        int uns = (vn == 12);
        double x;
        if (sz) { if (Mb) ifail("registro D>15", pc, w); x = dget(s, vm); }
        else x = (double)fget(s, sm);
        double rr = Nb ? (x < 0 ? -floor(-x) : floor(x)) : nearbyint(x);
        s->S[sd] = sat_to_int(rr, uns);
        return;
    }
    default: ifail("VFP no soportado", pc, w);
    }
}

/* ejecuta una instruccion; devuelve el siguiente pc */
static u32 istep(Cpu *s, u32 w, u32 pc) {
    u32 *R = s->R, next = pc + 4, c = w >> 28, top = (w >> 25) & 7;
    if (w == 0xF57FF01Fu) { s->excl = 0; return next; }                      /* CLREX */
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
    } else if ((w & 0x0FFF0FFFu) == 0x0E1D0F70u) {                            /* MRC p15,0,Rt,c13,c0,3: puntero de hilo */
        u32 rt = (w >> 12) & 15;
        if (rt == 15) ifail("mrc con pc", pc, w);
        R[rt] = s->tls;
    } else if ((w & 0x0FFF0FFFu) == 0x0E070FBAu || (w & 0x0FFF0FFFu) == 0x0E070F9Au || (w & 0x0FFF0FFFu) == 0x0E070F95u) {   /* barreras DMB/DSB/ISB */
        ;
    } else if ((w & 0x0F900FFFu) == 0x01900F9Fu) {                            /* LDREX / LDREXD / LDREXB / LDREXH */
        u32 sz = (w >> 21) & 3, rn = (w >> 16) & 15, rt = (w >> 12) & 15;
        if (rn == 15 || rt == 15 || (sz == 1 && ((rt & 1) || rt >= 14))) ifail("LDREX no soportado", pc, w);
        u32 a = R[rn], al = sz == 0 ? 3u : sz == 1 ? 7u : sz == 2 ? 0u : 1u;
        if (a & al) ifail("LDREX desalineado", pc, a);
        if (sz == 0) R[rt] = mrd(a, 4, pc);
        else if (sz == 2) R[rt] = mrd(a, 1, pc);
        else if (sz == 3) R[rt] = mrd(a, 2, pc);
        else { u32 x = mrd(a, 4, pc), y = mrd(a + 4, 4, pc); R[rt] = x; R[rt + 1] = y; }
        s->excl = a;
    } else if ((w & 0x0F900FF0u) == 0x01800F90u) {                            /* STREX / STREXD / STREXB / STREXH */
        u32 sz = (w >> 21) & 3, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rt = w & 15;
        if (rn == 15 || rd == 15 || rt == 15 || (sz == 1 && ((rt & 1) || rt >= 14)) || rd == rn || rd == rt || (sz == 1 && rd == rt + 1))
            ifail("STREX no soportado", pc, w);
        u32 a = R[rn], al = sz == 0 ? 3u : sz == 1 ? 7u : sz == 2 ? 0u : 1u;
        if (a & al) ifail("STREX desalineado", pc, a);
        int ok = (s->excl != 0 && s->excl == a);
        if (ok) {
            if (sz == 0) mwr(a, R[rt], 4, pc);
            else if (sz == 2) mwr(a, R[rt] & 0xFFu, 1, pc);
            else if (sz == 3) mwr(a, R[rt] & 0xFFFFu, 2, pc);
            else { mwr(a, R[rt], 4, pc); mwr(a + 4, R[rt + 1], 4, pc); }
        }
        R[rd] = ok ? 0u : 1u;
        s->excl = 0;
    } else if ((w & 0x0FA003F0u) == 0x06A00070u) {                            /* SXT/UXT[A]B/H */
        u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, rot = ((w >> 10) & 3) * 8;
        if (rd == 15 || rm == 15) ifail("extension con pc", pc, w);
        u32 v = rot ? ((R[rm] >> rot) | (R[rm] << (32 - rot))) : R[rm];
        u32 e = ((w >> 20) & 1) ? (((w >> 22) & 1) ? (v & 0xFFFFu) : (u32)(s32)(s16)v)
                                : (((w >> 22) & 1) ? (v & 0xFFu) : (u32)(s32)(s8)v);
        R[rd] = rn == 15 ? e : R[rn] + e;
    } else if ((w & 0x0FFF0FF0u) == 0x06BF0F30u || (w & 0x0FFF0FF0u) == 0x06BF0FB0u || (w & 0x0FFF0FF0u) == 0x06FF0FB0u) {   /* REV/REV16/REVSH */
        u32 rd = (w >> 12) & 15, rm = w & 15, x = R[rm], v;
        if (rd == 15 || rm == 15) ifail("rev con pc", pc, w);
        if ((w & 0x0FFF0FF0u) == 0x06BF0F30u) v = __builtin_bswap32(x);
        else if ((w & 0x0FFF0FF0u) == 0x06BF0FB0u) v = ((x & 0x00FF00FFu) << 8) | ((x >> 8) & 0x00FF00FFu);
        else v = (u32)(s32)(s16)(u16)(((x & 0xFFu) << 8) | ((x >> 8) & 0xFFu));
        R[rd] = v;
    } else if ((w & 0x0FFFFFD0u) == 0x012FFF10u) {                            /* BX / BLX registro */
        u32 t = R[w & 15];
        if (w & 0x20) {
            if (host_mode && t == HYPER) { R[0] = hyper_call(R[0], R[1]); R[14] = pc + 4; return next; }
            R[14] = pc + 4;
        }
        if (!host_mode && (t & 1)) ifail("Thumb no soportado", pc, t);
        next = t & ~1u;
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
    } else if (top == 0 && (w & 0x90) == 0x90 && (w & 0x60)) {               /* LDRH/STRH/LDRSB/LDRSH/LDRD/STRD */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, Ii = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, rt = (w >> 12) & 15, rm = w & 15, sh = (w >> 5) & 3;
        int dw = (!L && sh >= 2);
        if (rt == 15 || (dw && ((rt & 1) || rt >= 14)) || (!P && W) || (!Ii && rm == 15) || (rn == 15 && (!P || W)))
            ifail("acceso halfword no soportado", pc, w);
        u32 off = Ii ? (((w >> 4) & 0xF0) | (w & 0xF)) : R[rm];
        u32 base = rn == 15 ? pc + 8 : R[rn];
        u32 res = U ? base + off : base - off, addr = P ? res : base;
        int wb = (!P) || W;
        if (dw) {
            if (addr & 3) ifail("LDRD/STRD desalineado", pc, addr);          /* ARMv6: basta alineacion de palabra */
            if (wb && (rn == rt || rn == rt + 1)) ifail("LDRD/STRD con writeback sobre su registro", pc, w);
            if (sh == 2) { u32 a0 = mrd(addr, 4, pc), a1 = mrd(addr + 4, 4, pc); R[rt] = a0; R[rt + 1] = a1; }
            else { mwr(addr, R[rt], 4, pc); mwr(addr + 4, R[rt + 1], 4, pc); }
            if (wb) R[rn] = res;
        } else {
            if (sh != 2 && (addr & 1)) ifail("halfword desalineado", pc, addr);
            if (L) {
                u32 v = sh == 2 ? (u32)(s32)(s8)mrd(addr, 1, pc) : sh == 3 ? (u32)(s32)(s16)mrd(addr, 2, pc) : mrd(addr, 2, pc);
                if (wb) R[rn] = res;
                R[rt] = v;
            } else {
                mwr(addr, R[rt] & 0xFFFF, 2, pc);
                if (wb) R[rn] = res;
            }
        }
    } else if (top == 0 || top == 1) {
        i_dp(s, w, pc, &next);
    } else if (top == 2 || top == 3) {                                        /* LDR/STR/LDRB/STRB */
        u32 isreg = (w >> 25) & 1, P = (w >> 24) & 1, U = (w >> 23) & 1, B = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, off, dummy;
        if ((rd == 15 && (!L || B)) || (rn == 15 && (!P || W))) ifail("LDR/STR con pc no soportado", pc, w);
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
            if (rd == 15) {
                if (!host_mode && (v & 3)) ifail("ldr pc desalineado", pc, v);
                next = v & ~3u;
            } else R[rd] = v;
        } else {
            mwr(addr, R[rd], B ? 1 : 4, pc);
            if (wb) R[rn] = res;
        }
    } else if (top == 4) {                                                    /* LDM/STM */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, S = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, list = w & 0xFFFF, n = (u32)__builtin_popcount(list);
        if (S || rn == 15 || !list || ((list & 0x8000) && !L)) ifail("LDM/STM no soportado", pc, w);
        u32 base = R[rn];
        u32 start = U ? (P ? base + 4 : base) : (P ? base - 4 * n : base - 4 * n + 4), cnt = 0;
        for (u32 i = 0; i < 16; i++) {
            if (!(list & (1u << i))) continue;
            u32 a = start + 4 * cnt++;
            if (i == 15) {
                u32 v = mrd(a, 4, pc);
                if (!host_mode && (v & 1)) ifail("Thumb no soportado", pc, v);
                next = v & ~1u;
            } else if (L) R[i] = mrd(a, 4, pc);
            else mwr(a, R[i], 4, pc);
        }
        if (W) R[rn] = U ? base + 4 * n : base - 4 * n;
    } else if (top == 5) {                                                    /* B / BL */
        if ((w >> 24) & 1) R[14] = pc + 4;
        next = pc + 8 + 4u * (u32)(((s32)(w << 8)) >> 8);
    } else if ((w & 0x0F000E00u) == 0x0E000A00u || (w & 0x0E000E00u) == 0x0C000A00u) {   /* VFP */
        i_vfp(s, w, pc);
    } else if (top == 7 && ((w >> 24) & 1)) {                                 /* SVC */
        s->stop = 1; s->svc = w & 0xFFFFFF;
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
static u32 hbuf[4096];
static int hn, skip_at = -1;
static u32 saved_cc;
static u8 gcode_mem[GCODE_SZ];

static u32 cur_pc = GPC, cur_base, st_enter, st_exit, st_miss, st_dispatch;
static int g_term, tf_active;
static jmp_buf tf_jmp;
typedef struct { u32 pc, host; } Block;
static Block blocks[4096];
static int nblocks, htab[8192];
typedef struct { int fix_at; u32 target, cond; } Stub;
static Stub stubs[96];
static int nstubs;
typedef struct { u32 site, cond, target; } Pend;
static Pend pend[8192];
static int npend;
static u32 blk_start_pc, cur_w;

static int find_block(u32 pc) {
    u32 h = ((pc >> 2) * 2654435761u) >> 19;
    while (htab[h]) {
        if (blocks[htab[h] - 1].pc == pc) return htab[h] - 1;
        h = (h + 1) & 8191u;
    }
    return -1;
}
static void add_block(u32 pc, u32 host) {
    if (nblocks >= 4000) { fprintf(stderr, "demasiados bloques\n"); exit(3); }
    u32 h = ((pc >> 2) * 2654435761u) >> 19;
    while (htab[h]) h = (h + 1) & 8191u;
    blocks[nblocks].pc = pc; blocks[nblocks].host = host;
    htab[h] = ++nblocks;
}


static void E(u32 w) { hbuf[hn++] = w; }
static void tfail(const char *m, u32 w) {
    if (tf_active) longjmp(tf_jmp, 1);
    fprintf(stderr, "traductor: %s (0x%08x)\n", m, w);
    exit(2);
}
static int t_alloc(void) {
    for (int i = 0; i < 4; i++)
        if (!(tmask & (1 << i))) { tmask |= 1 << i; return (int)TREG[i]; }
    tfail("sin registros temporales", cur_w);
    return -1;
}
static void t_free(int r) { for (int i = 0; i < 4; i++) if ((int)TREG[i] == r) tmask &= ~(1 << i); }
static void t_reset(void) { tmask = 0; gwritten = 0; for (int i = 0; i < 16; i++) gtemp[i] = -1; }
static void econst(int r, u32 v) { E(e_movw(cc, (u32)r, v & 0xFFFF)); if (v >> 16) E(e_movt(cc, (u32)r, v >> 16)); }
static u32 slot(u32 g) { return OFF_GREG - 4 * g; }

/* registro host con el valor del registro guest g */
static int rsrc(u32 g, int rs_form) {
    if (g == 15) {
        if (gtemp[15] < 0) { gtemp[15] = t_alloc(); econst(gtemp[15], cur_pc + (rs_form ? 12u : 8u)); }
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

#define OFF_STOPR  0xBCu
#define OFF_STOPA  0xB8u
#define OFF_HELP   0xB4u
#define OFF_STOPPC 0xB0u
#define OFF_BT     0xC00u

static u32 e_bx(u32 c, u32 rm) { return (c << 28) | 0x012FFF10u | rm; }
static u32 e_blx(u32 c, u32 rm) { return (c << 28) | 0x012FFF30u | rm; }
/* salto b<c> desde la posicion actual del bloque (indice hn) hacia una direccion host */
static u32 e_branch_to(u32 c, u32 target_host) {
    s32 d = (s32)target_host - (s32)(cur_base + 4u * (u32)hn + 8u);
    return e_b(c, d >> 2);
}
static void emit_dispatch(void) { E(e_branch_to(cc, st_dispatch)); }
/* parada: guarda motivo, argumento y pc en el contexto y sale a C */
static void emit_stop(u32 c, u32 reason, u32 arg, u32 pc) {
    u32 save = cc;
    cc = c;
    econst(10, reason); E(e_lsi(cc, 0, 0, 1, 0, 9, 10, OFF_STOPR));
    econst(10, arg);    E(e_lsi(cc, 0, 0, 1, 0, 9, 10, OFF_STOPA));
    econst(10, pc);     E(e_lsi(cc, 0, 0, 1, 0, 9, 10, OFF_STOPPC));
    E(e_branch_to(cc, st_exit));
    cc = save;
}
/* salida directa hacia un pc guest: salto directo si el bloque existe, o a un stub que pide la traduccion */
static void emit_exit(u32 c, u32 target) {
    int bi = find_block(target);
    if (bi >= 0) { E(e_branch_to(c, blocks[bi].host)); return; }
    if (target == blk_start_pc) { E(e_branch_to(c, cur_base)); return; }
    if (nstubs >= 95) tfail("demasiadas salidas en un bloque", 0);
    stubs[nstubs].fix_at = hn; stubs[nstubs].target = target; stubs[nstubs].cond = c; nstubs++;
    E(e_b(c, 0));
}

static void tr_dp(u32 w, u32 c) {
    u32 opc = (w >> 21) & 15, S = (w >> 20) & 1, I = (w >> 25) & 1, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, rs = (w >> 8) & 15;
    int rsf = !I && (w & 0x10);
    if (rsf && (w & 0x80)) tfail("espacio de extension", w);
    if (opc >= 8 && opc <= 11 && !S) tfail("MRS/MSR/BX no soportado", w);
    int writes = !(opc >= 8 && opc <= 11), uses_rn = !(opc == OP_MOV || opc == OP_MVN);
    int topc = writes && rd == 15;
    if (topc && S) tfail("destino pc con flags no soportado", w);
    if (rsf && (rn == 15 || rm == 15 || rs == 15)) tfail("pc en shift por registro", w);
    if (topc) { int t = t_alloc(); if (t != 10) tfail("r10 ocupado", w); }
    cond_begin(S && writes && !topc && HM[rd] < 0, c);
    int hrn = uses_rn ? rsrc(rn, rsf) : 0, hrm = 0, hrs = 0;
    if (!I) hrm = rsrc(rm, rsf);
    if (rsf) hrs = rsrc(rs, 0);
    int hrd = writes ? (topc ? 10 : rdst(rd)) : 0;
    u32 op2 = I ? (w & 0xFFF) : rsf ? (((u32)hrs << 8) | (w & 0xF0) | (u32)hrm) : ((w & 0xFF0) | (u32)hrm);
    E((cc << 28) | (w & 0x03F00000u) | ((u32)hrn << 16) | ((u32)hrd << 12) | op2);
    if (topc) { emit_dispatch(); g_term = 1; } else commit();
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

static void tr_ext(u32 w, u32 c) {
    u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15;
    int isrev = ((w & 0x0FFF0FF0u) == 0x06BF0F30u) || ((w & 0x0FFF0FF0u) == 0x06BF0FB0u) || ((w & 0x0FFF0FF0u) == 0x06FF0FB0u);
    if (rd == 15 || rm == 15) tfail("extension con pc", w);
    cond_begin(0, c);
    int hrn = (isrev || rn == 15) ? 15 : rsrc(rn, 0);
    int hrm = rsrc(rm, 0), hrd = rdst(rd);
    E((cc << 28) | (w & 0x0FF00FF0u) | ((u32)hrn << 16) | ((u32)hrd << 12) | (u32)hrm);
    commit();
    cond_end();
}

static void tr_mem(u32 w, u32 c, int half) {
    u32 P = (w >> 24) & 1, U = (w >> 23) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
    u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, B = 0, sh = 0;
    Off o = { U, 0, rm, 0, 0, 0, (u32)half };
    int dword = 0;
    if (half) {
        sh = (w >> 5) & 3; o.isreg = !((w >> 22) & 1); o.imm = ((w >> 4) & 0xF0) | (w & 0xF);
        dword = (!L && sh >= 2);
        if (dword && ((rd & 1) || rd >= 14)) tfail("LDRD/STRD con registro no valido", w);
        if (!P && W) tfail("acceso no privilegiado no soportado", w);
    } else {
        B = (w >> 22) & 1; o.isreg = (w >> 25) & 1; o.sht = (w >> 5) & 3; o.shi = (w >> 7) & 31; o.imm = w & 0xFFF;
        if (o.isreg && (w & 0x10)) tfail("offset por registro no valido", w);
    }
    int ld = L || (dword && sh == 2);                                  /* la instruccion carga en registros */
#define USES_G(g) (rd == (g) || (dword && rd + 1 == (g)))
    int topc = (rd == 15);
    if (topc && (half || !L || B)) tfail("LDR/STR con pc no soportado", w);
    if ((rn == 15 && (!P || W)) || (o.isreg && rm == 15)) tfail("LDR/STR con pc no soportado", w);
    int wb = (!P) || W;

    /* carga relativa al pc: se convierte en una constante leida del codigo guest */
    if (!half && L && !B && rn == 15 && !o.isreg && P && !W) {
        u32 addr = U ? cur_pc + 8 + o.imm : cur_pc + 8 - o.imm;
        if (addr >= GCODE_T && addr + 4 <= GCODE_T + GCODE_SZ) {
            u32 v;
            memcpy(&v, gcode_mem + (addr - GCODE_T), 4);
            cond_begin(0, c);
            if (topc) {
                if (v & 3) tfail("ldr pc con destino no alineado", w);
                emit_exit(cc, v);
                g_term = 1;
            } else { econst(rdst(rd), v); commit(); }
            cond_end();
            return;
        }
    }

    if (topc) { int t = t_alloc(); if (t != 10) tfail("r10 ocupado", w); }
    cond_begin(0, c);
    int base = rsrc(rn, 0), off = o.isreg ? rsrc(rm, 0) : -1, ea;
    if (P) {
        ea = t_alloc();
        emit_off(&o, (u32)ea, (u32)base, off);
        if (ld || !USES_G(rn)) drop(rn);
        if (o.isreg && (ld || !USES_G(rm))) drop(rm);
        if (wb) {
            if (HM[rn] >= 0) E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)HM[rn], 0, LSL, (u32)ea));
            else E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)ea, slot(rn)));
        }
    } else ea = base;
    /* post-indexado con carga cuyo destino es el propio registro de offset: la base nueva se calcula antes */
    int nb = -1;
    if (!P && o.isreg && ld && USES_G(rm)) { nb = t_alloc(); emit_off(&o, (u32)nb, (u32)base, off); drop(rm); }
    int pg = t_alloc();
    E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)ea));
    E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
    if (dword) {
        E(e_dp_reg(cc, OP_ADD, 0, (u32)ea, (u32)pg, 0, LSL, (u32)pg));       /* direccion host del par */
        if (nb >= 0) drop(rn);                                                 /* la base nueva ya esta en nb */
        for (u32 k = 0; k < 2; k++) {
            u32 g = rd + k;
            if (HM[g] >= 0) E(e_lsi(cc, (u32)ld, 0, 1, 1, (u32)pg, (u32)HM[g], 4 * k));
            else if (ld) {
                int v = t_alloc();
                E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, (u32)v, 4 * k));
                E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)v, slot(g)));
                t_free(v);
            } else {                                                   /* STRD: reutiliza el temporal si el valor ya esta cargado */
                int own = 0, v;
                if (gtemp[g] >= 0) v = gtemp[g];
                else { v = t_alloc(); own = 1; E(e_lsi(cc, 1, 0, 1, 0, 9, (u32)v, slot(g))); }
                E(e_lsi(cc, 0, 0, 1, 1, (u32)pg, (u32)v, 4 * k));
                if (own) t_free(v);
            }
        }
    } else {
        int reg = L ? (topc ? 10 : rdst(rd)) : rsrc(rd, 0);
        if (half) E(e_mode3(cc, L, sh, (u32)reg, (u32)ea, (u32)pg));
        else E(e_lsr(cc, L, B, (u32)ea, (u32)reg, (u32)pg, 0));
    }
    if (nb >= 0) {
        if (HM[rn] >= 0) E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)HM[rn], 0, LSL, (u32)nb));
        else E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)nb, slot(rn)));
    } else if (!P) {                                                   /* post-indexado: actualizar la base */
        if (HM[rn] >= 0) emit_off(&o, (u32)HM[rn], (u32)HM[rn], off);
        else { emit_off(&o, (u32)base, (u32)base, off); E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)base, slot(rn))); }
    }
    commit();
    if (topc) { emit_dispatch(); g_term = 1; }
    cond_end();
#undef USES_G
}

static void tr_ldm(u32 w, u32 c) {
    u32 P = (w >> 24) & 1, U = (w >> 23) & 1, S = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
    u32 rn = (w >> 16) & 15, list = w & 0xFFFF;
    int n = __builtin_popcount(list), haspc = (list & 0x8000) != 0;
    if (S || rn == 15 || !list || (haspc && !L)) tfail("LDM/STM no soportado", w);
    if (haspc) { int t = t_alloc(); if (t != 10) tfail("r10 ocupado", w); }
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
    if (!(list & ~0x80FFu)) {
        E(e_ldm(cc, L, (u32)pg, (list & 0xFFu) | (haspc ? (1u << 10) : 0)));   /* una sola ldm/stm */
    } else {
        u32 k = 0;
        for (u32 i = 0; i < 16; i++) {
            if (!(list & (1u << i))) continue;
            if (i == 15) E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, 10, 4 * k));
            else if (HM[i] >= 0) E(e_lsi(cc, L, 0, 1, 1, (u32)pg, (u32)HM[i], 4 * k));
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
    if (haspc) { emit_dispatch(); g_term = 1; }
    cond_end();
}

static void tr_vfp(u32 w, u32 c) {
    if ((w & 0x0FE00F7Fu) == 0x0E000A10u) {                                   /* VMOV Rt <-> Sn */
        u32 L = (w >> 20) & 1, rt = (w >> 12) & 15;
        if (rt == 15) tfail("vmov con pc", w);
        cond_begin(0, c);
        int h = L ? rdst(rt) : rsrc(rt, 0);
        E((cc << 28) | (w & 0x0FFF0FFFu) | ((u32)h << 12));
        commit();
        cond_end();
    } else if ((w & 0x0FEF0FFFu) == 0x0EE10A10u) {                            /* VMRS / VMSR */
        u32 L = (w >> 20) & 1, rt = (w >> 12) & 15;
        cond_begin(0, c);
        if (L && rt == 15) E((cc << 28) | (w & 0x0FFFFFFFu));                 /* vmrs APSR_nzcv,fpscr: usa los flags reales */
        else {
            if (rt == 15) tfail("vmsr con pc", w);
            int h = L ? rdst(rt) : rsrc(rt, 0);
            E((cc << 28) | (w & 0x0FFF0FFFu) | ((u32)h << 12));
            commit();
        }
        cond_end();
    } else if ((w & 0x0FE00ED0u) == 0x0C400A10u) {                            /* VMOV dos registros */
        u32 L = (w >> 20) & 1, rt2 = (w >> 16) & 15, rt = (w >> 12) & 15;
        if (rt == 15 || rt2 == 15 || (L && rt == rt2)) tfail("vmov doble no soportado", w);
        cond_begin(0, c);
        int h = L ? rdst(rt) : rsrc(rt, 0), h2 = L ? rdst(rt2) : rsrc(rt2, 0);
        E((cc << 28) | (w & 0x0FF00FFFu) | ((u32)h2 << 16) | ((u32)h << 12));
        commit();
        cond_end();
    } else if ((w & 0x0F200E00u) == 0x0D000A00u) {                            /* VLDR / VSTR */
        u32 U = (w >> 23) & 1, rn = (w >> 16) & 15, off = (w & 0xFF) * 4;
        Off o = { U, 0, 0, 0, 0, off, 0 };
        cond_begin(0, c);
        int base = rsrc(rn, 0), ea = t_alloc();
        emit_off(&o, (u32)ea, (u32)base, -1);
        drop(rn);
        int pg = t_alloc();
        E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)ea));
        E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
        E(e_dp_reg(cc, OP_ADD, 0, (u32)ea, (u32)pg, 0, LSL, (u32)pg));
        t_free(ea);
        E((cc << 28) | 0x0D800A00u | (w & 0x00400000u) | (w & 0x00100000u) | ((u32)pg << 16) | (w & 0xF000u) | (w & 0x100u));
        cond_end();
    } else if ((w & 0x0E000E00u) == 0x0C000A00u) {                            /* VLDM / VSTM / VPUSH / VPOP */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1, rn = (w >> 16) & 15, imm = w & 0xFF;
        int ia = (!P && U), db = (P && !U && W);
        if (!(ia || db) || rn == 15 || imm == 0) tfail("VLDM/VSTM modo no soportado", w);
        u32 bytes = imm * 4;
        cond_begin(0, c);
        int base = rsrc(rn, 0), A = base;
        if (db) { Off o = { 0, 0, 0, 0, 0, bytes, 0 }; A = t_alloc(); emit_off(&o, (u32)A, (u32)base, -1); }
        int pg = t_alloc();
        E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)A));
        E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
        E(e_dp_reg(cc, OP_ADD, 0, (u32)A, (u32)pg, 0, LSL, (u32)pg));
        if (A != base) t_free(A);
        E((cc << 28) | 0x0C800A00u | (w & 0x00400000u) | (L << 20) | ((u32)pg << 16) | (w & 0xF000u) | (w & 0x100u) | imm);
        if (W) {
            Off o = { ia ? 1u : 0u, 0, 0, 0, 0, bytes, 0 };
            if (HM[rn] >= 0) emit_off(&o, (u32)HM[rn], (u32)HM[rn], -1);
            else { emit_off(&o, (u32)base, (u32)base, -1); E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)base, slot(rn))); }
        }
        cond_end();
    } else if ((w & 0x0F000E10u) == 0x0E000A00u) {                            /* proceso de datos: se copia tal cual */
        cond_begin(0, c);
        E((cc << 28) | (w & 0x0FFFFFFFu));
        cond_end();
    } else tfail("VFP no soportado", w);
}

static int is_sys(u32 w) {
    return (w & 0x0FFF0FFFu) == 0x0E1D0F70u || (w & 0x0FFF0FFFu) == 0x0E070FBAu || (w & 0x0FFF0FFFu) == 0x0E070F9Au ||
           (w & 0x0FFF0FFFu) == 0x0E070F95u || (w & 0x0F900FFFu) == 0x01900F9Fu || (w & 0x0F900FF0u) == 0x01800F90u;
}
/* CP15 (puntero de hilo y barreras) y accesos exclusivos. El monitor exclusivo se emula por software en el contexto:
 * el guest solo comparte memoria con hilos que el sistema emulado planifica, asi que no hace falta el monitor del host. */
static void tr_sys(u32 w, u32 c) {
    if (w == 0xF57FF01Fu) {                                                   /* CLREX */
        cond_begin(0, AL);
        E(e_dp_imm(AL, OP_MOV, 0, 0, 10, 0));
        E(e_lsi(AL, 0, 0, 1, 0, 9, 10, OFF_EXCL));
        cond_end();
        return;
    }
    if ((w & 0x0FFF0FFFu) == 0x0E1D0F70u) {                                   /* MRC TLS */
        u32 rt = (w >> 12) & 15;
        if (rt == 15) tfail("mrc con pc", w);
        cond_begin(0, c);
        int h = rdst(rt);
        E(e_lsi(cc, 1, 0, 1, 0, 9, (u32)h, OFF_TLS));
        commit();
        cond_end();
        return;
    }
    if ((w & 0x0FFF0F10u) == 0x0E070F10u) {                                   /* barreras */
        E(0xF57FF05Bu);                                                       /* dmb ish: basta para las tres */
        return;
    }
    u32 sz = (w >> 21) & 3, L = (w >> 20) & 1, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rt = L ? rd : (w & 15);
    if (rn == 15 || rt == 15 || (!L && rd == 15) || (sz == 1 && ((rt & 1) || rt >= 14))) tfail("exclusivo no soportado", w);
    if (!L && (rd == rn || rd == rt || (sz == 1 && rd == rt + 1))) tfail("strex con registros no validos", w);
    if (L) {                                                                  /* LDREX */
        cond_begin(0, c);
        int A = rsrc(rn, 0), pg = t_alloc();
        E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)A));
        E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
        E(e_dp_reg(cc, OP_ADD, 0, (u32)A, (u32)pg, 0, LSL, (u32)pg));
        E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)A, OFF_EXCL));                        /* monitor = direccion guest */
        if (sz == 1) {
            for (u32 k = 0; k < 2; k++) {
                u32 g = rt + k;
                if (HM[g] >= 0) E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, (u32)HM[g], 4 * k));
                else { int v = t_alloc(); E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, (u32)v, 4 * k)); E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)v, slot(g))); t_free(v); }
            }
        } else {
            int reg = rdst(rt);
            if (sz == 0) E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, (u32)reg, 0));
            else if (sz == 2) E(e_lsi(cc, 1, 1, 1, 1, (u32)pg, (u32)reg, 0));
            else E((cc << 28) | 0x01D000B0u | ((u32)pg << 16) | ((u32)reg << 12));
        }
        commit();
        cond_end();
        return;
    }
    cond_begin(1, c);                                                         /* STREX: usa flags internos, la condicion va en un salto */
    int A = rsrc(rn, 0), pg = t_alloc();
    E(e_dp_reg(cc, OP_MOV, 0, 0, (u32)pg, 12, LSR, (u32)A));
    E(e_lsr(cc, 1, 0, 9, (u32)pg, (u32)pg, 2));
    E(e_dp_reg(cc, OP_ADD, 0, (u32)A, (u32)pg, 0, LSL, (u32)pg));
    int F = t_alloc(), t = t_alloc();
    E(e_mrs(cc, (u32)F));                                                     /* guarda los flags del guest */
    E(e_lsi(cc, 1, 0, 1, 0, 9, (u32)t, OFF_EXCL));
    E(e_dp_reg(cc, OP_CMP, 1, (u32)t, 0, 0, LSL, (u32)A));                    /* EQ si el monitor coincide */
    t_free(t);
    drop(rn);
    if (sz == 1) {
        for (u32 k = 0; k < 2; k++) { int v = rsrc(rt + k, 0); E(e_lsi(0, 0, 0, 1, 1, (u32)pg, (u32)v, 4 * k)); drop(rt + k); }
    } else {
        int v = rsrc(rt, 0);
        if (sz == 0) E(e_lsi(0, 0, 0, 1, 1, (u32)pg, (u32)v, 0));
        else if (sz == 2) E(e_lsi(0, 0, 1, 1, 1, (u32)pg, (u32)v, 0));
        else E(0x01C000B0u | ((u32)pg << 16) | ((u32)v << 12));
        drop(rt);
    }
    int d = rdst(rd);
    E(e_dp_imm(0, OP_MOV, 0, 0, (u32)d, 0));                                  /* moveq d,#0 */
    E(e_dp_imm(1, OP_MOV, 0, 0, (u32)d, 1));                                  /* movne d,#1 */
    int u = t_alloc();
    E(e_dp_imm(cc, OP_MOV, 0, 0, (u32)u, 0));
    E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)u, OFF_EXCL));                            /* el monitor queda libre */
    t_free(u);
    E(e_msr(cc, (u32)F));                                                     /* restaura los flags */
    commit();
    cond_end();
}

static void translate_insn(u32 w) {
    cur_w = w;
    t_reset();
    u32 c = w >> 28, top = (w >> 25) & 7;
    if (c == 15 && w != 0xF57FF01Fu) tfail("cond=0xF no soportada", w);
    if ((w & 0x0F8000F0u) == 0x00800090u) tr_mull(w, c);
    else if ((w & 0x0FC000F0u) == 0x90u) tr_mul(w, c);
    else if ((w & 0x0FFF0FF0u) == 0x016F0F10u) tr_clz(w, c);
    else if ((w & 0x0FA003F0u) == 0x06A00070u || (w & 0x0FFF0FF0u) == 0x06BF0F30u || (w & 0x0FFF0FF0u) == 0x06BF0FB0u || (w & 0x0FFF0FF0u) == 0x06FF0FB0u) tr_ext(w, c);
    else if ((w & 0x0F000E00u) == 0x0E000A00u || (w & 0x0E000E00u) == 0x0C000A00u) tr_vfp(w, c);
    else if (w == 0xF57FF01Fu || is_sys(w)) tr_sys(w, c);
    else if (top == 0 && (w & 0x90) == 0x90 && (w & 0x60)) tr_mem(w, c, 1);
    else if (top == 0 || top == 1) tr_dp(w, c);
    else if (top == 2 || top == 3) tr_mem(w, c, 0);
    else if (top == 4) tr_ldm(w, c);
    else tfail("instruccion no soportada", w);
}

static void emit_prologue(void) {
    E(0xE92D4FF0u);                                       /* push {r4-r11,lr} */
    E(VPUSH_D8_D15);                                      /* vpush {d8-d15} (el llamador espera que se conserven) */
    E(e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, LSL, 0));          /* mov r9,r0 */
    E(e_lsi(AL, 1, 0, 1, 0, 9, 10, OFF_FLAGS));           /* ldr r10,[r9,#-0xC0] */
    E(e_msr(AL, 10));                                     /* msr APSR_nzcvq,r10 */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 3));         /* sub r10,r9,#0x300 */
    E(e_vldm(AL, 1, 10, 0, 32));                          /* vldmia r10,{d0-d15} */
    E(e_lsi(AL, 1, 0, 1, 1, 10, 11, 0x80));               /* ldr r11,[r10,#0x80] */
    E(e_vmsr(AL, 11));                                    /* vmsr fpscr,r11 */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));         /* sub r10,r9,#0x100 */
    E(e_ldm(AL, 1, 10, 0xFF));                            /* ldm r10,{r0-r7} */
    E(e_lsi(AL, 1, 0, 1, 1, 10, 8, 52));                  /* ldr r8,[r10,#52] (guest sp) */
}
static void emit_epilogue(void) {
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));         /* sub r10,r9,#0x100 */
    E(e_ldm(AL, 0, 10, 0xFF));                            /* stm r10,{r0-r7} */
    E(e_lsi(AL, 0, 0, 1, 1, 10, 8, 52));                  /* str r8,[r10,#52] */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 3));         /* sub r10,r9,#0x300 */
    E(e_vldm(AL, 0, 10, 0, 32));                          /* vstmia r10,{d0-d15} */
    E(e_vmrs(AL, 11));                                    /* vmrs r11,fpscr */
    E(e_lsi(AL, 0, 0, 1, 1, 10, 11, 0x80));               /* str r11,[r10,#0x80] */
    E(e_mrs(AL, 11));                                     /* mrs r11,APSR */
    E(e_lsi(AL, 0, 0, 1, 0, 9, 11, OFF_FLAGS));           /* str r11,[r9,#-0xC0] */
    E(VPOP_D8_D15);                                       /* vpop {d8-d15} */
    E(0xE8BD8FF0u);                                       /* pop {r4-r11,pc} */
}

/* =====================================================================
 *  MAQUINA HOST: memoria real (ARM) o simulada (arnes)
 * ===================================================================== */
#define HMEM_SIZE  0x800000u
#define CODE_BYTES 0x100000u
#define CODE_OFF   0x001000u
#define BLOCK_OFF  0x110000u
#define RAM_OFF    0x520000u
#define GCODE_COPY_OFF 0x620000u
#define HSTACK_TOP 0x7FFFF0u
#define HMAGIC     0xFFFF0000u

static int use_harness = 1;
static u8 *hmem;
static u32 h_code, h_ctx, h_ram, h_gcode;
static void *nat_code, *nat_blk, *nat_ram;
static u8 gram[GRAM_SZ];

static u8 *P(u32 a) { return use_harness ? hmem + a : (u8 *)(uintptr_t)a; }
static void w32(u32 a, u32 v) { memcpy(P(a), &v, 4); }
static u32 r32(u32 a) { u32 v; memcpy(&v, P(a), 4); return v; }
static void die(const char *m) { perror(m); exit(3); }

static u8 *xl_ref(u32 a, u32 size, int wr) {
    if (a >= GRAM_T && a - GRAM_T + size <= g_ram_sz) return gram + (a - GRAM_T);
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
        h_code = CODE_OFF; h_ctx = BLOCK_OFF + BLK_PRE; h_ram = RAM_OFF; h_gcode = GCODE_COPY_OFF;
    } else {
        nat_blk = mmap(NULL, PT_BYTES + BLK_PRE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_ram = mmap(NULL, GRAM_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_code = mmap(NULL, CODE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nat_blk == MAP_FAILED || nat_ram == MAP_FAILED || nat_code == MAP_FAILED) die("mmap");
        h_ctx = (u32)(uintptr_t)nat_blk + BLK_PRE;
        h_ram = (u32)(uintptr_t)nat_ram;
        h_code = (u32)(uintptr_t)nat_code;
        h_gcode = (u32)(uintptr_t)gcode_mem;
    }
    for (u32 p = 0; p < (g_ram_sz >> 12); p++)                 /* tabla de paginas: RAM */
        w32(h_ctx + ((GRAM_T >> 12) + p) * 4, h_ram - GRAM_T);
    for (u32 p = 0; p < (GCODE_SZ >> 12); p++)                 /* tabla de paginas: codigo (lectura de datos del codigo) */
        w32(h_ctx + ((GCODE_T >> 12) + p) * 4, h_gcode - GCODE_T);
}

static void install_code(void) {
    if (use_harness) { memcpy(P(h_code), hbuf, (size_t)hn * 4); return; }
    if (mprotect(nat_code, 4096, PROT_READ | PROT_WRITE) != 0) die("mprotect(RW)");
    memcpy(nat_code, hbuf, (size_t)hn * 4);
    __builtin___clear_cache((char *)nat_code, (char *)nat_code + (size_t)hn * 4);
    if (mprotect(nat_code, 4096, PROT_READ | PROT_EXEC) != 0) die("mprotect(PROT_EXEC)");
}

/* ---- codigo guest: copia base, zona modificada y copia dentro del arnes ---- */
static u8 gcode_base[GCODE_SZ];
static u32 gcode_dirty;
static void sync_code(u32 bytes) { if (use_harness && hmem) memcpy(hmem + h_gcode, gcode_mem, bytes); }
/* carga un programa al principio de la region de codigo restaurando lo que escribio el anterior */
static void load_guest_code(const u32 *w, int n) {
    u32 prev = gcode_dirty, len = 4u * (u32)n;
    memcpy(gcode_mem, gcode_base, prev);
    memcpy(gcode_mem, w, len);
    gcode_dirty = len;
    sync_code(prev > len ? prev : len);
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
    sigaction(SIGSEGV, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGBUS, &sa, NULL); sigaction(SIGALRM, &sa, NULL);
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
enum { C_DP, C_MUL, C_MULL, C_CLZ, C_LS, C_LIT, C_HALF, C_LDM, C_EXT, C_DWORD, C_N };
static const char *cname[C_N] = { "dp", "mul", "mull", "clz", "ls", "lit", "half", "ldm", "ext", "dword" };

static u32 rcond(void) { return rn_(15); }
static u32 rbase(void) { return GRAM_T + 0x8000u + rn_(0x800) * 4; }           /* alineada, en el centro de la ventana */

#define SET(r, v) do { setr[*nset] = (r); setv[*nset] = (v); (*nset)++; } while (0)
/* genera una instruccion aleatoria; devuelve la palabra y los registros que deben tener un valor concreto antes */
static u32 gen_insn(int cls, u32 pc, u32 *setr, u32 *setv, int *nset) {
    u32 c = rcond(), w = 0;
    for (;;) {
        *nset = 0;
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
            if (rnd() % 4 == 0) SET(w & 15, rnd() >> rn_(32));
            break;
        }
        case C_LS: case C_LIT: {
            u32 L = rnd() & 1, B = rnd() & 1, P = rnd() & 1, U = rnd() & 1, W = rnd() & 1, isreg = rnd() & 1;
            u32 rn = rn_(15), rd = rn_(15), rm = rn_(15);
            if (cls == C_LIT) { L = 1; P = 1; W = 0; isreg = 0; rn = 15; B = 0; }
            if (!P) W = 0;
            u32 wb = !P || W;
            if (wb && rn == rd) continue;
            if (isreg && rm == rn) continue;
            w = (c << 28) | (1u << 26) | (isreg << 25) | (P << 24) | (U << 23) | (B << 22) | (W << 21) | (L << 20) | (rn << 16) | (rd << 12);
            if (isreg) {
                u32 shi = rn_(B ? 4 : 3);
                w |= (shi << 7) | rm;
                if (rn != 15) SET(rm, rn_(0x40) * 4);
            } else w |= (B ? rn_(4096) : rn_(1024) * 4);
            if (rn != 15) SET(rn, rbase());
            if (cls == C_LIT) {
                u32 addr = U ? pc + 8 + (w & 0xFFF) : pc + 8 - (w & 0xFFF);
                if (addr < GCODE_T || addr + 4 > GCODE_T + GCODE_SZ) continue;
            }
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
            if (!Ii) SET(rm, sh == 2 ? rn_(0x100) : rn_(0x80) * 2);
            SET(rn, rbase());
            break;
        }
        case C_EXT: {
            u32 kind = rn_(11), rd = rn_(15), rm = rn_(15), rn = rn_(15), rot = rn_(4);
            static const u32 noadd[4] = { 0x06AF0070u, 0x06BF0070u, 0x06EF0070u, 0x06FF0070u };
            static const u32 add[4]   = { 0x06A00070u, 0x06B00070u, 0x06E00070u, 0x06F00070u };
            static const u32 rev[3]   = { 0x06BF0F30u, 0x06BF0FB0u, 0x06FF0FB0u };
            if (kind < 4) w = (c << 28) | noadd[kind] | (rot << 10) | (rd << 12) | rm;
            else if (kind < 8) w = (c << 28) | add[kind - 4] | (rn << 16) | (rot << 10) | (rd << 12) | rm;
            else w = (c << 28) | rev[kind - 8] | (rd << 12) | rm;
            break;
        }
        case C_DWORD: {
            u32 sh = 2 + (rnd() & 1), P = rnd() & 1, U = rnd() & 1, W = rnd() & 1, Ii = rnd() & 1;
            u32 rt = rn_(7) * 2, rn = rn_(15), rm = rn_(15);
            if (!P) W = 0;
            u32 wb = !P || W;
            if (wb && (rn == rt || rn == rt + 1)) continue;
            if (!Ii && rm == rn) continue;
            u32 imm = rn_(64) * 4;
            w = (c << 28) | (P << 24) | (U << 23) | (Ii << 22) | (W << 21) | (rn << 16) | (rt << 12) | 0x90u | (sh << 5);
            if (Ii) w |= ((imm & 0xF0) << 4) | (imm & 0xF); else w |= rm;
            if (!Ii) SET(rm, rn_(0x40) * 4);
            SET(rn, rbase());
            break;
        }
        default: { /* C_LDM */
            u32 P = rnd() & 1, U = rnd() & 1, W = rnd() & 1, L = rnd() & 1, rn = rn_(15), list = 0;
            u32 want = 1 + rn_(8);
            while ((u32)__builtin_popcount(list) < want) list |= 1u << rn_(15);
            if (W && (list >> rn & 1)) continue;
            w = (c << 28) | (1u << 27) | (P << 24) | (U << 23) | (W << 21) | (L << 20) | (rn << 16) | list;
            SET(rn, rbase());
            break;
        }
        }
        break;
    }
    return w;
}

static void gen(Trial *t, int cls) {
    t->cls = cls;
    for (int i = 0; i < 15; i++) t->R[i] = rnd();
    t->R[15] = 0;
    t->nzcv = rnd() & 15;
    for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t->win + i, &v, 4); }
    u32 setr[8], setv[8];
    int nset;
    t->w = gen_insn(cls, GPC, setr, setv, &nset);
    for (int i = 0; i < nset; i++) t->R[setr[i]] = setv[i];
}

static void describe_regs(const char *tag, const u32 *R, u32 nzcv) {
    printf("  %s: ", tag);
    for (int i = 0; i < 15; i++) printf("r%d=%08x ", i, R[i]);
    printf("nzcv=%x\n", nzcv);
}

typedef struct { u32 R[16], nzcv; u8 win[WIN_SZ]; } Out;

static void run_ref(const Trial *t, Out *o) {
    Cpu s;
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv; s.stop = 0; s.svc = 0;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref;
    istep(&s, t->w, GPC);
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
}

static void run_subject(const Trial *t, Out *o) {
    hn = 0;
    emit_prologue();
    cur_pc = GPC;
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

/* =====================================================================
 *  HITO 3b: TRADUCCION POR BLOQUES (stubs, ayudante, ejecucion)
 * ===================================================================== */
static u32 cbuf_off, stubs_end, dirty_lo = 0xFFFFFFFFu, dirty_hi, nhelper;

static void code_unlock(void) {
    if (!use_harness && mprotect(nat_code, CODE_BYTES, PROT_READ | PROT_WRITE) != 0) die("mprotect(RW)");
}
static void code_lock(void) {
    if (use_harness) return;
    if (dirty_hi > dirty_lo) {
        __builtin___clear_cache((char *)(uintptr_t)dirty_lo, (char *)(uintptr_t)dirty_hi);
        dirty_lo = 0xFFFFFFFFu; dirty_hi = 0;
    }
    if (mprotect(nat_code, CODE_BYTES, PROT_READ | PROT_EXEC) != 0) die("mprotect(PROT_EXEC)");
}
static void cwrite(u32 addr, const u32 *words, int n) {
    memcpy(P(addr), words, (size_t)n * 4);
    if (!use_harness) {
        if (addr < dirty_lo) dirty_lo = addr;
        if (addr + 4u * (u32)n > dirty_hi) dirty_hi = addr + 4u * (u32)n;
    }
}

static u32 helper_native(void *ctx, u32 pc) { (void)ctx; return helper_miss(pc); }

static void jit_reset(void) {
    nblocks = 0; npend = 0; cbuf_off = stubs_end; nhelper = 0;
    memset(htab, 0, sizeof htab);
    for (u32 i = 0; i < 256; i++) { w32(h_ctx - OFF_BT + i * 8, 0); w32(h_ctx - OFF_BT + i * 8 + 4, 0); }
}

static void jit_init(void) {
    cur_base = h_code; hn = 0;
    st_enter = h_code + 4u * (u32)hn;                          /* ENTER(ctx, host) */
    E(0xE92D5FF0u);                                            /* push {r4-r12,lr} */
    E(VPUSH_D8_D15);                                           /* vpush {d8-d15} */
    E(e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, LSL, 0));               /* mov r9,r0 */
    E(e_dp_reg(AL, OP_MOV, 0, 0, 11, 0, LSL, 1));              /* mov r11,r1 */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 3));              /* sub r10,r9,#0x300 */
    E(e_vldm(AL, 1, 10, 0, 32));                               /* vldmia r10,{d0-d15} */
    E(e_lsi(AL, 1, 0, 1, 1, 10, 12, 0x80));                    /* ldr r12,[r10,#0x80] */
    E(e_vmsr(AL, 12));                                         /* vmsr fpscr,r12 */
    E(e_lsi(AL, 1, 0, 1, 0, 9, 10, OFF_FLAGS));
    E(e_msr(AL, 10));
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));
    E(e_ldm(AL, 1, 10, 0xFF));
    E(e_lsi(AL, 1, 0, 1, 1, 10, 8, 52));
    E(e_bx(AL, 11));
    st_exit = h_code + 4u * (u32)hn;                           /* EXIT */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));
    E(e_ldm(AL, 0, 10, 0xFF));
    E(e_lsi(AL, 0, 0, 1, 1, 10, 8, 52));
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 3));
    E(e_vldm(AL, 0, 10, 0, 32));                               /* vstmia r10,{d0-d15} */
    E(e_vmrs(AL, 11));
    E(e_lsi(AL, 0, 0, 1, 1, 10, 11, 0x80));
    E(e_mrs(AL, 11));
    E(e_lsi(AL, 0, 0, 1, 0, 9, 11, OFF_FLAGS));
    E(VPOP_D8_D15);                                            /* vpop {d8-d15} */
    E(0xE8BD9FF0u);                                            /* pop {r4-r12,pc} */
    st_miss = h_code + 4u * (u32)hn;                           /* MISS: r10 = pc guest pedido */
    E(e_mrs(AL, 14));
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 11, 12, 1));
    E(e_ldm(AL, 0, 11, 0xFF));
    E(e_lsi(AL, 0, 0, 1, 1, 11, 8, 52));
    E(e_lsi(AL, 0, 0, 1, 0, 9, 14, OFF_FLAGS));
    E(e_dp_reg(AL, OP_MOV, 0, 0, 0, 0, LSL, 9));               /* r0 = contexto */
    E(e_dp_reg(AL, OP_MOV, 0, 0, 1, 0, LSL, 10));              /* r1 = pc guest */
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 3));              /* guarda d0-d7 y FPSCR: la funcion en C puede usarlos */
    E(e_vldm(AL, 0, 10, 0, 16));                               /* vstmia r10,{d0-d7} */
    E(e_vmrs(AL, 11));
    E(e_lsi(AL, 0, 0, 1, 1, 10, 11, 0x80));
    E(e_lsi(AL, 1, 0, 1, 0, 9, 12, OFF_HELP));
    E(e_blx(AL, 12));                                          /* r0 = direccion host del bloque */
    E(e_dp_reg(AL, OP_MOV, 0, 0, 12, 0, LSL, 0));
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 3));
    E(e_vldm(AL, 1, 10, 0, 16));                               /* vldmia r10,{d0-d7} */
    E(e_lsi(AL, 1, 0, 1, 1, 10, 11, 0x80));
    E(e_vmsr(AL, 11));
    E(e_lsi(AL, 1, 0, 1, 0, 9, 10, OFF_FLAGS));
    E(e_msr(AL, 10));
    E(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));
    E(e_ldm(AL, 1, 10, 0xFF));
    E(e_lsi(AL, 1, 0, 1, 1, 10, 8, 52));
    E(e_bx(AL, 12));
    st_dispatch = h_code + 4u * (u32)hn;                       /* DISPATCH: r10 = pc guest */
    E(e_mrs(AL, 14));
    E(e_ubfx(AL, 11, 10, 2, 8));
    E(e_dp_reg(AL, OP_ADD, 0, 9, 11, 3, LSL, 11));
    E(e_lsi(AL, 1, 0, 1, 0, 11, 12, OFF_BT));
    E(e_dp_reg(AL, OP_CMP, 1, 12, 0, 0, LSL, 10));
    int bne_at = hn; E(0);
    E(e_lsi(AL, 1, 0, 1, 0, 11, 11, OFF_BT - 4));
    E(e_msr(AL, 14));
    E(e_bx(AL, 11));
    int dmiss = hn;                                            /* DMISS: restaura flags y va a MISS */
    E(e_msr(AL, 14));
    E(e_branch_to(AL, st_miss));
    hbuf[bne_at] = e_b(1, dmiss - (bne_at + 2));
    code_unlock();
    cwrite(h_code, hbuf, hn);
    code_lock();
    cbuf_off = (4u * (u32)hn + 15u) & ~15u;
    stubs_end = cbuf_off;
    w32(h_ctx - OFF_HELP, use_harness ? HYPER : (u32)(uintptr_t)helper_native);
    jit_reset();
}

/* ---- una instruccion guest en un bloque ---- */
static void tr_b(u32 w, u32 c, u32 pc) {
    s32 off = ((s32)(w << 8)) >> 8;
    u32 target = pc + 8 + 4u * (u32)off;
    cond_begin(0, c);
    if ((w >> 24) & 1) {
        int t = t_alloc();
        econst(t, pc + 4);
        E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)t, slot(14)));
        t_free(t);
    }
    emit_exit(cc, target);
    cond_end();
    g_term = 1;
}
static void tr_bx(u32 w, u32 c, u32 pc) {
    u32 rm = w & 15, link = (w >> 5) & 1;
    int t = t_alloc();
    if (t != 10) tfail("r10 ocupado", w);
    cond_begin(0, c);
    int h = rsrc(rm, 0);
    E(e_dp_reg(cc, OP_MOV, 0, 0, 10, 0, LSL, (u32)h));
    if (link) {
        int t2 = t_alloc();
        econst(t2, pc + 4);
        E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)t2, slot(14)));
        t_free(t2);
    }
    emit_dispatch();
    cond_end();
    g_term = 1;
}

/* devuelve 1 si el bloque debe terminar (transferencia de control incondicional) */
static int translate_one(u32 w, u32 pc) {
    volatile int hn0 = hn;
    u32 c = w >> 28, top = (w >> 25) & 7, ec = (c == 15) ? AL : c;
    cur_pc = pc; g_term = 0; skip_at = -1; t_reset();
    if (setjmp(tf_jmp) == 0) {
        tf_active = 1;
        if (c == 15 && w != 0xF57FF01Fu) tfail("cond=0xF no soportada", w);
        if (top == 5) tr_b(w, c, pc);
        else if ((w & 0x0FFFFFD0u) == 0x012FFF10u) tr_bx(w, c, pc);
        else if (top == 7 && ((w >> 24) & 1)) { emit_stop(c, 1, w & 0xFFFFFF, pc); g_term = 1; }
        else translate_insn(w);
        tf_active = 0;
    } else {
        tf_active = 0; hn = hn0; skip_at = -1; t_reset(); cc = ec;
        emit_stop(ec, 2, w, pc);
        g_term = 1;
    }
    return g_term && ec == AL;
}

static int translate_block(u32 start_pc) {
    u32 base = h_code + cbuf_off;
    cur_base = base; blk_start_pc = start_pc; hn = 0; nstubs = 0;
    u32 pc = start_pc;
    int n = 0, ends = 0;
    while (!ends && n < 96) {
        if (pc < GCODE_T || pc + 4 > GCODE_T + GCODE_SZ || (pc & 3)) {
            cur_pc = pc; t_reset(); cc = AL; skip_at = -1;
            emit_stop(AL, 3, pc, pc);
            ends = 1;
            break;
        }
        u32 w;
        memcpy(&w, gcode_mem + (pc - GCODE_T), 4);
        ends = translate_one(w, pc);
        pc += 4; n++;
    }
    if (!ends) { cc = AL; emit_exit(AL, pc); }
    for (int i = 0; i < nstubs; i++) {                          /* stubs de salida: piden la traduccion del destino */
        int at = hn;
        E(e_movw(AL, 10, stubs[i].target & 0xFFFF));
        E(e_movt(AL, 10, stubs[i].target >> 16));
        s32 d = (s32)st_miss - (s32)(base + 4u * (u32)hn + 8u);
        E(e_b(AL, d >> 2));
        hbuf[stubs[i].fix_at] = e_b(stubs[i].cond, at - (stubs[i].fix_at + 2));
    }
    if (cbuf_off + 4u * (u32)hn > CODE_BYTES) { fprintf(stderr, "buffer de codigo lleno\n"); exit(3); }
    cwrite(base, hbuf, hn);
    cbuf_off += 4u * (u32)hn;
    add_block(start_pc, base);
    for (int i = 0; i < nstubs; i++) {
        if (npend >= 8000) { fprintf(stderr, "demasiadas salidas pendientes\n"); exit(3); }
        pend[npend].site = base + 4u * (u32)stubs[i].fix_at;
        pend[npend].cond = stubs[i].cond;
        pend[npend].target = stubs[i].target;
        npend++;
    }
    for (int j = 0; j < npend;) {                               /* encadenar las salidas que esperaban este bloque */
        if (pend[j].target == start_pc) {
            u32 site = pend[j].site;
            s32 d = (s32)base - (s32)(site + 8u);
            u32 wv = e_b(pend[j].cond, d >> 2);
            cwrite(site, &wv, 1);
            pend[j] = pend[--npend];
        } else j++;
    }
    return nblocks - 1;
}

static u32 helper_miss(u32 pc) {
    int bi = find_block(pc);
    if (bi < 0) { code_unlock(); bi = translate_block(pc); code_lock(); }
    u32 host = blocks[bi].host, idx = (pc >> 2) & 255;
    w32(h_ctx - OFF_BT + idx * 8, pc);
    w32(h_ctx - OFF_BT + idx * 8 + 4, host);
    nhelper++;
    return host;
}

static void harness_enter(u32 host) {
    Cpu s;
    memset(&s, 0, sizeof s);
    s.R[0] = h_ctx; s.R[1] = host; s.R[13] = HSTACK_TOP; s.R[14] = HMAGIC; s.R[15] = st_enter;
    u64 steps = 0;
    Xlat saved = xl;
    xl = xl_h;
    host_mode = 1;
    while (s.R[15] != HMAGIC) {
        if (++steps > 400000000ull) ifail("demasiados pasos", s.R[15], 0);
        u32 pc = s.R[15], w = mrd(pc, 4, pc);
        s.R[15] = istep(&s, w, pc);
    }
    xl = saved;
    host_mode = 0;
    h_steps = steps;
}

static unsigned g_alarm = 10;
static void jit_run(u32 entry_pc) {
    w32(h_ctx - OFF_STOPR, 0);
    u32 host = helper_miss(entry_pc);
    if (use_harness) harness_enter(host);
#ifdef __arm__
    else {
        alarm(g_alarm);
        ((void (*)(void *, u32))(uintptr_t)st_enter)((void *)(uintptr_t)h_ctx, host);
        alarm(0);
    }
#endif
}

static void load_state(const Trial *t) {
    for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, t->R[i]);
    w32(h_ctx - OFF_FLAGS, t->nzcv << 28);
    memcpy(P(h_ram + WIN_LO), t->win, WIN_SZ);
}
static void read_state(Out *o, u32 *reason, u32 *arg) {
    for (u32 i = 0; i < 15; i++) o->R[i] = r32(h_ctx - OFF_GREG + 4 * i);
    o->R[15] = 0;
    o->nzcv = r32(h_ctx - OFF_FLAGS) >> 28;
    memcpy(o->win, P(h_ram + WIN_LO), WIN_SZ);
    *reason = r32(h_ctx - OFF_STOPR);
    *arg = r32(h_ctx - OFF_STOPA);
}
static int same_out(const Out *a, const Out *b) {
    for (int i = 0; i < 15; i++) if (a->R[i] != b->R[i]) return 0;
    return (a->nzcv & 15) == (b->nzcv & 15) && memcmp(a->win, b->win, WIN_SZ) == 0;
}

/* referencia: ejecuta el programa guest con el interprete */
static void run_ref_prog(const Trial *t, Out *o, u32 *svc, u64 *steps_out) {
    Cpu s;
    memset(&s, 0, sizeof s);
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref;
    host_mode = 0;
    u32 pc = GCODE_T;
    u64 steps = 0;
    while (!s.stop) {
        if (++steps > 20000000) ifail("el programa de referencia no termina", pc, 0);
        u32 w = mrd(pc, 4, pc);
        pc = istep(&s, w, pc);
    }
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
    *svc = s.svc; *steps_out = steps;
}
static void run_subject_prog(const Trial *t, Out *o, u32 *reason, u32 *arg) {
    jit_reset();
    load_state(t);
    jit_run(GCODE_T);
    read_state(o, reason, arg);
}

/* =====================================================================
 *  GENERADOR DE PROGRAMAS ALEATORIOS (con saltos, llamadas y tablas de constantes en medio del codigo)
 * ===================================================================== */
static u32 prog[2048];
static int pn;
static int pool_ldr[32], pool_slot[32], pool_lab[32], npool_ldr, npool;
static u32 pool_val[32];
static int fx_at[160], fx_lab[160], fx_kind[160], nfx;
static u32 fx_cond[160], fx_link[160];
static int seg_start[64];

static void pfail(const char *m) { fprintf(stderr, "generador: %s\n", m); exit(3); }
static void pemit(u32 w) { if (pn >= 2000) pfail("programa demasiado largo"); prog[pn++] = w; }
static u32 enc_b(u32 c, u32 link, int from, int to) {
    return (c << 28) | (5u << 25) | (link << 24) | ((u32)(to - from - 2) & 0xFFFFFFu);
}
static void addfx(int kind, int at, int lab, u32 cond, u32 link) {
    if (nfx >= 158) pfail("demasiados saltos");
    fx_kind[nfx] = kind; fx_at[nfx] = at; fx_lab[nfx] = lab; fx_cond[nfx] = cond; fx_link[nfx] = link; nfx++;
}
static void emit_bl(u32 c, u32 link, int lab) { addfx(0, pn, lab, c, link); pemit(0); }
/* ldr rd,[pc,#imm] hacia una constante de la tabla que se coloca tras el siguiente salto incondicional */
static void emit_ldr_lit(u32 rd, u32 val, int lab) {
    if (npool >= 30 || npool_ldr >= 30) pfail("tabla de constantes llena");
    pool_ldr[npool_ldr] = pn; pool_slot[npool_ldr] = npool; npool_ldr++;
    pool_val[npool] = val; pool_lab[npool] = lab; npool++;
    pemit((AL << 28) | (1u << 26) | (1u << 24) | (1u << 23) | (1u << 20) | (15u << 16) | (rd << 12));
}
static void place_pool(void) {
    int base = pn;
    for (int i = 0; i < npool; i++) {
        if (pool_lab[i] >= 0) addfx(2, pn, pool_lab[i], 0, 0);
        pemit(pool_val[i]);
    }
    for (int j = 0; j < npool_ldr; j++) {
        int at = pool_ldr[j], imm = (base + pool_slot[j] - (at + 2)) * 4;
        if (imm < 0 || imm > 4095) { fprintf(stderr, "at=%d base=%d slot=%d imm=%d npool=%d nldr=%d pn=%d\n", at, base, pool_slot[j], imm, npool, npool_ldr, pn); pfail("constante demasiado lejos"); }
        prog[at] |= (u32)imm;
    }
    npool = npool_ldr = 0;
}

#define FORBID ((1u << 11) | (1u << 13) | (1u << 14))
/* registros guest que escribe una instruccion (sin contar el pc) */
static u32 insn_writes(u32 w) {
    u32 top = (w >> 25) & 7, m = 0;
    if ((w & 0x0F8000F0u) == 0x00800090u) m = (1u << ((w >> 16) & 15)) | (1u << ((w >> 12) & 15));
    else if ((w & 0x0FC000F0u) == 0x90u) m = 1u << ((w >> 16) & 15);
    else if ((w & 0x0FFF0FF0u) == 0x016F0F10u) m = 1u << ((w >> 12) & 15);
    else if ((w & 0x0FA003F0u) == 0x06A00070u || (w & 0x0FFF0FF0u) == 0x06BF0F30u || (w & 0x0FFF0FF0u) == 0x06BF0FB0u || (w & 0x0FFF0FF0u) == 0x06FF0FB0u) m = 1u << ((w >> 12) & 15);
    else if ((top == 0 && (w & 0x90) == 0x90 && (w & 0x60)) || top == 2 || top == 3) {
        u32 P = (w >> 24) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        if (L) m |= 1u << ((w >> 12) & 15);
        if (top == 0 && !L && ((w >> 5) & 3) == 2) m |= 3u << ((w >> 12) & 15);   /* LDRD */
        if (!P || W) m |= 1u << ((w >> 16) & 15);
    } else if (top == 0 || top == 1) {
        u32 opc = (w >> 21) & 15;
        if (!(opc >= 8 && opc <= 11)) m = 1u << ((w >> 12) & 15);
    } else if (top == 4) {
        if ((w >> 20) & 1) m |= w & 0xFFFF;
        if ((w >> 21) & 1) m |= 1u << ((w >> 16) & 15);
    }
    return m & 0x7FFF;
}

static void emit_snippet(void) {
    for (;;) {
        int cls = (int)rn_(C_N);
        u32 setr[8], setv[8];
        int nset;
        u32 w = gen_insn(cls, GCODE_T + 4u * (u32)pn, setr, setv, &nset);
        if (insn_writes(w) & FORBID) continue;
        int bad = 0;
        for (int i = 0; i < nset; i++) if ((FORBID >> setr[i]) & 1) bad = 1;
        if (bad) continue;
        for (int i = 0; i < nset; i++) emit_ldr_lit(setr[i], setv[i], -1);
        pemit(w);
        return;
    }
}
static void emit_body(int nsn) {
    for (int i = 0; i < nsn; i++) {
        if (rn_(5) == 0) {                                       /* salto condicional corto hacia delante */
            int sk = pn;
            pemit(0);
            int m = 1 + (int)rn_(2);
            for (int j = 0; j < m; j++) emit_snippet();
            prog[sk] = enc_b(rn_(14), 0, sk, pn);
        } else emit_snippet();
    }
}

static void gen_program(void) {
    pn = 0; npool = npool_ldr = 0; nfx = 0;
    int K = 3 + (int)rn_(5), F = (int)rn_(3);
    for (int s = 0; s < K - 1; s++) {
        seg_start[s] = pn;
        int kind = (int)rn_(6);
        if (kind == 2 && F == 0) kind = 0;
        if (kind == 4) {                                          /* bucle con contador en r11 */
            pemit(e_dp_imm(AL, OP_MOV, 0, 0, 11, 1 + rn_(4)));
            int ls = pn, nsn = 1 + (int)rn_(3);
            for (int i = 0; i < nsn; i++) emit_snippet();
            pemit(e_dp_imm(AL, OP_SUB, 1, 11, 11, 1));
            pemit(enc_b(1, 0, pn, ls));
        } else emit_body(1 + (int)rn_(4));
        int j = s + 1 + (int)rn_(K - 1 - s);                      /* destino hacia delante: s+1 .. K-1 */
        switch (kind) {
        case 1: emit_bl(AL, 0, j); break;                         /* b Sj */
        case 2: emit_bl(AL, 1, K + (int)rn_(F)); emit_bl(AL, 0, s + 1); break;   /* bl F ; b siguiente */
        case 3: {                                                 /* salto indirecto por registro */
            int v = (int)rn_(3);
            if (v == 2 && F == 0) v = 0;
            emit_ldr_lit(12, 0, v == 2 ? K + (int)rn_(F) : j);
            if (v == 0) pemit(0xE12FFF1Cu);                       /* bx r12 */
            else if (v == 1) pemit(0xE1A0F00Cu);                  /* mov pc,r12 */
            else { pemit(0xE12FFF3Cu); emit_bl(AL, 0, s + 1); }   /* blx r12 ; b siguiente */
            break;
        }
        case 5: emit_ldr_lit(15, 0, j); pemit(0xE1A00000u); break;   /* ldr pc,[pc,#n] ; nop de relleno (nunca se ejecuta) */
        default: emit_bl(AL, 0, s + 1); break;
        }
        place_pool();
    }
    seg_start[K - 1] = pn;
    emit_body(1 + (int)rn_(3));
    pemit(0xEF000000u | rn_(256));                                /* svc n */
    place_pool();
    for (int f = 0; f < F; f++) {
        seg_start[K + f] = pn;
        int v = (int)rn_(3);
        if (v == 2) pemit(0xE92D4010u);                           /* push {r4,lr} */
        emit_body(1 + (int)rn_(3));
        pemit(v == 0 ? 0xE12FFF1Eu : v == 1 ? 0xE1A0F00Eu : 0xE8BD8010u);   /* bx lr / mov pc,lr / pop {r4,pc} */
        place_pool();
    }
    for (int i = 0; i < nfx; i++) {
        if (fx_kind[i] == 0) prog[fx_at[i]] = enc_b(fx_cond[i], fx_link[i], fx_at[i], seg_start[fx_lab[i]]);
        else prog[fx_at[i]] = GCODE_T + 4u * (u32)seg_start[fx_lab[i]];
    }
}

static void gen_state(Trial *t) {
    for (int i = 0; i < 15; i++) t->R[i] = rnd();
    t->R[13] = GRAM_T + 0xBF00u; t->R[15] = 0;
    t->nzcv = rnd() & 15;
    for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t->win + i, &v, 4); }
}

static int fuzz_prog(const char *label, u32 trials, u32 seed, int maxfail) {
    rs_ = seed ? seed : 1;
    int fails = 0;
    u64 tot_guest = 0, tot_blocks = 0, tot_help = 0;
    static Trial t;
    static Out ref, got;
    for (u32 k = 0; k < trials && fails < maxfail; k++) {
        gen_state(&t);
        gen_program();
        load_guest_code(prog, pn);
        u32 rsvc, reason, gsvc;
        u64 steps;
        run_ref_prog(&t, &ref, &rsvc, &steps);
        run_subject_prog(&t, &got, &reason, &gsvc);
        tot_guest += steps; tot_blocks += (u64)nblocks; tot_help += nhelper;
        int bad = !same_out(&ref, &got) || reason != 1 || gsvc != rsvc;
        if (bad) {
            fails++;
            printf("[%s] DIFERENCIA en el programa %u (%d palabras). parada: motivo %u (esperado 1), svc %u (esperado %u)\n",
                   label, k, pn, reason, gsvc, rsvc);
            describe_regs("inicial ", t.R, t.nzcv);
            describe_regs("esperado", ref.R, ref.nzcv);
            describe_regs("obtenido", got.R, got.nzcv);
            for (u32 i = 0; i < WIN_SZ; i++)
                if (ref.win[i] != got.win[i]) { printf("  memoria difiere en guest 0x%08x: esperado %02x, obtenido %02x\n", GRAM_T + WIN_LO + i, ref.win[i], got.win[i]); break; }
            if (reason != 1) printf("  pc de parada: 0x%08x\n", r32(h_ctx - OFF_STOPPC));
            printf("  programa (palabras, base 0x%08x):", GCODE_T);
            for (int i = 0; i < pn; i++) printf("%s%08x", i % 8 == 0 ? "\n    " : " ", prog[i]);
            printf("\n");
        }
    }
    printf("[%s] programas aleatorios: %s | instrucciones guest ejecutadas %llu, bloques traducidos %llu, llamadas al ayudante %llu\n",
           label, fails ? "HAY DIFERENCIAS" : "TODO OK", (unsigned long long)tot_guest, (unsigned long long)tot_blocks, (unsigned long long)tot_help);
    return fails;
}

/* =====================================================================
 *  BENCHMARK: fibonacci recursivo con traduccion por bloques
 * ===================================================================== */
#define FIB_N  20
#define FIB_SP (GRAM_T + 0xBF00u)
static u32 fib_ref(int n) { return n < 2 ? (u32)n : fib_ref(n - 1) + fib_ref(n - 2); }
static u64 fib_count(int n) { return n < 2 ? 4 : 11 + fib_count(n - 1) + fib_count(n - 2); }
static u64 guest_total(u32 iters) { return (u64)iters * (fib_count(FIB_N) + 5) + 2; }

static void build_fib(void) {
    pn = 0;
    pemit(e_dp_imm(AL, OP_MOV, 0, 0, 7, 0));                      /*  0 mov r7,#0 */
    pemit(e_dp_imm(AL, OP_MOV, 0, 0, 0, FIB_N));                  /*  1 loop: mov r0,#20 */
    pemit(enc_b(AL, 1, 2, 7));                                    /*  2 bl fib */
    pemit(e_dp_reg(AL, OP_ADD, 0, 7, 7, 0, LSL, 0));              /*  3 add r7,r7,r0 */
    pemit(e_dp_imm(AL, OP_SUB, 1, 6, 6, 1));                      /*  4 subs r6,r6,#1 */
    pemit(enc_b(1, 0, 5, 1));                                     /*  5 bne loop */
    pemit(0xEF000000u);                                           /*  6 svc 0 */
    pemit(0xE92D4030u);                                           /*  7 fib: push {r4,r5,lr} */
    pemit(e_dp_imm(AL, OP_CMP, 1, 0, 0, 2));                      /*  8 cmp r0,#2 */
    pemit(enc_b(11, 0, 9, 18));                                   /*  9 blt base */
    pemit(e_dp_reg(AL, OP_MOV, 0, 0, 4, 0, LSL, 0));              /* 10 mov r4,r0 */
    pemit(e_dp_imm(AL, OP_SUB, 0, 4, 0, 1));                      /* 11 sub r0,r4,#1 */
    pemit(enc_b(AL, 1, 12, 7));                                   /* 12 bl fib */
    pemit(e_dp_reg(AL, OP_MOV, 0, 0, 5, 0, LSL, 0));              /* 13 mov r5,r0 */
    pemit(e_dp_imm(AL, OP_SUB, 0, 4, 0, 2));                      /* 14 sub r0,r4,#2 */
    pemit(enc_b(AL, 1, 15, 7));                                   /* 15 bl fib */
    pemit(e_dp_reg(AL, OP_ADD, 0, 0, 0, 0, LSL, 5));              /* 16 add r0,r0,r5 */
    pemit(0xE8BD8030u);                                           /* 17 pop {r4,r5,pc} */
    pemit(0xE8BD8030u);                                           /* 18 base: pop {r4,r5,pc} */
}

static int bench_fib(const char *label, double target) {
    build_fib();
    load_guest_code(prog, pn);
    static Trial t;
    static Out ref, got;
    memset(&t, 0, sizeof t);
    t.R[6] = 2; t.R[13] = FIB_SP;
    u32 rsvc, reason, gsvc;
    u64 steps;
    run_ref_prog(&t, &ref, &rsvc, &steps);
    int ok = ref.R[0] == fib_ref(FIB_N) && ref.R[7] == 2u * fib_ref(FIB_N) && steps == guest_total(2);
    printf("[%s] fib(%d) x2 en la referencia: %s (instrucciones guest %llu, esperadas %llu)\n", label, FIB_N, ok ? "OK" : "FALLO",
           (unsigned long long)steps, (unsigned long long)guest_total(2));
    if (!ok) return 1;
    run_subject_prog(&t, &got, &reason, &gsvc);
    ok = same_out(&ref, &got) && reason == 1;
    printf("[%s] traductor por bloques: %s | bloques traducidos %d, llamadas al ayudante %u\n", label, ok ? "OK" : "FALLO", nblocks, nhelper);
    if (!ok) { describe_regs("esperado", ref.R, ref.nzcv); describe_regs("obtenido", got.R, got.nzcv); return 1; }
    if (use_harness) {
        printf("[%s] %.2f instrucciones host por instruccion guest (incluye la traduccion inicial de esta pasada corta)\n", label, (double)h_steps / (double)steps);
        return 0;
    }
    u32 iters = 4;
    for (;;) {
        t.R[6] = iters;
        load_state(&t);
        double t0 = 0, dt = 0;
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        jit_run(GCODE_T);
        clock_gettime(CLOCK_MONOTONIC, &b);
        t0 = (double)a.tv_sec + (double)a.tv_nsec * 1e-9; dt = ((double)b.tv_sec + (double)b.tv_nsec * 1e-9) - t0;
        if (dt >= 0.05) { iters = (u32)((double)iters * target / dt); if (iters < 1) iters = 1; break; }
        iters *= 4;
    }
    double best = 0;
    for (int pass = 1; pass <= 3; pass++) {
        t.R[6] = iters;
        load_state(&t);
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        jit_run(GCODE_T);
        clock_gettime(CLOCK_MONOTONIC, &b);
        double dt = ((double)b.tv_sec + (double)b.tv_nsec * 1e-9) - ((double)a.tv_sec + (double)a.tv_nsec * 1e-9);
        Out o; u32 rr, aa;
        read_state(&o, &rr, &aa);
        if (o.R[0] != fib_ref(FIB_N) || o.R[7] != iters * fib_ref(FIB_N) || rr != 1) { printf("[%s] resultado incorrecto en la pasada %d\n", label, pass); return 1; }
        double mips = (double)guest_total(iters) / dt / 1e6;
        if (mips > best) best = mips;
        printf("[%s] pasada %d: %.2f s, %.1f MIPS guest\n", label, pass, dt, mips);
    }
    printf("[%s] MEJOR (fibonacci con traduccion por bloques): %.1f MIPS guest | referencias en este TV: hito 2 (estatico) ~230, interprete 31.6\n", label, best);
    return 0;
}

/* =====================================================================
 *  FUZZER VFP: una instruccion de coma flotante, estado aleatorio, referencia contra traductor
 * ===================================================================== */
typedef struct { u32 w, R[16], nzcv, S[32], fpscr; u8 win[WIN_SZ]; int cls; } VTrial;
typedef struct { u32 R[16], nzcv, S[32], fpscr; u8 win[WIN_SZ]; } VOut;
enum { V_DP, V_CMP, V_CVT, V_XFER, V_MEM, V_N };
static const char *vname[V_N] = { "dp", "cmp", "cvt", "xfer", "mem" };

/* simple normal: exponente 100..150, asi no hay NaN, infinitos ni denormales en los resultados */
static u32 rf32(void) { return (rnd() & 0x80000000u) | ((100u + rn_(51)) << 23) | (rnd() & 0x7FFFFFu); }
static double rdbl(void) { return (double)(s32)rnd() / 1024.0 * (double)(1u << rn_(20)); }
static double rdint_small(int uns) { double v = (double)((s32)rn_(2000001) - 1000000) / 8.0; return (uns && v < 0) ? -v : v; }
static void set_dbl(VTrial *t, u32 d, double v) { u64 b; memcpy(&b, &v, 8); t->S[2 * d] = (u32)b; t->S[2 * d + 1] = (u32)(b >> 32); }

static void gen_vfp(VTrial *t, int cls) {
    t->cls = cls;
    for (int i = 0; i < 15; i++) t->R[i] = rnd();
    t->R[15] = 0;
    t->nzcv = rnd() & 15;
    for (int i = 0; i < 32; i++) t->S[i] = rf32();
    t->fpscr = (rnd() & 15) << 28;
    for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t->win + i, &v, 4); }
    u32 c = rcond(), w = 0;
    for (;;) {
        switch (cls) {
        case V_DP: {
            u32 sz = rnd() & 1, vd = rn_(16), vn = rn_(16), vm = rn_(16), D = 0, N = 0, M = 0;
            if (!sz) { D = rnd() & 1; N = rnd() & 1; M = rnd() & 1; }
            u32 k = rn_(12), common = (c << 28) | 0x0E000A00u | (sz << 8) | (D << 22) | (vd << 12);
            if (k < 9) {                                      /* VMLA VMLS VNMLS VNMLA VMUL VNMUL VADD VSUB VDIV */
                static const u32 bits[9] = { 0x00000000u, 0x00000040u, 0x00100000u, 0x00100040u, 0x00200000u, 0x00200040u, 0x00300000u, 0x00300040u, 0x00800000u };
                w = common | bits[k] | (vn << 16) | (N << 7) | (M << 5) | vm;
            } else {                                          /* VMOV VABS VNEG VSQRT */
                static const u32 ext[4] = { 0x00000000u, 0x00000080u, 0x00010000u, 0x00010080u };
                u32 e = rn_(4);
                w = common | 0x00B00040u | ext[e] | (M << 5) | vm;
                if (e == 3) { if (sz) t->S[2 * vm + 1] &= 0x7FFFFFFFu; else t->S[(vm << 1) | M] &= 0x7FFFFFFFu; }
            }
            break;
        }
        case V_CMP: {
            u32 sz = rnd() & 1, vd = rn_(16), vm = rn_(16), D = 0, M = 0, zero = (rn_(4) == 0), N = rnd() & 1;
            if (!sz) { D = rnd() & 1; M = rnd() & 1; }
            if (zero) { vm = 0; M = 0; }
            w = (c << 28) | 0x0EB00A40u | (sz << 8) | (D << 22) | ((zero ? 5u : 4u) << 16) | (vd << 12) | (N << 7) | (M << 5) | vm;
            if (!zero && rn_(6) == 0) {                       /* forzar igualdad de vez en cuando */
                if (sz) { t->S[2 * vd] = t->S[2 * vm]; t->S[2 * vd + 1] = t->S[2 * vm + 1]; }
                else t->S[(vd << 1) | D] = t->S[(vm << 1) | M];
            }
            break;
        }
        case V_CVT: {
            u32 kind = rn_(6), vd = rn_(16), vm = rn_(16), N = rnd() & 1, base = (c << 28) | 0x0EB00A40u;
            switch (kind) {
            case 0: { u32 M = rnd() & 1; w = base | (7u << 16) | (vd << 12) | (1u << 7) | (M << 5) | vm; break; }                    /* f32 -> f64 */
            case 1: { u32 D = rnd() & 1; w = base | (1u << 8) | (D << 22) | (7u << 16) | (vd << 12) | (1u << 7) | vm; set_dbl(t, vm, rdbl()); break; }   /* f64 -> f32 */
            case 2: { u32 D = rnd() & 1, M = rnd() & 1; w = base | (D << 22) | (8u << 16) | (vd << 12) | (N << 7) | (M << 5) | vm; break; }          /* int -> f32 */
            case 3: { u32 M = rnd() & 1; w = base | (1u << 8) | (8u << 16) | (vd << 12) | (N << 7) | (M << 5) | vm; break; }                        /* int -> f64 */
            case 4: {                                                                                                                  /* f32 -> int */
                u32 D = rnd() & 1, M = rnd() & 1, uns = rnd() & 1, vn = uns ? 12u : 13u;
                w = base | (D << 22) | (vn << 16) | (vd << 12) | (N << 7) | (M << 5) | vm;
                if (uns) t->S[(vm << 1) | M] &= 0x7FFFFFFFu;
                break;
            }
            default: {                                                                                                                 /* f64 -> int */
                u32 D = rnd() & 1, uns = rnd() & 1, vn = uns ? 12u : 13u;
                w = base | (1u << 8) | (D << 22) | (vn << 16) | (vd << 12) | (N << 7) | vm;
                set_dbl(t, vm, rdint_small(uns));
                break;
            }
            }
            break;
        }
        case V_XFER: {
            u32 kind = rn_(4);
            if (kind == 0) {                                  /* VMOV Rt <-> Sn */
                u32 L = rnd() & 1, vn = rn_(16), N = rnd() & 1, rt = rn_(15);
                w = (c << 28) | 0x0E000A10u | (L << 20) | (vn << 16) | (rt << 12) | (N << 7);
            } else if (kind == 1) {                           /* VMOV dos registros */
                u32 L = rnd() & 1, sz = rnd() & 1, rt = rn_(15), rt2 = rn_(15), vm = rn_(16), M = sz ? 0 : (rnd() & 1);
                if (L && rt == rt2) continue;
                if (!sz && (((vm << 1) | M) > 30)) continue;
                w = (c << 28) | 0x0C400A10u | (L << 20) | (rt2 << 16) | (rt << 12) | (sz << 8) | (M << 5) | vm;
            } else if (kind == 2) {                           /* VMRS (rt=15: APSR_nzcv) */
                w = (c << 28) | 0x0EF10A10u | (rn_(16) << 12);
            } else {                                          /* VMSR */
                u32 rt = rn_(15);
                w = (c << 28) | 0x0EE10A10u | (rt << 12);
                t->R[rt] = (rnd() & 15) << 28;
            }
            break;
        }
        default: {                                            /* V_MEM */
            u32 kind = rn_(3), rn = rn_(15), L = rnd() & 1, sz = rnd() & 1;
            if (kind == 0) {                                  /* VLDR / VSTR */
                u32 U = rnd() & 1, vd = rn_(16), D = sz ? 0 : (rnd() & 1), imm = rn_(64);
                w = (c << 28) | 0x0D000A00u | (U << 23) | (D << 22) | (L << 20) | (rn << 16) | (vd << 12) | (sz << 8) | imm;
            } else {                                          /* VLDM/VSTM: IA (con o sin writeback) y DB (con writeback) */
                u32 db = (kind == 2), W = db ? 1u : (rnd() & 1), n = sz ? 1 + rn_(4) : 1 + rn_(8), first, vd, D, imm;
                if (sz) { first = rn_(16 - n + 1); vd = first; D = 0; imm = 2 * n; }
                else { first = rn_(32 - n + 1); vd = first >> 1; D = first & 1; imm = n; }
                w = (c << 28) | 0x0C000A00u | (db << 24) | ((db ? 0u : 1u) << 23) | (D << 22) | (W << 21) | (L << 20) | (rn << 16) | (vd << 12) | (sz << 8) | imm;
            }
            t->R[rn] = rbase();
            break;
        }
        }
        break;
    }
    t->w = w;
}

static void run_ref_vfp(const VTrial *t, VOut *o) {
    Cpu s;
    memset(&s, 0, sizeof s);
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv;
    memcpy(s.S, t->S, sizeof s.S); s.fpscr = t->fpscr;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref; host_mode = 0;
    istep(&s, t->w, GPC);
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv;
    memcpy(o->S, s.S, sizeof o->S); o->fpscr = s.fpscr;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
}

static void run_subject_vfp(const VTrial *t, VOut *o) {
    hn = 0;
    emit_prologue();
    cur_pc = GPC;
    translate_insn(t->w);
    emit_epilogue();
    install_code();
    for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, t->R[i]);
    w32(h_ctx - OFF_FLAGS, t->nzcv << 28);
    for (u32 i = 0; i < 32; i++) w32(h_ctx - OFF_VFP + 4 * i, t->S[i]);
    w32(h_ctx - OFF_VFP + 0x80, t->fpscr);
    memcpy(P(h_ram + WIN_LO), t->win, WIN_SZ);
    if (use_harness) harness_run();
#ifdef __arm__
    else native_call();
#endif
    for (u32 i = 0; i < 15; i++) o->R[i] = r32(h_ctx - OFF_GREG + 4 * i);
    o->R[15] = 0;
    o->nzcv = r32(h_ctx - OFF_FLAGS) >> 28;
    for (u32 i = 0; i < 32; i++) o->S[i] = r32(h_ctx - OFF_VFP + 4 * i);
    o->fpscr = r32(h_ctx - OFF_VFP + 0x80);
    memcpy(o->win, P(h_ram + WIN_LO), WIN_SZ);
}

static int fuzz_vfp(const char *label, u32 trials, u32 seed, int maxfail) {
    rs_ = seed ? seed : 1;
    u32 count[V_N] = { 0 }, fails[V_N] = { 0 };
    int total_fail = 0;
    static VTrial t;
    static VOut ref, got;
    for (u32 k = 0; k < trials && total_fail < maxfail; k++) {
        int cls = (int)rn_(V_N);
        gen_vfp(&t, cls);
        run_ref_vfp(&t, &ref);
        run_subject_vfp(&t, &got);
        count[cls]++;
        int bad = 0;
        for (int i = 0; i < 15; i++) if (ref.R[i] != got.R[i]) bad = 1;
        for (int i = 0; i < 32; i++) if (ref.S[i] != got.S[i]) bad = 1;
        if ((ref.nzcv & 15) != (got.nzcv & 15) || (ref.fpscr >> 28) != (got.fpscr >> 28)) bad = 1;
        if (memcmp(ref.win, got.win, WIN_SZ) != 0) bad = 1;
        if (bad) {
            fails[cls]++; total_fail++;
            printf("[%s] DIFERENCIA VFP en prueba %u, clase %s, instruccion 0x%08x (cond %u)\n", label, k, vname[cls], t.w, t.w >> 28);
            describe_regs("inicial ", t.R, t.nzcv);
            describe_regs("esperado", ref.R, ref.nzcv);
            describe_regs("obtenido", got.R, got.nzcv);
            for (int i = 0; i < 32; i++)
                if (ref.S[i] != got.S[i]) printf("  s%d: inicial %08x, esperado %08x, obtenido %08x\n", i, t.S[i], ref.S[i], got.S[i]);
            printf("  fpscr: inicial %08x, esperado %08x, obtenido %08x\n", t.fpscr, ref.fpscr, got.fpscr);
            printf("  (para desensamblar: printf '\\x%02x\\x%02x\\x%02x\\x%02x' > /tmp/i.bin; arm-linux-gnueabihf-objdump -D -b binary -m arm /tmp/i.bin)\n",
                   t.w & 0xFF, (t.w >> 8) & 0xFF, (t.w >> 16) & 0xFF, t.w >> 24);
        }
    }
    printf("[%s] VFP, resultados por clase (pruebas / diferencias):", label);
    for (int i = 0; i < V_N; i++) printf(" %s %u/%u", vname[i], count[i], fails[i]);
    printf("\n[%s] VFP: %s\n", label, total_fail ? "HAY DIFERENCIAS" : "TODO OK");
    return total_fail;
}

/* =====================================================================
 *  FUZZER DE SISTEMA: puntero de hilo, barreras y accesos exclusivos (secuencias de hasta 3 instrucciones)
 * ===================================================================== */
typedef struct { u32 w[4]; int n; u32 R[16], nzcv, excl, tls; u8 win[WIN_SZ]; int cls; } STrial;
typedef struct { u32 R[16], nzcv, excl; u8 win[WIN_SZ]; } SOut;
enum { S_TLS, S_BAR, S_EXCL, S_N };
static const char *sname[S_N] = { "tls", "barrera", "excl" };

static u32 rcond_mostly_al(void) { return rn_(4) ? AL : rcond(); }

static void gen_sys(STrial *t, int cls) {
    t->cls = cls; t->n = 1;
    for (int i = 0; i < 15; i++) t->R[i] = rnd();
    t->R[15] = 0; t->nzcv = rnd() & 15; t->excl = 0; t->tls = rnd();
    for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t->win + i, &v, 4); }
    if (cls == S_TLS) {
        t->w[0] = (rcond_mostly_al() << 28) | 0x0E1D0F70u | (rn_(15) << 12);
    } else if (cls == S_BAR) {
        static const u32 b[3] = { 0x0E070FBAu, 0x0E070F9Au, 0x0E070F95u };
        t->w[0] = (rcond_mostly_al() << 28) | b[rn_(3)] | (rn_(15) << 12);
    } else {
        for (;;) {
            u32 sz = rn_(4), rn = rn_(15), rt = sz == 1 ? rn_(7) * 2 : rn_(15), rd = rn_(15);
            if (rt == rn || (sz == 1 && rt + 1 == rn)) continue;
            if (rd == rn || rd == rt || (sz == 1 && rd == rt + 1)) continue;
            u32 szb = sz << 21, base = rbase() & ~7u;
            u32 ldw = (rcond_mostly_al() << 28) | 0x01900F9Fu | szb | (rn << 16) | (rt << 12);
            u32 stw = (rcond_mostly_al() << 28) | 0x01800F90u | szb | (rn << 16) | (rd << 12) | rt;
            u32 add = e_dp_imm(AL, OP_ADD, 0, rt, rt, rn_(256));
            t->R[rn] = base;
            switch (rn_(6)) {
            case 0: t->w[0] = ldw; t->n = 1; break;
            case 1: t->w[0] = stw; t->n = 1; break;
            case 2: t->w[0] = ldw; t->w[1] = stw; t->n = 2; break;
            case 3: if (sz == 1) continue; t->w[0] = ldw; t->w[1] = add; t->w[2] = stw; t->n = 3; break;
            case 4: t->w[0] = 0xF57FF01Fu; t->w[1] = stw; t->n = 2; break;
            default: t->w[0] = ldw; t->w[1] = 0xF57FF01Fu; t->w[2] = stw; t->n = 3; break;
            }
            u32 m = rn_(3);
            t->excl = m == 0 ? 0 : m == 1 ? base : (base ^ 0x40u);
            break;
        }
    }
}

static void run_ref_sys(const STrial *t, SOut *o) {
    Cpu s;
    memset(&s, 0, sizeof s);
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv; s.tls = t->tls; s.excl = t->excl;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref; host_mode = 0;
    for (int i = 0; i < t->n; i++) istep(&s, t->w[i], GPC + 4u * (u32)i);
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv; o->excl = s.excl;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
}

static void run_subject_sys(const STrial *t, SOut *o) {
    hn = 0;
    emit_prologue();
    for (int i = 0; i < t->n; i++) { cur_pc = GPC + 4u * (u32)i; translate_insn(t->w[i]); }
    emit_epilogue();
    install_code();
    for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, t->R[i]);
    w32(h_ctx - OFF_FLAGS, t->nzcv << 28);
    w32(h_ctx - OFF_TLS, t->tls);
    w32(h_ctx - OFF_EXCL, t->excl);
    memcpy(P(h_ram + WIN_LO), t->win, WIN_SZ);
    if (use_harness) harness_run();
#ifdef __arm__
    else native_call();
#endif
    for (u32 i = 0; i < 15; i++) o->R[i] = r32(h_ctx - OFF_GREG + 4 * i);
    o->R[15] = 0;
    o->nzcv = r32(h_ctx - OFF_FLAGS) >> 28;
    o->excl = r32(h_ctx - OFF_EXCL);
    memcpy(o->win, P(h_ram + WIN_LO), WIN_SZ);
}

static int fuzz_sys(const char *label, u32 trials, u32 seed, int maxfail) {
    rs_ = seed ? seed : 1;
    u32 count[S_N] = { 0 }, fails[S_N] = { 0 };
    int total_fail = 0;
    static STrial t;
    static SOut ref, got;
    for (u32 k = 0; k < trials && total_fail < maxfail; k++) {
        int cls = (int)rn_(S_N);
        gen_sys(&t, cls);
        run_ref_sys(&t, &ref);
        run_subject_sys(&t, &got);
        count[cls]++;
        int bad = 0;
        for (int i = 0; i < 15; i++) if (ref.R[i] != got.R[i]) bad = 1;
        if ((ref.nzcv & 15) != (got.nzcv & 15) || ref.excl != got.excl) bad = 1;
        if (memcmp(ref.win, got.win, WIN_SZ) != 0) bad = 1;
        if (bad) {
            fails[cls]++; total_fail++;
            printf("[%s] DIFERENCIA de sistema en prueba %u, clase %s, %d instruccion(es):", label, k, sname[cls], t.n);
            for (int i = 0; i < t.n; i++) printf(" 0x%08x", t.w[i]);
            printf("\n  monitor inicial 0x%08x, esperado 0x%08x, obtenido 0x%08x\n", t.excl, ref.excl, got.excl);
            describe_regs("inicial ", t.R, t.nzcv);
            describe_regs("esperado", ref.R, ref.nzcv);
            describe_regs("obtenido", got.R, got.nzcv);
            for (u32 i = 0; i < WIN_SZ; i++)
                if (ref.win[i] != got.win[i]) { printf("  memoria difiere en guest 0x%08x: esperado %02x, obtenido %02x\n", GRAM_T + WIN_LO + i, ref.win[i], got.win[i]); break; }
        }
    }
    printf("[%s] sistema, resultados por clase (pruebas / diferencias):", label);
    for (int i = 0; i < S_N; i++) printf(" %s %u/%u", sname[i], count[i], fails[i]);
    printf("\n[%s] sistema: %s\n", label, total_fail ? "HAY DIFERENCIAS" : "TODO OK");
    return total_fail;
}

/* =====================================================================
 *  PROGRAMAS COMPILADOS (ELF32 ARM): referencia contra traductor
 * ===================================================================== */
static u32 rdle32(const u8 *p) { return p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static u32 rdle16(const u8 *p) { return p[0] | ((u32)p[1] << 8); }
static void wrle32(u8 *p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }
static void wrle16(u8 *p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }

/* carga los segmentos PT_LOAD: codigo en la region de codigo guest, datos en la RAM guest */
static int load_elf(const char *path, u8 *ram_img, u32 *entry) {
    static u8 buf[2u * 1024 * 1024];
    FILE *f = fopen(path, "rb");
    if (!f) { printf("no puedo abrir %s\n", path); return 0; }
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (n < 52 || memcmp(buf, "\x7f" "ELF", 4) != 0 || buf[4] != 1 || buf[5] != 1) { printf("%s: no es un ELF32 little-endian\n", path); return 0; }
    if (rdle16(buf + 18) != 40 || rdle16(buf + 16) != 2) { printf("%s: no es un ejecutable ARM\n", path); return 0; }
    *entry = rdle32(buf + 24);
    u32 phoff = rdle32(buf + 28), phes = rdle16(buf + 42), phn = rdle16(buf + 44);
    for (u32 i = 0; i < phn; i++) {
        const u8 *ph = buf + phoff + i * phes;
        if (phoff + (i + 1) * phes > n) { printf("%s: cabeceras de programa truncadas\n", path); return 0; }
        u32 type = rdle32(ph), off = rdle32(ph + 4), va = rdle32(ph + 8), fsz = rdle32(ph + 16), msz = rdle32(ph + 20);
        if (type != 1 || msz == 0) continue;
        if (off + fsz > n) { printf("%s: segmento fuera del fichero\n", path); return 0; }
        if (va < GCODE_T && va + msz > GCODE_T && GCODE_T - va <= 0x2000) {      /* el enlazador mete las cabeceras del ELF en el primer segmento */
            u32 skip = GCODE_T - va;
            if (skip >= fsz) continue;
            off += skip; fsz -= skip; msz -= skip; va = GCODE_T;
        }
        if (va >= GCODE_T && va + msz <= GCODE_T + GCODE_SZ) {
            memcpy(gcode_mem + (va - GCODE_T), buf + off, fsz);
            memset(gcode_mem + (va - GCODE_T) + fsz, 0, msz - fsz);
            if (va - GCODE_T + msz > gcode_dirty) gcode_dirty = va - GCODE_T + msz;
        } else if (va >= GRAM_T && va + msz <= GRAM_T + g_ram_sz) {
            memcpy(ram_img + (va - GRAM_T), buf + off, fsz);
        } else { printf("%s: segmento en 0x%08x (tam. 0x%x) fuera de la memoria guest\n", path, va, msz); return 0; }
    }
    return 1;
}

/* escribe un ELF de ejemplo con el programa de fibonacci (sirve para probar el cargador) */
static int emit_fib_elf(const char *path) {
    build_fib();
    prog[0] = e_dp_imm(AL, OP_MOV, 0, 0, 6, 2);                   /* mov r6,#2 (iteraciones) */
    static u8 f[0x1000 + 0x400];
    u32 len = 4u * (u32)pn;
    memset(f, 0, sizeof f);
    memcpy(f, "\x7f" "ELF", 4); f[4] = 1; f[5] = 1; f[6] = 1;
    wrle16(f + 16, 2); wrle16(f + 18, 40); wrle32(f + 20, 1); wrle32(f + 24, GCODE_T); wrle32(f + 28, 52);
    wrle16(f + 40, 52); wrle16(f + 42, 32); wrle16(f + 44, 2);
    u8 *ph = f + 52;
    wrle32(ph, 1); wrle32(ph + 4, 0); wrle32(ph + 8, GCODE_T - 0x1000); wrle32(ph + 12, GCODE_T - 0x1000);
    wrle32(ph + 16, 0x1000 + len); wrle32(ph + 20, 0x1000 + len); wrle32(ph + 24, 5); wrle32(ph + 28, 0x1000);
    ph = f + 84;
    wrle32(ph, 1); wrle32(ph + 4, 0x1000 + len); wrle32(ph + 8, GRAM_T); wrle32(ph + 12, GRAM_T);
    wrle32(ph + 16, 0); wrle32(ph + 20, 0x1000); wrle32(ph + 24, 6); wrle32(ph + 28, 0x1000);
    memcpy(f + 0x1000, prog, len);
    FILE *o = fopen(path, "wb");
    if (!o) { perror(path); return 1; }
    fwrite(f, 1, 0x1000 + len, o);
    fclose(o);
    printf("escrito %s (%u palabras de codigo, entrada 0x%08x)\n", path, (u32)pn, GCODE_T);
    return 0;
}

static int run_elf_case(const char *label, const char *path, double target) {
    static u8 ram_img[GRAM_SZ], ref_ram[GRAM_SZ];
    u32 entry = 0;
    memset(ram_img, 0, sizeof ram_img);
    memcpy(gcode_mem, gcode_base, gcode_dirty);
    gcode_dirty = 0;
    if (!load_elf(path, ram_img, &entry)) return 1;
    sync_code(gcode_dirty);

    /* referencia */
    Cpu s;
    memset(&s, 0, sizeof s);
    s.R[13] = GRAM_T + g_ram_sz - 0x100u;
    s.tls = GRAM_T + 0x2000u;
    u32 init_sp = s.R[13];
    memcpy(gram, ram_img, g_ram_sz);
    xl = xl_ref; host_mode = 0;
    u32 pc = entry;
    u64 steps = 0;
    if_active = 1;
    if (setjmp(if_jmp)) {
        if_active = 0;
        printf("[%s] %s: la referencia no puede ejecutarlo: %s\n", label, path, if_msg);
        return 1;
    }
    while (!s.stop) {
        if (++steps > 800000000ull) ifail("el programa no termina", pc, 0);
        u32 w = mrd(pc, 4, pc);
        pc = istep(&s, w, pc);
    }
    if_active = 0;
    memcpy(ref_ram, gram, g_ram_sz);

    /* traductor */
    jit_reset();
    for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, i == 13 ? init_sp : 0);
    w32(h_ctx - OFF_FLAGS, 0);
    memcpy(P(h_ram), ram_img, g_ram_sz);
    for (u32 i = 0; i < 33; i++) w32(h_ctx - OFF_VFP + 4 * i, 0);
    w32(h_ctx - OFF_TLS, GRAM_T + 0x2000u);
    w32(h_ctx - OFF_EXCL, 0);
    jit_run(entry);
    u32 reason = r32(h_ctx - OFF_STOPR), arg = r32(h_ctx - OFF_STOPA), spc = r32(h_ctx - OFF_STOPPC);
    int bad = 0;
    if (reason != 1) {
        bad = 1;
        if (reason == 2) printf("[%s] %s: instruccion no soportada por el traductor 0x%08x en pc=0x%08x\n", label, path, arg, spc);
        else printf("[%s] %s: parada inesperada, motivo %u, argumento 0x%08x, pc=0x%08x\n", label, path, reason, arg, spc);
    } else {
        for (u32 i = 0; i < 15; i++) {
            u32 v = r32(h_ctx - OFF_GREG + 4 * i);
            if (v != s.R[i]) { printf("[%s] %s: r%u difiere (esperado 0x%08x, obtenido 0x%08x)\n", label, path, i, s.R[i], v); bad = 1; }
        }
        if ((r32(h_ctx - OFF_FLAGS) >> 28) != (s.nzcv & 15)) { printf("[%s] %s: flags difieren\n", label, path); bad = 1; }
        for (u32 i = 0; i < 32; i++) {
            u32 v = r32(h_ctx - OFF_VFP + 4 * i);
            if (v != s.S[i]) { printf("[%s] %s: s%u difiere (esperado 0x%08x, obtenido 0x%08x)\n", label, path, i, s.S[i], v); bad = 1; }
        }
        if ((r32(h_ctx - OFF_VFP + 0x80) >> 28) != (s.fpscr >> 28)) { printf("[%s] %s: flags de FPSCR difieren\n", label, path); bad = 1; }
        if (memcmp(ref_ram, P(h_ram), g_ram_sz) != 0) {
            for (u32 i = 0; i < g_ram_sz; i++)
                if (ref_ram[i] != P(h_ram)[i]) { printf("[%s] %s: la memoria difiere en guest 0x%08x (esperado %02x, obtenido %02x)\n", label, path, GRAM_T + i, ref_ram[i], P(h_ram)[i]); break; }
            bad = 1;
        }
    }
    if (bad) return 1;
    printf("[%s] %s: OK | instrucciones guest %llu, bloques traducidos %d, llamadas al ayudante %u, svc %u\n", label, path,
           (unsigned long long)steps, nblocks, nhelper, s.svc);
#ifdef __arm__
    if (!use_harness && steps >= 100000) {
        double best = 0;
        for (int rep = 0; rep < 5; rep++) {
            for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, i == 13 ? init_sp : 0);
            w32(h_ctx - OFF_FLAGS, 0);
            memcpy(P(h_ram), ram_img, g_ram_sz);
            struct timespec a, b;
            clock_gettime(CLOCK_MONOTONIC, &a);
            jit_run(entry);
            clock_gettime(CLOCK_MONOTONIC, &b);
            double dt = ((double)b.tv_sec + (double)b.tv_nsec * 1e-9) - ((double)a.tv_sec + (double)a.tv_nsec * 1e-9);
            double mips = (double)steps / dt / 1e6;
            if (mips > best) best = mips;
        }
        printf("[%s] %s: velocidad con los bloques ya traducidos: %.1f MIPS guest\n", label, path, best);
    }
#endif
    (void)target;
    return 0;
}

int main(int argc, char **argv) {
    u32 trials = 100000, ptrials = 20000, vtrials = 60000, strials = 60000, seed = 12345;
    int only = -1, native = 1, maxfail = 5, m_insn = 1, m_prog = 1, m_fib = 1, m_vfp = 1, m_sys = 1, nelf = 0;
    const char *elfs[32], *emit_path = NULL;
    double target = 1.0;
    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "--trials") && a + 1 < argc) trials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--ptrials") && a + 1 < argc) ptrials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--vtrials") && a + 1 < argc) vtrials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--strials") && a + 1 < argc) strials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--seed") && a + 1 < argc) seed = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--maxfail") && a + 1 < argc) maxfail = atoi(argv[++a]);
        else if (!strcmp(argv[a], "--no-native")) native = 0;
        else if (!strcmp(argv[a], "--elf") && a + 1 < argc && nelf < 32) elfs[nelf++] = argv[++a];
        else if (!strcmp(argv[a], "--emit-fib-elf") && a + 1 < argc) emit_path = argv[++a];
        else if (!strcmp(argv[a], "--mode") && a + 1 < argc) {
            ++a;
            m_insn = !strcmp(argv[a], "insn") || !strcmp(argv[a], "all");
            m_prog = !strcmp(argv[a], "prog") || !strcmp(argv[a], "all");
            m_fib = !strcmp(argv[a], "fib") || !strcmp(argv[a], "all");
            m_vfp = !strcmp(argv[a], "vfp") || !strcmp(argv[a], "all");
            m_sys = !strcmp(argv[a], "sys") || !strcmp(argv[a], "all");
        } else if (!strcmp(argv[a], "--only") && a + 1 < argc) {
            ++a;
            for (int i = 0; i < C_N; i++) if (!strcmp(argv[a], cname[i])) only = i;
            if (only < 0) { fprintf(stderr, "clase desconocida: %s\n", argv[a]); return 1; }
        } else if (argv[a][0] != '-') target = atof(argv[a]);
    }
    if (emit_path) return emit_fib_elf(emit_path);
    if (target < 0.1) target = 0.1;
    (void)native;
    init_cond();
    printf("arm11jit6: puntero de %d bits, compilador %s\n", (int)(sizeof(void *) * 8), __VERSION__);
    if (!enc_selftest()) return 1;
    printf("autotest de codificaciones conocidas: OK\n");
    { u32 x = 0x9E3779B9u; for (u32 i = 0; i < GCODE_SZ; i += 4) { x = x * 1664525u + 1013904223u; memcpy(gcode_mem + i, &x, 4); } }
    memcpy(gcode_base, gcode_mem, GCODE_SZ);
    if (nelf) { m_insn = m_prog = m_fib = m_vfp = m_sys = 0; g_ram_sz = GRAM_SZ; g_alarm = 120; }

    int bad = 0;
    for (int pass = 0; pass < 2; pass++) {
        const char *label = pass ? "nativo" : "arnes";
        if (pass == 0) use_harness = 1;
        else {
#ifdef __arm__
            if (!native) break;
            use_harness = 0;
#else
            printf("(en esta maquina solo se ejecuta el arnes; el codigo nativo requiere ARM)\n");
            break;
#endif
        }
        setup_machine();
        sync_code(GCODE_SZ);
#ifdef __arm__
        if (pass == 1) native_signals();
#endif
        if (m_insn) bad += fuzz(label, trials, seed, only, maxfail);
        if (m_vfp) bad += fuzz_vfp(label, vtrials, seed, maxfail);
        if (m_sys) bad += fuzz_sys(label, strials, seed, maxfail);
        if (m_prog || m_fib || nelf) jit_init();
        if (m_prog) bad += fuzz_prog(label, ptrials, seed, maxfail);
        if (m_fib) bad += bench_fib(label, target);
        for (int i = 0; i < nelf; i++) bad += run_elf_case(label, elfs[i], target);
    }
    return bad ? 1 : 0;
}
