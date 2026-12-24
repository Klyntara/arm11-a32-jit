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
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <pthread.h>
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
#define VRAM_BASE 0x1F000000u
#define VRAM_SZ   0x600000u
#define GRAM_MAX 0x01800000u             /* maximo de RAM guest (region principal + lineal + mapeable) */
#define LIN_BASE 0x14000000u             /* memoria lineal (FCRAM) */
#define CFG_BASE 0x1FF80000u             /* memoria de configuracion y pagina compartida del sistema */
#define CFG_SZ   0x2000u
#define MAP_BASE 0x10000000u             /* ventana para MapMemoryBlock (memoria compartida de servicios) */
#define GCODE_T  0x00100000u
#define GCODE_SZ 0x00100000u
#define GPC      (GCODE_T + 0x2000u)      /* pc guest de la instruccion probada */
#define WIN_LO   0x6000u
#define WIN_HI   0xC000u
#define WIN_SZ   (WIN_HI - WIN_LO)
static u32 g_lin_sz, g_map_sz, g_cfg_sz, g_vram_sz;   /* tamanos de la region lineal y de la ventana mapeable (0 fuera de los .3dsx) */
static u32 g_ram_sz = 0x10000;   /* tamano de RAM guest en uso (64 KB en los fuzzers, 1 MB para ELF) */

/* ---- contexto host (offsets respecto a r9) ---- */
#define OFF_GREG  0x100u   /* greg[n] en r9-0x100+4n */
#define OFF_TLS   0xACu    /* puntero de hilo guest (CP15 c13) en r9-0xAC */
#define OFF_GE    0xA4u    /* bits GE del guest en r9-0xA4, en APSR[19:16] tal como los da MRS */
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
typedef struct { u32 R[16]; u32 nzcv; u32 stop, svc; u32 S[32], fpscr, tls, excl, ge; } Cpu;
#define IS_UADD8(w) (((w) & 0x0FF00FF0u) == 0x06500F90u)
#define IS_SEL(w)   (((w) & 0x0FF00FF0u) == 0x06800FB0u)
#define IS_SAT(w)   (((w) & 0x0FA00030u) == 0x06A00010u)   /* SSAT y USAT */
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

/* FPSCR.FZ (bit 24): los denormales, de entrada y de resultado, son cero con su signo. FPSCR.DN (bit 25): todo NaN
 * resultante es el NaN por defecto. libctru/newlib activan ambos; la CPU real los aplica sola en el traductor. */
static inline float fz_s(const Cpu *s, float v) { return (s->fpscr & (1u << 24)) && fpclassify(v) == FP_SUBNORMAL ? copysignf(0.0f, v) : v; }
static inline double fz_d(const Cpu *s, double v) { return (s->fpscr & (1u << 24)) && fpclassify(v) == FP_SUBNORMAL ? copysign(0.0, v) : v; }
static inline void fres(Cpu *s, u32 i, float v) {
    if (v != v && (s->fpscr & (1u << 25))) { s->S[i] = 0x7FC00000u; return; }
    fset(s, i, fz_s(s, v));
}
static inline void dres(Cpu *s, u32 i, double v) {
    if (v != v && (s->fpscr & (1u << 25))) { s->S[2 * i] = 0; s->S[2 * i + 1] = 0x7FF80000u; return; }
    dset(s, i, fz_d(s, v));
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
            double a = fz_d(s, dget(s, vn)), b = fz_d(s, dget(s, vm)), d = fz_d(s, dget(s, vd)), res;
            volatile double t = fz_d(s, a * b);
            switch (pqr) {
            case 0: res = sb ? d - t : d + t; break;
            case 1: res = sb ? -d - t : -d + t; break;
            case 2: res = sb ? -t : t; break;
            case 3: res = sb ? a - b : a + b; break;
            default: res = a / b; break;
            }
            dres(s, vd, res);
        } else {
            float a = fz_s(s, fget(s, sn)), b = fz_s(s, fget(s, sm)), d = fz_s(s, fget(s, sd)), res;
            volatile float t = fz_s(s, a * b);
            switch (pqr) {
            case 0: res = sb ? d - t : d + t; break;
            case 1: res = sb ? -d - t : -d + t; break;
            case 2: res = sb ? -t : t; break;
            case 3: res = sb ? a - b : a + b; break;
            default: res = a / b; break;
            }
            fres(s, sd, res);
        }
        return;
    }
    if (!sb) ifail("VMOV inmediato (VFPv3) no soportado", pc, w);
    switch (vn) {
    case 0: case 1: {                                                         /* VMOV, VABS, VNEG, VSQRT */
        u32 op = (vn << 1) | Nb;
        if (sz) {
            if (Dd || Mb) ifail("registro D>15", pc, w);
            double m = dget(s, vm), res = op == 0 ? m : op == 1 ? fabs(m) : op == 2 ? -m : sqrt(fz_d(s, m));
            if (op == 3) dres(s, vd, res); else dset(s, vd, res);
        } else {
            float m = fget(s, sm), res = op == 0 ? m : op == 1 ? fabsf(m) : op == 2 ? -m : sqrtf(fz_s(s, m));
            if (op == 3) fres(s, sd, res); else fset(s, sd, res);
        }
        return;
    }
    case 4: case 5: {                                                         /* VCMP / VCMPE (registro o cero) */
        int zero = (vn == 5);
        double a, b;
        if (sz) {
            if (Dd || Mb) ifail("registro D>15", pc, w);
            a = fz_d(s, dget(s, vd)); b = zero ? 0.0 : fz_d(s, dget(s, vm));
        } else { a = fz_s(s, fget(s, sd)); b = zero ? 0.0 : fz_s(s, fget(s, sm)); }
        u32 f = (a == b) ? 6u : (a < b) ? 8u : (a > b) ? 2u : 3u;
        s->fpscr = (s->fpscr & 0x0FFFFFFFu) | (f << 28);
        return;
    }
    case 7: {                                                                 /* VCVT entre simple y doble */
        if (!Nb) ifail("VFP no soportado", pc, w);
        if (sz) { if (Mb) ifail("registro D>15", pc, w); fres(s, sd, (float)fz_d(s, dget(s, vm))); }       /* doble -> simple */
        else { if (Dd) ifail("registro D>15", pc, w); dres(s, vd, (double)fz_s(s, fget(s, sm))); }     /* simple -> doble */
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
        if (sz) { if (Mb) ifail("registro D>15", pc, w); x = fz_d(s, dget(s, vm)); }
        else x = (double)fz_s(s, fget(s, sm));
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
    if (!host_mode && (w & 0xFE000000u) == 0xFA000000u) {                     /* BLX inmediato: ARM -> Thumb */
        R[14] = pc + 4;
        return (pc + 8 + 4u * (u32)(((s32)(w << 8)) >> 8) + ((w >> 23) & 2u)) | 1u;
    }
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
        next = (!host_mode && (t & 1)) ? t : (t & ~1u);                       /* bit 0 a 1: salto a Thumb */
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
        R[(w >> 12) & 15] = (s->nzcv << 28) | (s->ge << 16);
    } else if ((w & 0x0FFFF000u) == 0x0328F000u) {                            /* MSR imm (solo host) */
        u32 rot = ((w >> 8) & 15) * 2, imm = w & 0xFF;
        s->nzcv = (rot ? ((imm >> rot) | (imm << (32 - rot))) : imm) >> 28;
    } else if ((w & 0x0FFFFFF0u) == 0x0124F000u) {                            /* MSR APSR_g (solo host) */
        s->ge = (R[w & 15] >> 16) & 15;
    } else if (IS_SAT(w)) {                                                   /* SSAT y USAT (el bit Q no se guarda) */
        u32 rd = (w >> 12) & 15, rm = w & 15, n = (w >> 16) & 31, sh = (w >> 7) & 31;
        if (rd == 15 || rm == 15) ifail("ssat/usat con pc", pc, w);
        int v = (w & 0x40) ? (int)R[rm] >> (sh ? sh : 31) : (int)(R[rm] << sh);
        long long lo, hi;
        if (w & 0x00400000u) { lo = 0; hi = (1LL << n) - 1; }
        else { lo = -(1LL << n); hi = (1LL << n) - 1; }
        R[rd] = (u32)(v < lo ? (int)lo : v > hi ? (int)hi : v);
    } else if (IS_UADD8(w) || IS_SEL(w)) {                                    /* UADD8 y SEL */
        u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15, v = 0, ge = 0;
        if (rn == 15 || rd == 15 || rm == 15) ifail("uadd8/sel con pc", pc, w);
        for (u32 b = 0; b < 4; b++) {
            u32 x = (R[rn] >> (8 * b)) & 255, y = (R[rm] >> (8 * b)) & 255;
            if (IS_UADD8(w)) { v |= ((x + y) & 255) << (8 * b); ge |= (u32)(x + y >= 256) << b; }
            else v |= (((s->ge >> b) & 1) ? x : y) << (8 * b);
        }
        if (IS_UADD8(w)) s->ge = ge;
        R[rd] = v;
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
        /* ARMv6 (SCTLR.U=1): LDR/STR/LDRH/STRH/LDRSH admiten direcciones sin alinear */
        if (L) {
            u32 v = mrd(addr, B ? 1 : 4, pc);
            if (wb) R[rn] = res;
            if (rd == 15) {
                if (!host_mode && !(v & 1) && (v & 3)) ifail("ldr pc desalineado", pc, v);
                next = (!host_mode && (v & 1)) ? v : (v & ~3u);
            } else R[rd] = v;
        } else {
            mwr(addr, R[rd], B ? 1 : 4, pc);
            if (wb) R[rn] = res;
        }
    } else if (top == 4) {                                                    /* LDM/STM */
        u32 P = (w >> 24) & 1, U = (w >> 23) & 1, S = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
        u32 rn = (w >> 16) & 15, list = w & 0xFFFF, n = (u32)__builtin_popcount(list);
        if (S || rn == 15 || !list) ifail("LDM/STM no soportado", pc, w);
        u32 base = R[rn];
        u32 start = U ? (P ? base + 4 : base) : (P ? base - 4 * n : base - 4 * n + 4), cnt = 0;
        for (u32 i = 0; i < 16; i++) {
            if (!(list & (1u << i))) continue;
            u32 a = start + 4 * cnt++;
            if (i == 15 && !L) mwr(a, pc + 8, 4, pc);
            else if (i == 15) {
                u32 v = mrd(a, 4, pc);
                next = host_mode ? (v & ~1u) : v;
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
 *  HITO 8: THUMB (ARMv6: instrucciones de 16 bits y la pareja BL/BLX)
 *
 *  Convenio: un pc con el bit 0 a 1 indica estado Thumb. tstep recibe la direccion SIN ese bit y devuelve el
 *  pc siguiente con su bit de estado (1 = Thumb, 0 = ARM). Esta referencia es un interprete directo,
 *  independiente de la conversion Thumb -> ARM que usa el traductor.
 * ===================================================================== */
static void t_nz(Cpu *s, u32 r) { s->nzcv = (s->nzcv & 3u) | ((r >> 31) << 3) | ((u32)(r == 0) << 2); }
static void t_logic(Cpu *s, u32 r, u32 c) { s->nzcv = ((r >> 31) << 3) | ((u32)(r == 0) << 2) | (c << 1) | (s->nzcv & 1u); }
static u32 t_addf(Cpu *s, u32 a, u32 b, u32 cin) {
    u64 r = (u64)a + b + cin;
    u32 v = (u32)r;
    s->nzcv = ((v >> 31) << 3) | ((u32)(v == 0) << 2) | ((u32)(r >> 32) << 1) | (((~(a ^ b) & (a ^ v)) >> 31) & 1u);
    return v;
}

static u32 tstep(Cpu *s, u32 pc) {
    u32 *R = s->R, h = mrd(pc, 2, pc), next = (pc + 2) | 1u;
    u32 rd = h & 7, rs = (h >> 3) & 7;
    switch (h >> 12) {
    case 0: case 1:
        if ((h >> 11) == 3) {                                                 /* ADD/SUB registro o inmediato de 3 bits */
            u32 b = ((h >> 10) & 1) ? ((h >> 6) & 7) : R[(h >> 6) & 7];
            R[rd] = ((h >> 9) & 1) ? t_addf(s, R[rs], ~b, 1) : t_addf(s, R[rs], b, 0);
        } else {                                                              /* LSL/LSR/ASR inmediato */
            u32 co, r = shift_imm(R[rs], (h >> 11) & 3, (h >> 6) & 31, (s->nzcv >> 1) & 1, &co);
            R[rd] = r; t_logic(s, r, co);
        }
        break;
    case 2: case 3: {                                                         /* MOV/CMP/ADD/SUB con inmediato de 8 bits */
        u32 r8 = (h >> 8) & 7, imm = h & 255;
        switch ((h >> 11) & 3) {
        case 0: R[r8] = imm; t_nz(s, imm); break;
        case 1: t_addf(s, R[r8], ~imm, 1); break;
        case 2: R[r8] = t_addf(s, R[r8], imm, 0); break;
        default: R[r8] = t_addf(s, R[r8], ~imm, 1); break;
        }
        break;
    }
    case 4:
        if ((h >> 11) == 9) {                                                 /* LDR rd,[pc,#imm] */
            R[(h >> 8) & 7] = mrd(((pc + 4) & ~3u) + (h & 255) * 4, 4, pc);
        } else if ((h >> 10) == 0x11) {                                       /* ADD/CMP/MOV con registros altos, BX/BLX */
            u32 rdx = (rd | ((h >> 4) & 8)), rsx = (h >> 3) & 15;
            u32 vs = rsx == 15 ? pc + 4 : R[rsx], vd = rdx == 15 ? pc + 4 : R[rdx];
            switch ((h >> 8) & 3) {
            case 0: if (rdx == 15) ifail("ADD pc no soportado", pc, h); R[rdx] = vd + vs; break;
            case 1: t_addf(s, vd, ~vs, 1); break;
            case 2: if (rdx == 15) next = (vs & ~1u) | 1u; else R[rdx] = vs; break;
            default:
                if (rsx == 15) ifail("BX pc no soportado", pc, h);
                if (h & 0x80) R[14] = (pc + 2) | 1u;
                if (!(vs & 1) && (vs & 2)) ifail("BX a direccion ARM no alineada", pc, vs);
                next = (vs & 1) ? vs : vs & ~3u;
                break;
            }
        } else {                                                              /* operaciones ALU */
            u32 a = R[rd], b = R[rs], cin = (s->nzcv >> 1) & 1, co, r;
            switch ((h >> 6) & 15) {
            case 0:  R[rd] = r = a & b; t_nz(s, r); break;
            case 1:  R[rd] = r = a ^ b; t_nz(s, r); break;
            case 2:  r = shift_reg(a, 0, b & 255, cin, &co); R[rd] = r; t_logic(s, r, co); break;
            case 3:  r = shift_reg(a, 1, b & 255, cin, &co); R[rd] = r; t_logic(s, r, co); break;
            case 4:  r = shift_reg(a, 2, b & 255, cin, &co); R[rd] = r; t_logic(s, r, co); break;
            case 5:  R[rd] = t_addf(s, a, b, cin); break;
            case 6:  R[rd] = t_addf(s, a, ~b, cin); break;
            case 7:  r = shift_reg(a, 3, b & 255, cin, &co); R[rd] = r; t_logic(s, r, co); break;
            case 8:  t_nz(s, a & b); break;
            case 9:  R[rd] = t_addf(s, 0, ~b, 1); break;
            case 10: t_addf(s, a, ~b, 1); break;
            case 11: t_addf(s, a, b, 0); break;
            case 12: R[rd] = r = a | b; t_nz(s, r); break;
            case 13: R[rd] = r = a * b; t_nz(s, r); break;
            case 14: R[rd] = r = a & ~b; t_nz(s, r); break;
            default: R[rd] = r = ~b; t_nz(s, r); break;
            }
        }
        break;
    case 5: {                                                                 /* LDR/STR con registro de offset */
        u32 addr = R[rs] + R[(h >> 6) & 7], op = (h >> 9) & 7;
        switch (op) {
        case 0: mwr(addr, R[rd], 4, pc); break;
        case 1: mwr(addr, R[rd] & 0xFFFF, 2, pc); break;
        case 2: mwr(addr, R[rd] & 0xFF, 1, pc); break;
        case 3: R[rd] = (u32)(s32)(s8)mrd(addr, 1, pc); break;
        case 4: R[rd] = mrd(addr, 4, pc); break;
        case 5: R[rd] = mrd(addr, 2, pc); break;
        case 6: R[rd] = mrd(addr, 1, pc); break;
        default: R[rd] = (u32)(s32)(s16)mrd(addr, 2, pc); break;
        }
        break;
    }
    case 6: case 7: {                                                         /* LDR/STR/LDRB/STRB con inmediato de 5 bits */
        u32 byte = (h >> 12) & 1, imm = (h >> 6) & 31, addr = R[rs] + (byte ? imm : imm * 4);
        if ((h >> 11) & 1) R[rd] = mrd(addr, byte ? 1 : 4, pc);
        else mwr(addr, byte ? (R[rd] & 0xFF) : R[rd], byte ? 1 : 4, pc);
        break;
    }
    case 8: {                                                                 /* LDRH/STRH con inmediato */
        u32 addr = R[rs] + ((h >> 6) & 31) * 2;
        if ((h >> 11) & 1) R[rd] = mrd(addr, 2, pc);
        else mwr(addr, R[rd] & 0xFFFF, 2, pc);
        break;
    }
    case 9: {                                                                 /* LDR/STR relativo a sp */
        u32 r8 = (h >> 8) & 7, addr = R[13] + (h & 255) * 4;
        if ((h >> 11) & 1) R[r8] = mrd(addr, 4, pc);
        else mwr(addr, R[r8], 4, pc);
        break;
    }
    case 10: {                                                                /* ADD rd,pc/sp,#imm */
        u32 r8 = (h >> 8) & 7, imm = (h & 255) * 4;
        R[r8] = ((h >> 11) & 1) ? R[13] + imm : ((pc + 4) & ~3u) + imm;
        break;
    }
    case 11:
        if ((h & 0xFF00) == 0xB000) {                                         /* ADD/SUB sp,#imm7 */
            u32 imm = (h & 0x7F) * 4;
            R[13] = (h & 0x80) ? R[13] - imm : R[13] + imm;
        } else if ((h & 0xF600) == 0xB400) {                                  /* PUSH/POP */
            u32 list = h & 255, extra = (h >> 8) & 1, n = (u32)__builtin_popcount(list) + extra, sp = R[13], a;
            if (!n) ifail("PUSH/POP vacio", pc, h);
            if (!((h >> 11) & 1)) {
                a = sp - 4 * n;
                for (u32 i = 0; i < 8; i++) if (list & (1u << i)) { mwr(a, R[i], 4, pc); a += 4; }
                if (extra) mwr(a, R[14], 4, pc);
                R[13] = sp - 4 * n;
            } else {
                a = sp;
                for (u32 i = 0; i < 8; i++) if (list & (1u << i)) { R[i] = mrd(a, 4, pc); a += 4; }
                if (extra) {
                    u32 v = mrd(a, 4, pc);
                    if (!(v & 1) && (v & 2)) ifail("POP a direccion ARM no alineada", pc, v);
                    next = (v & 1) ? v : v & ~3u;
                }
                R[13] = sp + 4 * n;
            }
        } else if ((h & 0xFF00) == 0xB200) {                                  /* SXTH/SXTB/UXTH/UXTB */
            u32 x = R[rs];
            switch ((h >> 6) & 3) {
            case 0: R[rd] = (u32)(s32)(s16)x; break;
            case 1: R[rd] = (u32)(s32)(s8)x; break;
            case 2: R[rd] = x & 0xFFFF; break;
            default: R[rd] = x & 0xFF; break;
            }
        } else if ((h & 0xFF00) == 0xBA00 && ((h >> 6) & 3) != 2) {           /* REV/REV16/REVSH */
            u32 x = R[rs];
            switch ((h >> 6) & 3) {
            case 0: R[rd] = __builtin_bswap32(x); break;
            case 1: R[rd] = ((x & 0x00FF00FFu) << 8) | ((x >> 8) & 0x00FF00FFu); break;
            default: R[rd] = (u32)(s32)(s16)(u16)(((x & 0xFFu) << 8) | ((x >> 8) & 0xFFu)); break;
            }
        } else ifail("Thumb no soportado", pc, h);
        break;
    case 12: {                                                                /* LDMIA/STMIA con escritura de vuelta */
        u32 rb = (h >> 8) & 7, list = h & 255, n = (u32)__builtin_popcount(list), base = R[rb], a = base, load = (h >> 11) & 1;
        if (!n) ifail("LDM/STM vacio", pc, h);
        if (!load && (list >> rb & 1)) ifail("STMIA con la base en la lista", pc, h);
        for (u32 i = 0; i < 8; i++) {
            if (!(list & (1u << i))) continue;
            if (load) R[i] = mrd(a, 4, pc); else mwr(a, R[i], 4, pc);
            a += 4;
        }
        if (!(load && (list >> rb & 1))) R[rb] = base + 4 * n;
        break;
    }
    case 13: {                                                                /* Bcond / SWI */
        u32 cond = (h >> 8) & 15;
        if (cond == 15) { s->stop = 1; s->svc = h & 255; break; }
        if (cond == 14) ifail("UDF no soportada", pc, h);
        if ((cmask[cond] >> s->nzcv) & 1) next = (pc + 4 + (u32)((s32)(s8)(h & 255) * 2)) | 1u;
        break;
    }
    case 14:
        if (h & 0x0800) ifail("BLX sin prefijo", pc, h);
        next = (pc + 4 + (u32)(((s32)((h & 0x7FF) << 21)) >> 20)) | 1u;      /* B incondicional */
        break;
    default: {                                                                /* 1111: pareja BL / BLX */
        u32 h2 = mrd(pc + 2, 2, pc), hi = h & 0x7FF, lo = h2 & 0x7FF;
        if ((h >> 11) != 0x1E || ((h2 >> 11) != 0x1F && (h2 >> 11) != 0x1D)) ifail("Thumb no soportado", pc, h);
        u32 target = pc + 4 + (u32)(((s32)(((hi << 11) | lo) << 10) >> 10) * 2);
        R[14] = (pc + 4) | 1u;
        if ((h2 >> 11) == 0x1F) next = target | 1u;
        else { if (h2 & 1) ifail("BLX con bit 0 a 1", pc, h2); next = target & ~3u; }
        break;
    }
    }
    return next;
}

/* un paso de la referencia: ARM o Thumb segun el bit 0 del pc */
static u32 rstep(Cpu *s, u32 pc) {
    if (pc & 1) return tstep(s, pc & ~1u);
    return istep(s, mrd(pc, 4, pc), pc);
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

/* UADD8 y SEL se ejecutan tal cual en el host. Los bits GE se guardan en el contexto entre una y otra, porque el
 * codigo C del emulador puede cambiar los del host. r10 es de uso libre aqui. */
static void tr_media(u32 w, u32 c) {
    u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15;
    if (rn == 15 || rd == 15 || rm == 15) tfail("uadd8/sel con pc", w);
    cond_begin(0, c);
    int hrn = rsrc(rn, 0), hrm = rsrc(rm, 0);
    if (IS_SEL(w)) {
        int t = t_alloc();
        E(e_lsi(cc, 1, 0, 1, 0, 9, (u32)t, OFF_GE));
        E((cc << 28) | 0x0124F000u | (u32)t);                                 /* msr APSR_g,t */
        t_free(t);
    }
    int hrd = rdst(rd);
    E((cc << 28) | (w & 0x0FF00FF0u) | ((u32)hrn << 16) | ((u32)hrd << 12) | (u32)hrm);
    if (IS_UADD8(w)) {
        int t = t_alloc();
        E(e_mrs(cc, (u32)t));
        E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)t, OFF_GE));
        t_free(t);
    }
    commit();
    cond_end();
}

/* SSAT y USAT se ejecutan tal cual en el host con los registros sustituidos */
static void tr_sat(u32 w, u32 c) {
    u32 rd = (w >> 12) & 15, rm = w & 15;
    if (rd == 15 || rm == 15) tfail("ssat/usat con pc", w);
    cond_begin(0, c);
    int hrm = rsrc(rm, 0), hrd = rdst(rd);
    E((cc << 28) | (w & 0x0FFF0FF0u) | ((u32)hrd << 12) | (u32)hrm);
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
                if (!(v & 1) && (v & 3)) tfail("ldr pc con destino no alineado", w);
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
    int stpc = haspc && !L;
    if (S || rn == 15 || !list) tfail("LDM/STM no soportado", w);
    haspc = haspc && L;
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
    if (!(list & ~0x80FFu) && !stpc) {
        E(e_ldm(cc, L, (u32)pg, (list & 0xFFu) | (haspc ? (1u << 10) : 0)));   /* una sola ldm/stm */
    } else {
        u32 k = 0;
        for (u32 i = 0; i < 16; i++) {
            if (!(list & (1u << i))) continue;
            if (i == 15 && stpc) { int v = t_alloc(); econst(v, cur_pc + 8); E(e_lsi(cc, 0, 0, 1, 1, (u32)pg, (u32)v, 4 * k)); t_free(v); }
            else if (i == 15) E(e_lsi(cc, 1, 0, 1, 1, (u32)pg, 10, 4 * k));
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
    else if (IS_UADD8(w) || IS_SEL(w)) tr_media(w, c);
    else if (IS_SAT(w)) tr_sat(w, c);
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
#define HMEM_SIZE  0x2000000u
#define CODE_BYTES 0x100000u
#define CODE_OFF   0x001000u
#define BLOCK_OFF  0x110000u
#define RAM_OFF    0x800000u
#define GCODE_COPY_OFF 0x620000u
#define HSTACK_TOP 0x7FFFF0u
#define HMAGIC     0xFFFF0000u

static int use_harness = 1;
static u8 *hmem;
static u32 h_code, h_ctx, h_ram, h_gcode;
static void *nat_code, *nat_blk, *nat_ram;
static u8 gram[GRAM_MAX];
#define RAM_TOT (g_ram_sz + g_lin_sz + g_map_sz + g_cfg_sz + g_vram_sz)
/* desplazamiento dentro del bloque de RAM host de una direccion guest, o ~0u si no esta mapeada */
static u32 ram_off(u32 a, u32 size) {
    if (a >= GRAM_T && size <= g_ram_sz && a - GRAM_T <= g_ram_sz - size) return a - GRAM_T;
    if (g_lin_sz && a >= LIN_BASE && size <= g_lin_sz && a - LIN_BASE <= g_lin_sz - size) return g_ram_sz + (a - LIN_BASE);
    if (g_map_sz && a >= MAP_BASE && size <= g_map_sz && a - MAP_BASE <= g_map_sz - size) return g_ram_sz + g_lin_sz + (a - MAP_BASE);
    if (g_cfg_sz && a >= CFG_BASE && size <= g_cfg_sz && a - CFG_BASE <= g_cfg_sz - size) return g_ram_sz + g_lin_sz + g_map_sz + (a - CFG_BASE);
    if (g_vram_sz && a >= VRAM_BASE && size <= g_vram_sz && a - VRAM_BASE <= g_vram_sz - size) return g_ram_sz + g_lin_sz + g_map_sz + g_cfg_sz + (a - VRAM_BASE);
    return ~0u;
}

static u8 *P(u32 a) { return use_harness ? hmem + a : (u8 *)(uintptr_t)a; }
static void w32(u32 a, u32 v) { memcpy(P(a), &v, 4); }
static u32 r32(u32 a) { u32 v; memcpy(&v, P(a), 4); return v; }
static void die(const char *m) { perror(m); exit(3); }

static u32 g_cw_lo, g_cw_hi;     /* rango de la region de codigo donde el guest puede escribir (datos de un .3dsx) */
static u8 *xl_ref(u32 a, u32 size, int wr) {
    { u32 o = ram_off(a, size); if (o != ~0u) return gram + o; }
    if (a >= GCODE_T && a - GCODE_T + size <= GCODE_SZ && (!wr || (a >= g_cw_lo && a + size <= g_cw_hi))) return gcode_mem + (a - GCODE_T);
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
        nat_ram = mmap(NULL, GRAM_MAX, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_code = mmap(NULL, CODE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nat_blk == MAP_FAILED || nat_ram == MAP_FAILED || nat_code == MAP_FAILED) die("mmap");
        h_ctx = (u32)(uintptr_t)nat_blk + BLK_PRE;
        h_ram = (u32)(uintptr_t)nat_ram;
        h_code = (u32)(uintptr_t)nat_code;
        h_gcode = (u32)(uintptr_t)gcode_mem;
    }
    for (u32 p = 0; p < (g_ram_sz >> 12); p++)                 /* tabla de paginas: RAM */
        w32(h_ctx + ((GRAM_T >> 12) + p) * 4, h_ram - GRAM_T);
    for (u32 p = 0; p < (g_lin_sz >> 12); p++)                 /* memoria lineal */
        w32(h_ctx + ((LIN_BASE >> 12) + p) * 4, h_ram + g_ram_sz - LIN_BASE);
    for (u32 p = 0; p < (g_map_sz >> 12); p++)                 /* ventana mapeable */
        w32(h_ctx + ((MAP_BASE >> 12) + p) * 4, h_ram + g_ram_sz + g_lin_sz - MAP_BASE);
    for (u32 p = 0; p < (g_cfg_sz >> 12); p++)
        w32(h_ctx + ((CFG_BASE >> 12) + p) * 4, h_ram + g_ram_sz + g_lin_sz + g_map_sz - CFG_BASE);
    for (u32 p = 0; p < (g_vram_sz >> 12); p++)                /* VRAM */
        w32(h_ctx + ((VRAM_BASE >> 12) + p) * 4, h_ram + g_ram_sz + g_lin_sz + g_map_sz + g_cfg_sz - VRAM_BASE);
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
            if (!L && !rn_(4)) list |= 0x8000u;                               /* STM guardando el pc (lo usa _init de libctru) */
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
        if (c == 15 && w != 0xF57FF01Fu && (w & 0xFE000000u) != 0xFA000000u) tfail("cond=0xF no soportada", w);
        if ((w & 0xFE000000u) == 0xFA000000u) {                                /* BLX inmediato: ARM -> Thumb */
            int t = t_alloc();
            cond_begin(0, AL);
            econst(t, pc + 4);
            E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)t, slot(14)));
            t_free(t);
            emit_exit(cc, (pc + 8 + 4u * (u32)(((s32)(w << 8)) >> 8) + ((w >> 23) & 2u)) | 1u);
            cond_end();
            g_term = 1;
        } else if (top == 5) tr_b(w, c, pc);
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


/* ---- Thumb: cada instruccion se convierte a la palabra ARM equivalente y pasa por el traductor ARM ---- */
static u32 sx(u32 v, int bits) { return (u32)((s32)(v << (32 - bits)) >> (32 - bits)); }

/* devuelve 1 si el bloque debe terminar; *len = 2 o 4 bytes consumidos */
static int translate_thumb_one(u32 h, u32 h2, u32 pc, u32 *len) {
    volatile int hn0 = hn;
    *len = 2; cur_pc = pc - 4; cur_w = h; g_term = 0; skip_at = -1; t_reset();
    if (setjmp(tf_jmp) == 0) {
        tf_active = 1;
        u32 rd = h & 7, rs = (h >> 3) & 7, r8 = (h >> 8) & 7, w = 0;
        switch (h >> 12) {
        case 0: case 1:
            if ((h >> 11) == 3) {
                u32 op = ((h >> 9) & 1) ? OP_SUB : OP_ADD, n = (h >> 6) & 7;
                w = ((h >> 10) & 1) ? e_dp_imm(AL, op, 1, rs, rd, n) : e_dp_reg(AL, op, 1, rs, rd, 0, LSL, n);
            } else w = e_dp_reg(AL, OP_MOV, 1, 0, rd, (h >> 6) & 31, (h >> 11) & 3, rs);
            translate_insn(w);
            break;
        case 2: case 3: {
            u32 imm = h & 255;
            switch ((h >> 11) & 3) {
            case 0: w = e_dp_imm(AL, OP_MOV, 1, 0, r8, imm); break;
            case 1: w = e_dp_imm(AL, OP_CMP, 1, r8, 0, imm); break;
            case 2: w = e_dp_imm(AL, OP_ADD, 1, r8, r8, imm); break;
            default: w = e_dp_imm(AL, OP_SUB, 1, r8, r8, imm); break;
            }
            translate_insn(w);
            break;
        }
        case 4:
            if ((h >> 11) == 9) {                                             /* ldr rd,[pc,#imm]: constante leida del codigo guest */
                u32 addr = ((pc + 4) & ~3u) + (h & 255) * 4, v;
                if (addr < GCODE_T || addr + 4 > GCODE_T + GCODE_SZ) tfail("carga literal fuera del codigo", h);
                memcpy(&v, gcode_mem + (addr - GCODE_T), 4);
                cond_begin(0, AL); econst(rdst(r8), v); commit(); cond_end();
            } else if ((h >> 10) == 0x11) {
                u32 rdx = rd | ((h >> 4) & 8), rsx = (h >> 3) & 15, op = (h >> 8) & 3;
                if (op == 3 || (op == 2 && rdx == 15)) {                      /* BX / BLX / mov pc,rm */
                    int t = t_alloc();
                    if (t != 10) tfail("r10 ocupado", h);
                    cond_begin(0, AL);
                    int hh = rsrc(rsx, 0);
                    if (op == 2) E(e_dp_imm(cc, OP_ORR, 0, (u32)hh, 10, 1));
                    else E(e_dp_reg(cc, OP_MOV, 0, 0, 10, 0, LSL, (u32)hh));
                    if (op == 3 && (h & 0x80)) {
                        int t2 = t_alloc();
                        econst(t2, (pc + 2) | 1u);
                        E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)t2, slot(14)));
                        t_free(t2);
                    }
                    emit_dispatch();
                    cond_end();
                    g_term = 1;
                } else {
                    if (rdx == 15) tfail("ADD pc no soportado", h);
                    if (op == 0) w = e_dp_reg(AL, OP_ADD, 0, rdx, rdx, 0, LSL, rsx);
                    else if (op == 1) w = e_dp_reg(AL, OP_CMP, 1, rdx, 0, 0, LSL, rsx);
                    else w = e_dp_reg(AL, OP_MOV, 0, 0, rdx, 0, LSL, rsx);
                    translate_insn(w);
                }
            } else {
                static const u32 alu[16] = { OP_AND, OP_EOR, OP_MOV, OP_MOV, OP_MOV, OP_ADC, OP_SBC, OP_MOV,
                                             OP_TST, OP_RSB, OP_CMP, OP_CMN, OP_ORR, 0, OP_BIC, OP_MVN };
                u32 op = (h >> 6) & 15;
                if (op == 2 || op == 3 || op == 4 || op == 7) w = (AL << 28) | (OP_MOV << 21) | (1u << 20) | (rd << 12) | (rs << 8) | ((op == 2 ? 0u : op == 3 ? 1u : op == 4 ? 2u : 3u) << 5) | 0x10u | rd;
                else if (op == 13) w = (AL << 28) | (1u << 20) | (rd << 16) | (rd << 8) | 0x90u | rs;          /* muls rd,rs,rd */
                else if (op == 9) w = e_dp_imm(AL, OP_RSB, 1, rs, rd, 0);
                else if (op == 8 || op == 10 || op == 11) w = e_dp_reg(AL, alu[op], 1, rd, 0, 0, LSL, rs);
                else if (op == 15) w = e_dp_reg(AL, OP_MVN, 1, 0, rd, 0, LSL, rs);
                else w = e_dp_reg(AL, alu[op], 1, rd, rd, 0, LSL, rs);
                translate_insn(w);
            }
            break;
        case 5: {
            u32 ro = (h >> 6) & 7;
            switch ((h >> 9) & 7) {
            case 0: w = e_lsr(AL, 0, 0, rs, rd, ro, 0); break;
            case 1: w = e_mode3(AL, 0, 1, rd, rs, ro); break;
            case 2: w = e_lsr(AL, 0, 1, rs, rd, ro, 0); break;
            case 3: w = e_mode3(AL, 1, 2, rd, rs, ro); break;
            case 4: w = e_lsr(AL, 1, 0, rs, rd, ro, 0); break;
            case 5: w = e_mode3(AL, 1, 1, rd, rs, ro); break;
            case 6: w = e_lsr(AL, 1, 1, rs, rd, ro, 0); break;
            default: w = e_mode3(AL, 1, 3, rd, rs, ro); break;
            }
            translate_insn(w);
            break;
        }
        case 6: case 7: {
            u32 byte = (h >> 12) & 1, imm = (h >> 6) & 31;
            translate_insn(e_lsi(AL, (h >> 11) & 1, byte, 1, 1, rs, rd, byte ? imm : imm * 4));
            break;
        }
        case 8: {
            u32 off = ((h >> 6) & 31) * 2;
            translate_insn((AL << 28) | (1u << 24) | (1u << 23) | (1u << 22) | (((h >> 11) & 1) << 20) | (rs << 16) | (rd << 12) |
                           ((off >> 4) << 8) | 0x90u | (1u << 5) | (off & 15));
            break;
        }
        case 9:
            translate_insn(e_lsi(AL, (h >> 11) & 1, 0, 1, 1, 13, r8, (h & 255) * 4));
            break;
        case 10:
            if ((h >> 11) & 1) translate_insn(e_dp_imm_rot(AL, OP_ADD, 0, 13, r8, 15, h & 255));
            else {
                u32 v = ((pc + 4) & ~3u) + (h & 255) * 4;
                cond_begin(0, AL); econst(rdst(r8), v); commit(); cond_end();
            }
            break;
        case 11:
            if ((h & 0xFF00) == 0xB000) translate_insn(e_dp_imm_rot(AL, (h & 0x80) ? OP_SUB : OP_ADD, 0, 13, 13, 15, h & 0x7F));
            else if ((h & 0xF600) == 0xB400) {
                u32 list = h & 255, extra = (h >> 8) & 1;
                if (!list && !extra) tfail("PUSH/POP vacio", h);
                translate_insn(((h >> 11) & 1) ? (0xE8BD0000u | list | (extra << 15)) : (0xE92D0000u | list | (extra << 14)));
            } else if ((h & 0xFF00) == 0xB200) {
                static const u32 ext[4] = { 0x06BF0070u, 0x06AF0070u, 0x06FF0070u, 0x06EF0070u };
                translate_insn((AL << 28) | ext[(h >> 6) & 3] | (rd << 12) | rs);
            } else if ((h & 0xFF00) == 0xBA00 && ((h >> 6) & 3) != 2) {
                static const u32 rev[4] = { 0x06BF0F30u, 0x06BF0FB0u, 0, 0x06FF0FB0u };
                translate_insn((AL << 28) | rev[(h >> 6) & 3] | (rd << 12) | rs);
            } else tfail("Thumb no soportado", h);
            break;
        case 12: {
            u32 load = (h >> 11) & 1, list = h & 255, wb = !(load && ((list >> r8) & 1));
            if (!list) tfail("LDM/STM vacio", h);
            translate_insn(e_ldm(AL, load, r8, list) | (wb << 21));
            break;
        }
        case 13: {
            u32 cond = (h >> 8) & 15;
            if (cond == 15) { emit_stop(AL, 1, h & 255, pc | 1u); g_term = 1; break; }
            if (cond == 14) tfail("UDF no soportada", h);
            cond_begin(0, cond);
            emit_exit(cc, (pc + 4 + sx(h & 255, 8) * 2) | 1u);
            cond_end();
            break;
        }
        case 14:
            if (h & 0x0800) tfail("BLX sin prefijo", h);
            cond_begin(0, AL);
            emit_exit(cc, (pc + 4 + sx(h & 0x7FF, 11) * 2) | 1u);
            cond_end();
            g_term = 1;
            break;
        default: {
            if ((h >> 11) != 0x1E || ((h2 >> 11) != 0x1F && (h2 >> 11) != 0x1D)) tfail("Thumb no soportado", h);
            u32 target = pc + 4 + sx(((h & 0x7FF) << 11) | (h2 & 0x7FF), 22) * 2;
            if ((h2 >> 11) == 0x1D) { if (h2 & 1) tfail("BLX con bit 0 a 1", h2); target &= ~3u; } else target |= 1u;
            *len = 4;
            cond_begin(0, AL);
            int t = t_alloc();
            econst(t, (pc + 4) | 1u);
            E(e_lsi(cc, 0, 0, 1, 0, 9, (u32)t, slot(14)));
            t_free(t);
            emit_exit(cc, target);
            cond_end();
            g_term = 1;
            break;
        }
        }
        tf_active = 0;
    } else {
        tf_active = 0; hn = hn0; skip_at = -1; t_reset(); cc = AL;
        emit_stop(AL, 2, h, pc | 1u);
        g_term = 1;
    }
    return g_term;
}

static int translate_block(u32 start_pc) {
    u32 base = h_code + cbuf_off;
    cur_base = base; blk_start_pc = start_pc; hn = 0; nstubs = 0;
    u32 thumb = start_pc & 1, pc = start_pc & ~1u;
    int n = 0, ends = 0;
    while (!ends && n < 96) {
        if (pc < GCODE_T || pc + (thumb ? 2u : 4u) > GCODE_T + GCODE_SZ || (!thumb && (pc & 3))) {
            cur_pc = pc; t_reset(); cc = AL; skip_at = -1;
            emit_stop(AL, 3, pc | thumb, pc | thumb);
            ends = 1;
            break;
        }
        if (thumb) {
            u16 h1, h2 = 0;
            u32 len;
            memcpy(&h1, gcode_mem + (pc - GCODE_T), 2);
            if (pc + 4 <= GCODE_T + GCODE_SZ) memcpy(&h2, gcode_mem + (pc - GCODE_T) + 2, 2);
            ends = translate_thumb_one(h1, h2, pc, &len);
            pc += len; n++;
        } else {
            u32 w;
            memcpy(&w, gcode_mem + (pc - GCODE_T), 4);
            ends = translate_one(w, pc);
            pc += 4; n++;
        }
    }
    if (!ends) { cc = AL; emit_exit(AL, pc | thumb); }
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
static u32 g_entry_pc = GCODE_T;                 /* pc inicial de los programas (bit 0 a 1: Thumb) */
static void run_ref_prog(const Trial *t, Out *o, u32 *svc, u64 *steps_out) {
    Cpu s;
    memset(&s, 0, sizeof s);
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref;
    host_mode = 0;
    u32 pc = g_entry_pc;
    u64 steps = 0;
    while (!s.stop) {
        if (++steps > 20000000) ifail("el programa de referencia no termina", pc, 0);
        pc = rstep(&s, pc);
    }
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
    *svc = s.svc; *steps_out = steps;
}
static void run_subject_prog(const Trial *t, Out *o, u32 *reason, u32 *arg) {
    jit_reset();
    load_state(t);
    jit_run(g_entry_pc);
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
    else if ((w & 0x0FFF0FF0u) == 0x016F0F10u || IS_UADD8(w) || IS_SEL(w) || IS_SAT(w)) m = 1u << ((w >> 12) & 15);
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
typedef struct { u32 w[4]; int n; u32 R[16], nzcv, excl, tls, ge; u8 win[WIN_SZ]; int cls; } STrial;
typedef struct { u32 R[16], nzcv, excl, ge; u8 win[WIN_SZ]; } SOut;
enum { S_TLS, S_BAR, S_EXCL, S_MEDIA, S_SAT, S_N };
static const char *sname[S_N] = { "tls", "barrera", "excl", "uadd8/sel", "ssat/usat" };

static u32 rcond_mostly_al(void) { return rn_(4) ? AL : rcond(); }

static void gen_sys(STrial *t, int cls) {
    t->cls = cls; t->n = 1;
    for (int i = 0; i < 15; i++) t->R[i] = rnd();
    t->R[15] = 0; t->nzcv = rnd() & 15; t->excl = 0; t->tls = rnd(); t->ge = rnd() & 15;
    for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t->win + i, &v, 4); }
    if (cls == S_TLS) {
        t->w[0] = (rcond_mostly_al() << 28) | 0x0E1D0F70u | (rn_(15) << 12);
    } else if (cls == S_BAR) {
        static const u32 b[3] = { 0x0E070FBAu, 0x0E070F9Au, 0x0E070F95u };
        t->w[0] = (rcond_mostly_al() << 28) | b[rn_(3)] | (rn_(15) << 12);
    } else if (cls == S_SAT) {
        t->w[0] = (rcond_mostly_al() << 28) | (rn_(2) ? 0x06A00010u : 0x06E00010u) | (rn_(32) << 16) | (rn_(15) << 12) | (rn_(32) << 7) | (rn_(2) << 6) | rn_(15);
        if (rn_(2)) t->R[t->w[0] & 15] = rn_(2) ? rn_(600) : 0u - rn_(600);
    } else if (cls == S_MEDIA) {
        t->n = 1 + (int)rn_(3);
        for (int i = 0; i < t->n; i++)
            t->w[i] = (rcond_mostly_al() << 28) | (rn_(2) ? 0x06500F90u : 0x06800FB0u) | (rn_(15) << 16) | (rn_(15) << 12) | rn_(15);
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
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv; s.tls = t->tls; s.excl = t->excl; s.ge = t->ge;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref; host_mode = 0;
    for (int i = 0; i < t->n; i++) istep(&s, t->w[i], GPC + 4u * (u32)i);
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv; o->excl = s.excl; o->ge = s.ge;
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
    w32(h_ctx - OFF_GE, t->ge << 16);
    memcpy(P(h_ram + WIN_LO), t->win, WIN_SZ);
    if (use_harness) harness_run();
#ifdef __arm__
    else native_call();
#endif
    for (u32 i = 0; i < 15; i++) o->R[i] = r32(h_ctx - OFF_GREG + 4 * i);
    o->R[15] = 0;
    o->nzcv = r32(h_ctx - OFF_FLAGS) >> 28;
    o->excl = r32(h_ctx - OFF_EXCL);
    o->ge = (r32(h_ctx - OFF_GE) >> 16) & 15;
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
        if ((ref.nzcv & 15) != (got.nzcv & 15) || ref.excl != got.excl || ref.ge != got.ge) bad = 1;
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
        pc = rstep(&s, pc);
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
    w32(h_ctx - OFF_GE, 0);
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

/* =====================================================================
 *  HITO 7: MINI-KERNEL (HLE) Y CARGADOR .3DSX
 *
 *  El guest ejecuta en el traductor hasta un `svc`; el traductor sale a C, el mini-kernel atiende la
 *  llamada (hilos, sincronizacion, memoria, tiempo, salida de depuracion) y se reanuda el guest.
 *  El MISMO kernel corre contra el interprete de referencia y contra el traductor, de modo que el
 *  resultado se compara igual que en los hitos anteriores (registros, memoria, salida).
 *  Planificacion cooperativa con prioridades (numero menor = prioridad mayor, como en la 3DS) y tiempo
 *  virtual determinista: no usa el reloj del host.
 * ===================================================================== */
#define TICKS_PER_SEC   268111856.0
#define SVC_TICKS       400u               /* coste virtual de cada llamada al sistema */
#define K_MAXOBJ        96
#define K_MAXTHR        16
#define K_LOGSZ         65536
#define K_NOTHREAD      (-1)

#define RES_OK             0u
#define R_TIMEOUT        0x09401BFEu
#define R_INVALID_HANDLE 0xD8E007F7u
#define R_INVALID_SVC    0xF8C007F4u
#define R_NOMEM          0xD86007F3u
#define R_BADARG         0xE0E01BF5u

#define EXIT_PROC_TRAMP (GCODE_T + GCODE_SZ - 0x1000u)   /* `svc 3`: retorno del hilo principal */
#define EXIT_THR_TRAMP  (EXIT_PROC_TRAMP + 4u)           /* `svc 9`: retorno de la funcion de un hilo */
#define K_RESERVED      0x20000u                         /* final de la RAM guest: TLS (8 KB) y pila principal (64 KB) */
#define K_TLS_SZ        0x200u
#define K_STACK_SZ      0x10000u
#define PSEUDO_THREAD   0xFFFF8000u
#define PSEUDO_PROCESS  0xFFFF8001u
#define K_COMMIT_LIMIT  0x800000u                        /* memoria que ve libctru: la reparte entre heap y lineal */

enum { O_FREE, O_THREAD, O_MUTEX, O_SEM, O_EVENT, O_ARB, O_SESSION, O_MEMBLOCK, O_RESLIMIT };
enum { T_READY, T_WAIT, T_SLEEP, T_DEAD };

typedef struct {
    int type;
    Cpu cpu;                       /* hilo: estado guardado */
    int tstate, tslot, detached;
    s32 prio;
    u32 tid;
    u64 seq, wait_seq, deadline;
    int has_dl, wait_obj;
    int owner;                     /* mutex: hilo propietario o -1 */
    u32 count;                     /* mutex: bloqueos recursivos */
    s32 scount, smax;              /* semaforo */
    int sig, reset;                /* evento: senalado, tipo de reinicio (0 uno, 1 pegajoso, 2 pulso) */
    int refs, wn, wlist[8];        /* handles duplicados; objetos de WaitSynchronizationN */
    u32 waddr;                     /* direccion en la que espera en un arbitro */
} KObj;

static KObj kobj[K_MAXOBJ];
static int kcur, kexit, kfail, kslot_used[K_MAXTHR];
static u64 ktick, kseq, kwseq;
static u32 knext_tid, kheap_lo, kheap_hi, kheap_commit, ktls_base, ksvc_n, kunk[8], kunk_n;
static char klog[K_LOGSZ], kmsg[240];
static int klog_n;
static Xlat k_xl;

typedef struct { void (*get)(Cpu *); void (*set)(const Cpu *); } KMach;
static KMach km;

static u32 hdl(int idx) { return (u32)idx + 0x40u; }
static int hidx(u32 h) {
    if (h == PSEUDO_THREAD) return kcur;
    if (h < 0x40u || h - 0x40u >= K_MAXOBJ) return -1;
    int i = (int)(h - 0x40u);
    return kobj[i].type == O_FREE ? -1 : i;
}
static int kalloc_obj(int type) {
    for (int i = 0; i < K_MAXOBJ; i++)
        if (kobj[i].type == O_FREE) { memset(&kobj[i], 0, sizeof kobj[i]); kobj[i].type = type; kobj[i].owner = -1; return i; }
    return -1;
}
static void klogf(const char *s, u32 n) {
    for (u32 i = 0; i < n && klog_n < K_LOGSZ - 2; i++) klog[klog_n++] = s[i];
}
static void kerr(const char *m) { if (!kfail) { kfail = 1; snprintf(kmsg, sizeof kmsg, "%s", m); } }
static void kunknown(u32 n) { if (kunk_n < 8) kunk[kunk_n] = n; kunk_n++; }

static void k_ready(int t) { kobj[t].tstate = T_READY; kobj[t].seq = ++kseq; kobj[t].has_dl = 0; kobj[t].wait_obj = -1; }

static int obj_signaled(int o, int t) {
    KObj *x = &kobj[o];
    switch (x->type) {
    case O_THREAD: return x->tstate == T_DEAD;
    case O_MUTEX:  return x->owner < 0 || x->owner == t;
    case O_SEM:    return x->scount > 0;
    case O_EVENT:  return x->sig;
    }
    return 0;
}
static void obj_acquire(int o, int t) {
    KObj *x = &kobj[o];
    switch (x->type) {
    case O_MUTEX: x->owner = t; x->count++; break;
    case O_SEM:   x->scount--; break;
    case O_EVENT: if (x->reset == 0) x->sig = 0; break;
    default: break;
    }
}
static int wl_index(int t, int o) { for (int i = 0; i < kobj[t].wn; i++) if (kobj[t].wlist[i] == o) return i; return -1; }
/* despierta, por orden de llegada, a los hilos que esperan el objeto mientras pueda adquirirse */
static void k_wake(int o) {
    for (;;) {
        int best = -1;
        for (int i = 0; i < K_MAXOBJ; i++)
            if (kobj[i].type == O_THREAD && kobj[i].tstate == T_WAIT && (kobj[i].wait_obj == o || (kobj[i].wait_obj == -3 && wl_index(i, o) >= 0)) &&
                (best < 0 || kobj[i].wait_seq < kobj[best].wait_seq)) best = i;
        if (best < 0 || !obj_signaled(o, best)) break;
        obj_acquire(o, best);
        if (kobj[best].wait_obj == -3) kobj[best].cpu.R[1] = (u32)wl_index(best, o);
        kobj[best].cpu.R[0] = RES_OK;
        k_ready(best);
    }
}
static u64 ns_to_ticks(s64 ns) {
    if (ns <= 0) return 0;
    if (ns > (s64)1 << 50) return (u64)1 << 62;
    return (u64)((double)ns * (TICKS_PER_SEC / 1e9));
}
static void k_block(int t, int state, int obj, s64 ns) {
    KObj *x = &kobj[t];
    x->tstate = state; x->wait_obj = obj; x->wait_seq = ++kwseq;
    x->has_dl = (ns >= 0);
    x->deadline = ktick + (ns >= 0 ? ns_to_ticks(ns) : 0);
}
static void k_expire(void) {
    for (int i = 0; i < K_MAXOBJ; i++)
        if (kobj[i].type == O_THREAD && (kobj[i].tstate == T_WAIT || kobj[i].tstate == T_SLEEP) && kobj[i].has_dl && kobj[i].deadline <= ktick) {
            kobj[i].cpu.R[0] = kobj[i].tstate == T_WAIT ? R_TIMEOUT : RES_OK;
            k_ready(i);
        }
}
static int k_pick(void) {
    int best = -1;
    for (int i = 0; i < K_MAXOBJ; i++) {
        if (kobj[i].type != O_THREAD || kobj[i].tstate != T_READY) continue;
        if (best < 0 || kobj[i].prio < kobj[best].prio || (kobj[i].prio == kobj[best].prio && kobj[i].seq < kobj[best].seq)) best = i;
    }
    return best;
}
/* ---- hito 10: gsp::Gpu (memoria compartida, VBlank en tiempo virtual y presentacion de framebuffers) ---- */
#define VBLANK_TICKS 4481136ull                    /* 268111856 / 59.83 Hz */
#define VBLANK_MAX   20000u                        /* tope contra programas que no terminan */
static struct { int on, event; u32 shmem, addr, n; u64 next; struct { u32 fb, stride, fmt, frames; } scr[2]; } gsp;

static void gsp_irq(u8 *sh, u32 id) {              /* cola de interrupciones del hilo 0: cur, count, err; eventos desde +0xC */
    u32 cur = sh[0], cnt = sh[1];
    if (cnt >= 0x34) return;
    sh[0xC + (cur + cnt) % 0x34] = (u8)id;
    sh[1] = (u8)(cnt + 1);
}
static void vid_frame(void);
/* ---- entrada (hid). Viene del visor por UDP (modo interactivo) o de INPUT="vblank:botones_hex[:x:y],..." ---- */
typedef struct { u32 buttons; short cx, cy; u32 tx, ty, touch; } HidState;
static struct { u32 shmem, addr, n; int ev[2]; } hidm;
static int live;
static void in_poll(HidState *st);
static void hid_fill(u8 *sh, u32 n, u64 tick, u64 prev, const HidState *st) {
    u32 i = n & 7u;
    u8 *pad = sh, *tp = sh + 42 * 4;
    wrle32(pad, (u32)tick); wrle32(pad + 4, (u32)(tick >> 32)); wrle32(pad + 8, (u32)prev); wrle32(pad + 12, (u32)(prev >> 32));
    wrle32(pad + 16, i);
    u8 *e = sh + (10 + i * 4) * 4;
    wrle32(e, st->buttons);
    wrle32(e + 12, (u32)(st->cx & 0xFFFF) | ((u32)(st->cy & 0xFFFF) << 16));
    wrle32(tp, (u32)tick); wrle32(tp + 4, (u32)(tick >> 32)); wrle32(tp + 8, (u32)prev); wrle32(tp + 12, (u32)(prev >> 32));
    wrle32(tp + 16, i);
    u8 *t = sh + (50 + i * 2) * 4;
    wrle32(t, st->touch ? (st->tx | (st->ty << 16)) : 0);
    wrle32(t + 4, st->touch ? 1u : 0u);
}
static void hid_vblank(void) {
    HidState st = { 0, 0, 0, 0, 0, 0 };
    in_poll(&st);
    u8 *sh = hidm.addr ? k_xl(hidm.addr, 0x2b0, 1) : NULL;
    if (!sh) return;
    u64 prev = (u64)rdle32(sh) | ((u64)rdle32(sh + 4) << 32);
    hid_fill(sh, hidm.n++, ktick + 1, prev, &st);
    for (int k = 0; k < 2; k++) if (hidm.ev[k] >= 0) { kobj[hidm.ev[k]].sig = 1; k_wake(hidm.ev[k]); }
}
static void gsp_vblank(void) {
    gsp.next += VBLANK_TICKS;
    ++gsp.n;
    hid_vblank();
    if (!live && gsp.n > VBLANK_MAX) { kerr("demasiados VBlank: el programa no termina"); kexit = 1; return; }
    u8 *sh = gsp.addr ? k_xl(gsp.addr, 0x1000, 1) : NULL;
    if (!sh) return;
    for (int s = 0; s < 2; s++) {                  /* presentacion pedida por el programa */
        u8 *h = sh + 0x200 + s * 0x40;
        if (!h[1]) continue;
        u8 *fi = h + 4 + (h[0] & 1) * 0x1C;
        u32 active = rdle32(fi);
        gsp.scr[s].fb = rdle32(fi + (active ? 8 : 4));
        gsp.scr[s].stride = rdle32(fi + 12);
        gsp.scr[s].fmt = rdle32(fi + 16);
        gsp.scr[s].frames++;
        h[1] = 0;
    }
    vid_frame();
    gsp_irq(sh, 2); gsp_irq(sh, 3);                /* PDC0, PDC1 */
    if (gsp.event >= 0) { kobj[gsp.event].sig = 1; k_wake(gsp.event); }
}

static int gsp_bpp(u32 fmt) { static const int b[8] = { 4, 3, 2, 2, 2, 0, 0, 0 }; return b[fmt & 7]; }
/* pixel (x,y) de una pantalla de ancho w: las pantallas estan giradas, cada columna son 240 pixeles de abajo arriba */
static void px_bgr(u32 fmt, const u8 *p, u8 bgr[3]) {
    u32 v;
    switch (fmt & 7) {
    case 0: bgr[0] = p[1]; bgr[1] = p[2]; bgr[2] = p[3]; break;
    case 1: bgr[0] = p[0]; bgr[1] = p[1]; bgr[2] = p[2]; break;
    case 2: v = p[0] | (p[1] << 8); bgr[0] = (u8)((v & 31) << 3); bgr[1] = (u8)(((v >> 5) & 63) << 2); bgr[2] = (u8)((v >> 11) << 3); break;
    case 3: v = p[0] | (p[1] << 8); bgr[0] = (u8)(((v >> 1) & 31) << 3); bgr[1] = (u8)(((v >> 6) & 31) << 3); bgr[2] = (u8)((v >> 11) << 3); break;
    default: v = p[0] | (p[1] << 8); bgr[0] = (u8)(((v >> 4) & 15) * 17); bgr[1] = (u8)(((v >> 8) & 15) * 17); bgr[2] = (u8)((v >> 12) * 17); break;
    }
}
static void gsp_pixel(int s, u32 x, u32 y, u8 bgr[3]) {
    bgr[0] = bgr[1] = bgr[2] = 0;
    int n = gsp_bpp(gsp.scr[s].fmt);
    if (!gsp.scr[s].fb || !n) return;
    u8 *p = k_xl(gsp.scr[s].fb + x * gsp.scr[s].stride + (239u - y) * (u32)n, (u32)n, 0);
    if (p) px_bgr(gsp.scr[s].fmt, p, bgr);
}

/* ---- GX: rellenos y copias de la GPU. Se ejecutan al instante y avisan con su interrupcion ---- */
enum { IRQ_PSC0 = 0, IRQ_PSC1 = 1, IRQ_PPF = 4, IRQ_P3D = 5, IRQ_DMA = 6 };
static void gx_fail(const char *m, u32 v) { char b[160]; snprintf(b, sizeof b, "GX: %s (0x%08x)", m, v); kerr(b); kexit = 1; }
static int gx_fill(u32 start, u32 value, u32 end, u32 control) {
    if (!start || !(control & 1)) return 0;
    u32 w = (control >> 8) & 3, step = w == 2 ? 4 : w == 1 ? 3 : 2;
    if (end <= start || end - start > VRAM_SZ) { gx_fail("relleno con limites no validos", start); return 0; }
    u8 *p = k_xl(start, end - start, 1);
    if (!p) { gx_fail("relleno fuera de memoria", start); return 0; }
    u8 v[4] = { (u8)value, (u8)(value >> 8), (u8)(value >> 16), (u8)(value >> 24) };
    u32 total = (end - start) / step * step, done = step <= total ? step : 0;
    if (done) memcpy(p, v, step);
    while (done && done < total) { u32 n = done < total - done ? done : total - done; if (n > 4096u * step) n = 4096u * step; memcpy(p + done, p, n); done += n; }
    return 1;
}
static void gx_decode(u32 fmt, const u8 *p, u8 c[4]) {                  /* -> R G B A */
    u32 v = p[0] | ((u32)p[1] << 8), t;
    switch (fmt) {
    case 0: c[0] = p[3]; c[1] = p[2]; c[2] = p[1]; c[3] = p[0]; break;
    case 1: c[0] = p[2]; c[1] = p[1]; c[2] = p[0]; c[3] = 255; break;
    case 2: t = v >> 11; c[0] = (u8)(t << 3 | t >> 2); t = (v >> 5) & 63; c[1] = (u8)(t << 2 | t >> 4); t = v & 31; c[2] = (u8)(t << 3 | t >> 2); c[3] = 255; break;
    case 3: t = v >> 11; c[0] = (u8)(t << 3 | t >> 2); t = (v >> 6) & 31; c[1] = (u8)(t << 3 | t >> 2); t = (v >> 1) & 31; c[2] = (u8)(t << 3 | t >> 2); c[3] = (v & 1) ? 255 : 0; break;
    default: c[0] = (u8)((v >> 12) * 17); c[1] = (u8)(((v >> 8) & 15) * 17); c[2] = (u8)(((v >> 4) & 15) * 17); c[3] = (u8)((v & 15) * 17); break;
    }
}
static void gx_encode(u32 fmt, const u8 c[4], u8 *p) {
    u32 v;
    switch (fmt) {
    case 0: p[0] = c[3]; p[1] = c[2]; p[2] = c[1]; p[3] = c[0]; return;
    case 1: p[0] = c[2]; p[1] = c[1]; p[2] = c[0]; return;
    case 2: v = (u32)(c[0] >> 3) << 11 | (u32)(c[1] >> 2) << 5 | (u32)(c[2] >> 3); break;
    case 3: v = (u32)(c[0] >> 3) << 11 | (u32)(c[1] >> 3) << 6 | (u32)(c[2] >> 3) << 1 | (u32)(c[3] >> 7); break;
    default: v = (u32)(c[0] >> 4) << 12 | (u32)(c[1] >> 4) << 8 | (u32)(c[2] >> 4) << 4 | (u32)(c[3] >> 4); break;
    }
    p[0] = (u8)v; p[1] = (u8)(v >> 8);
}
/* posicion (en pixeles) dentro de una imagen en mosaicos de 8x8 con orden Morton */
static u32 gx_tiled(u32 x, u32 y, u32 width) {
    u32 m = (x & 1) | (y & 1) << 1 | (x & 2) << 1 | (y & 2) << 2 | (x & 4) << 2 | (y & 4) << 3;
    return (y & ~7u) * width + (x & ~7u) * 8u + m;
}
/* flags: 0 voltear, 1 salida en mosaico (si no, la entrada lo esta), 8-10 formato de entrada, 12-14 de salida */
static int gx_transfer(u32 in, u32 out, u32 indim, u32 outdim, u32 flags) {
    u32 iw = indim & 0xFFFF, ih = indim >> 16, ow = outdim & 0xFFFF, oh = outdim >> 16;
    u32 ifmt = (flags >> 8) & 7, ofmt = (flags >> 12) & 7, flip = flags & 1, to_tiled = (flags >> 1) & 1;
    if (flags & ((1u << 3) | (1u << 16) | (3u << 24))) { gx_fail("DisplayTransfer con escalado, copia cruda o bloques de 32 sin implementar", flags); return 0; }
    if (ifmt > 4 || ofmt > 4 || !ow || !oh || ow > 1024 || oh > 1024 || iw > 1024 || ih > 1024 || ow > iw || oh > ih || ((ow | oh | iw) & 7)) { gx_fail("DisplayTransfer con formato o medidas no validos", flags); return 0; }
    u32 ib = (u32)gsp_bpp(ifmt), ob = (u32)gsp_bpp(ofmt);
    u8 *src = k_xl(in, iw * ih * ib, 0), *dst = k_xl(out, ow * oh * ob, 1);
    if (!src || !dst) { gx_fail("DisplayTransfer fuera de memoria", src ? out : in); return 0; }
    if (ifmt == 0 && ofmt == 1 && !to_tiled) {                  /* la de casi todos los fotogramas: RGBA8 -> RGB8 lineal */
        static const u8 mx[8] = { 0, 1, 4, 5, 16, 17, 20, 21 };
        for (u32 y = 0; y < oh; y++) {
            u32 my = ((y & 1) << 1) | ((y & 2) << 2) | ((y & 4) << 3);
            const u8 *row = src + ((size_t)(y & ~7u) * iw + my) * 4;
            u8 *pd = dst + (size_t)(flip ? oh - 1 - y : y) * ow * 3;
            for (u32 x = 0; x < ow; x++, pd += 3) memcpy(pd, row + ((x & ~7u) * 8u + mx[x & 7]) * 4 + 1, 3);
        }
        return 1;
    }
    for (u32 y = 0; y < oh; y++)
        for (u32 x = 0; x < ow; x++) {
            u32 dy = flip ? oh - 1 - y : y;
            const u8 *ps = src + (to_tiled ? y * iw + x : gx_tiled(x, y, iw)) * ib;
            u8 *pd = dst + (to_tiled ? gx_tiled(x, dy, ow) : dy * ow + x) * ob;
            if (ifmt == ofmt) memcpy(pd, ps, ib);
            else { u8 c[4]; gx_decode(ifmt, ps, c); gx_encode(ofmt, c, pd); }
        }
    return 1;
}
/* TextureCopy: copia por lineas; ancho y hueco en unidades de 16 bytes */
static int gx_texcopy(u32 in, u32 out, u32 size, u32 indim, u32 outdim) {
    size &= ~15u;
    u32 iw = (indim & 0xFFFF) * 16, ig = (indim >> 16) * 16, ow = (outdim & 0xFFFF) * 16, og = (outdim >> 16) * 16;
    if (!ig) iw = size;
    if (!og) ow = size;
    if (!size || size > VRAM_SZ || !iw || !ow) { gx_fail("TextureCopy con medidas no validas", size); return 0; }
    u32 il = iw, ol = ow;
    while (size) {
        u32 n = il < ol ? il : ol;
        if (n > size) n = size;
        u8 *src = k_xl(in, n, 0), *dst = k_xl(out, n, 1);
        if (!src || !dst) { gx_fail("TextureCopy fuera de memoria", src ? out : in); return 0; }
        memmove(dst, src, n);
        in += n; out += n; size -= n; il -= n; ol -= n;
        if (!il) { in += ig; il = iw; }
        if (!ol) { out += og; ol = ow; }
    }
    return 1;
}
#ifdef PICA_GL
#include <stdarg.h>
#define pica_gl_fill(a, b, v) gl_fill(a, b, v)
#else
#define pica_gl_fill(a, b, v) ((void)0)
#endif
#include "pica.h"

static void gx_done(u8 *sh, u32 irq) {
    gsp_irq(sh, irq);
    if (gsp.event >= 0) { kobj[gsp.event].sig = 1; k_wake(gsp.event); }
}
static u64 gx_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u64)t.tv_sec * 1000000u + (u64)t.tv_nsec / 1000u; }
static void gx_run_queue(void) {                  /* cola del hilo 0: indice, cuantas; 15 ordenes de 32 bytes */
    u8 *sh = gsp.addr ? k_xl(gsp.addr, 0x1000, 1) : NULL;
    if (!sh) return;
    u8 *q = sh + 0x800;
    u32 idx = q[0] % 15u, total = q[1];
    for (; total && !kexit; total--, idx = (idx + 1) % 15u) {
        u32 c[8];
        for (int i = 0; i < 8; i++) c[i] = rdle32(q + 0x20 + idx * 0x20 + 4 * i);
        u64 t0 = gx_us();
        switch (c[0] & 0xFF) {
        case 0: {                                                                   /* RequestDma */
            u8 *src = c[3] <= VRAM_SZ ? k_xl(c[1], c[3], 0) : NULL, *dst = src ? k_xl(c[2], c[3], 1) : NULL;
            if (!dst) { gx_fail("DMA fuera de memoria", c[1]); break; }
            memmove(dst, src, c[3]); gx_done(sh, IRQ_DMA); break;
        }
        case 2:                                                                     /* MemoryFill */
            if (gx_fill(c[1], c[2], c[3], c[7] & 0xFFFF)) { gx_done(sh, IRQ_PSC0); if (c[1]) pica_gl_fill(c[1], c[3], c[2]); }
            if (gx_fill(c[4], c[5], c[6], c[7] >> 16)) { gx_done(sh, IRQ_PSC1); if (c[4]) pica_gl_fill(c[4], c[6], c[5]); }
            break;
        case 3: if (gx_transfer(c[1], c[2], c[3], c[4], c[5])) gx_done(sh, IRQ_PPF); break;
        case 4: if (gx_texcopy(c[1], c[2], c[3], c[4], c[5])) gx_done(sh, IRQ_PPF); break;
        case 5: break;                                                              /* FlushCacheRegions */
        case 1: pica.irq = 0; pica_list(c[1], c[2]); if (pica.irq && !kexit) gx_done(sh, IRQ_P3D); break;
        default: gx_fail("orden GX desconocida", c[0]); break;
        }
        u64 us = gx_us() - t0;
        if ((c[0] & 0xFF) == 1) pica.us_list += us;
        else if ((c[0] & 0xFF) == 2) pica.us_fill += us;
        else pica.us_copy += us;
    }
    q[0] = (u8)idx; q[1] = 0;
}
/* BMP de 400x480: pantalla superior arriba, inferior (320) centrada debajo */
static void gsp_dump(const char *path) {
    FILE *f = fopen(path, "wb");
    if (!f) { printf("no puedo escribir %s\n", path); return; }
    u8 h[54] = { 'B', 'M' };
    wrle32(h + 2, 54 + 400u * 480u * 3u); wrle32(h + 10, 54); wrle32(h + 14, 40);
    wrle32(h + 18, 400); wrle32(h + 22, 480); h[26] = 1; h[28] = 24;
    fwrite(h, 1, sizeof h, f);
    for (int row = 479; row >= 0; row--)
        for (u32 x = 0; x < 400; x++) {
            u8 c[3] = { 0, 0, 0 };
            if (row < 240) gsp_pixel(0, x, (u32)row, c);
            else if (x >= 40 && x < 360) gsp_pixel(1, x - 40, (u32)row - 240, c);
            fwrite(c, 1, 3, f);
        }
    fclose(f);
}

/* ---- video en vivo: con VIDEO=archivo cada fotograma se copia a un archivo que lee el visor (tv/viewer) ----
 * Formato: "3DS2", contador u32 de fotogramas publicados, ancho u32, alto u32 y DOS huecos BGR de arriba abajo. El
 * fotograma n va en el hueco n&1 y el contador sube al terminar, asi el visor siempre tiene uno completo que leer.
 * Solo lee la memoria del guest, asi que no cambia las comparaciones. */
#define VID_W 400u
#define VID_H 480u
#define VID_FRAME (VID_W * VID_H * 3u)
#define VID_SIZE (16u + 2u * VID_FRAME)
static u8 *vid; static int vid_on;
static struct timespec vid_t;
static struct { u64 last, sum, worst, copy; u32 n, slow, dropped; } vst;

static u64 vid_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u64)t.tv_sec * 1000000u + (u64)t.tv_nsec / 1000u; }

static int vworker;
static void *vid_thread(void *arg);
static void vid_start(void) {
    const char *path = getenv("VIDEO");
    if (!path) return;
    if (!vid) {
        int fd = open(path, O_RDWR | O_CREAT, 0644);                 /* sin truncar: el visor lo tiene mapeado */
        if (fd < 0 || ftruncate(fd, VID_SIZE) != 0) { printf("no puedo crear %s\n", path); if (fd >= 0) close(fd); return; }
        fchmod(fd, 0644);
        void *m = mmap(NULL, VID_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);
        if (m == MAP_FAILED) return;
        vid = m;
        memset(vid + 16, 0, 2u * VID_FRAME);                          /* toca las paginas antes de medir */
        wrle32(vid + 8, VID_W); wrle32(vid + 12, VID_H); memcpy(vid, "3DS2", 4);
    }
    if (!vworker) {                                         /* sin senales: la alarma y los fallos van al hilo emulador */
        sigset_t all, old;
        pthread_t th;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, &old);
        vworker = pthread_create(&th, NULL, vid_thread, NULL) == 0;
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        if (!vworker) return;
    }
    memset(&vst, 0, sizeof vst);
    vid_on = 1;
    clock_gettime(CLOCK_MONOTONIC, &vid_t);
}
/* La emulacion solo copia los framebuffers en crudo; otro hilo los convierte y publica */
static struct { u8 px[2][800 * 240 * 4]; u32 fmt[2]; int n[2], wide[2]; } snap;
static pthread_mutex_t vmx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t vcv = PTHREAD_COND_INITIALIZER;
static int vpending;

static void vid_convert(u8 *dst, int s, u32 width, u32 left, u32 top) {
    u32 n = (u32)snap.n[s];
    for (u32 y = 0; y < 240; y++) {
        u8 *d = dst + ((top + y) * VID_W + left) * 3;
        for (u32 x = 0; x < width; x++, d += 3) {
            if (n && snap.wide[s]) {                           /* 800 columnas: se promedian de dos en dos */
                u8 a[3], b[3];
                px_bgr(snap.fmt[s], snap.px[s] + (2u * x * 240u + 239u - y) * n, a);
                px_bgr(snap.fmt[s], snap.px[s] + ((2u * x + 1u) * 240u + 239u - y) * n, b);
                for (int k = 0; k < 3; k++) d[k] = (u8)((a[k] + b[k] + 1) / 2);
            } else if (n) px_bgr(snap.fmt[s], snap.px[s] + (x * 240u + 239u - y) * n, d);
            else d[0] = d[1] = d[2] = 0;
        }
    }
}
static void *vid_thread(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&vmx);
        while (!vpending) pthread_cond_wait(&vcv, &vmx);
        pthread_mutex_unlock(&vmx);
        volatile u32 *count = (volatile u32 *)(void *)(vid + 4);
        u32 next = *count + 1u;
        u8 *dst = vid + 16 + (next & 1u) * VID_FRAME;
        vid_convert(dst, 0, 400, 0, 0);
        vid_convert(dst, 1, 320, 40, 240);
        __sync_synchronize(); *count = next;
        pthread_mutex_lock(&vmx);
        vpending = 0;
        pthread_cond_broadcast(&vcv);
        pthread_mutex_unlock(&vmx);
    }
    return NULL;
}
static void vid_snapshot(int s, u32 width) {
    u32 n = (u32)gsp_bpp(gsp.scr[s].fmt);
    snap.fmt[s] = gsp.scr[s].fmt;
    snap.n[s] = gsp.scr[s].fb ? (int)n : 0;
    /* pantalla superior ancha (gfxSetWide): libctru no marca ni 2D (bit 6) ni 3D (bit 5) */
    snap.wide[s] = s == 0 && !(gsp.scr[s].fmt & 0x60u);
    if (snap.wide[s]) width = 800;
    for (u32 x = 0; x < width && snap.n[s]; x++) {          /* columnas seguidas, sin el relleno del stride */
        u8 *src = k_xl(gsp.scr[s].fb + x * gsp.scr[s].stride, 240u * n, 0);
        if (src) memcpy(snap.px[s] + x * 240u * n, src, 240u * n);
        else memset(snap.px[s] + x * 240u * n, 0, 240u * n);
    }
}
static void vid_frame(void) {
    if (!vid_on) return;
    u64 t0 = vid_us();
    pthread_mutex_lock(&vmx);
    int busy = vpending;                                   /* si el otro hilo va atrasado se descarta este fotograma */
    pthread_mutex_unlock(&vmx);
    if (!busy) {
        vid_snapshot(0, 400);
        vid_snapshot(1, 320);
        pthread_mutex_lock(&vmx);
        vpending = 1;
        pthread_cond_broadcast(&vcv);
        pthread_mutex_unlock(&vmx);
    } else vst.dropped++;
    u64 t1 = vid_us();
    vst.copy += t1 - t0;
    vid_t.tv_nsec += 16715000;                                        /* 59.83 Hz en tiempo real */
    if (vid_t.tv_nsec >= 1000000000) { vid_t.tv_nsec -= 1000000000; vid_t.tv_sec++; }
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec > vid_t.tv_sec || (now.tv_sec == vid_t.tv_sec && now.tv_nsec > vid_t.tv_nsec)) vid_t = now;   /* vamos tarde: no acumular */
    else clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &vid_t, NULL);
    u64 t2 = vid_us();
    if (vst.last) { u64 d = t2 - vst.last; vst.sum += d; vst.n++; if (d > vst.worst) vst.worst = d; if (d > 20000u) vst.slow++; }
    vst.last = t2;
}
static void vid_stop(void) {
    if (vid_on) {                                           /* que el ultimo fotograma quede publicado */
        pthread_mutex_lock(&vmx);
        while (vpending) pthread_cond_wait(&vcv, &vmx);
        pthread_mutex_unlock(&vmx);
    }
    if (vid_on && vst.n)
        printf("video: %u intervalos, media %.2f ms, peor %.2f ms, de mas de 20 ms: %u, copia media %.2f ms, descartados: %u\n",
               vst.n, vst.sum / 1000.0 / vst.n, vst.worst / 1000.0, vst.slow, vst.copy / 1000.0 / (vst.n + 1), vst.dropped);
    vid_on = 0;
}

#define IN_PORT 38530
static int in_fd = -1;
static struct { HidState cur; u32 quit, idle, packets, key; } in;

static void in_open(void) {
    memset(&in, 0, sizeof in);
    if (in_fd >= 0) return;
    in_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(IN_PORT); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (in_fd >= 0 && (bind(in_fd, (struct sockaddr *)&a, sizeof a) != 0 || fcntl(in_fd, F_SETFL, O_NONBLOCK) != 0)) {
        printf("no puedo abrir el puerto de entrada %d (\?otro emulador abierto?)\n", IN_PORT);
        close(in_fd); in_fd = -1;
    }
}
/* paquete: "3DSI", botones, circle pad x|y, toque x|y, banderas (1 tocando, 2 salir), tecla sin asignar */
static void in_poll(HidState *st) {
    const char *script = getenv("INPUT");
    if (script) {
        while (*script) {
            unsigned v = 0, b = 0, x = 0, y = 0;
            int k = sscanf(script, "%u:%x:%u:%u", &v, &b, &x, &y);
            if (k >= 2 && v <= gsp.n) {
                st->buttons = b; st->touch = k == 4; st->tx = x; st->ty = y;
                st->cx = (short)((b & (1u << 28)) ? 156 : (b & (1u << 29)) ? -156 : 0);
                st->cy = (short)((b & (1u << 30)) ? 156 : (b & (1u << 31)) ? -156 : 0);
            }
            const char *c = strchr(script, ',');
            if (!c) break;
            script = c + 1;
        }
        return;
    }
    if (!live || in_fd < 0) return;
    u32 latched = 0, got = 0; u8 m[24];
    while (recv(in_fd, m, sizeof m, 0) == (ssize_t)sizeof m && memcmp(m, "3DSI", 4) == 0) {
        in.cur.buttons = rdle32(m + 4); latched |= in.cur.buttons; got = 1; in.packets++;
        u32 c = rdle32(m + 8), t = rdle32(m + 12), f = rdle32(m + 16), key = rdle32(m + 20);
        in.cur.cx = (short)(c & 0xFFFF); in.cur.cy = (short)(c >> 16);
        in.cur.tx = t & 0xFFFF; in.cur.ty = t >> 16; in.cur.touch = f & 1;
        if (f & 2) in.quit = 1;
        if (key && key != in.key) { in.key = key; printf("tecla sin asignar: scancode %u\n", key); fflush(stdout); }
    }
    in.idle = got ? 0 : in.idle + 1;
    if (in.idle > 30) memset(&in.cur, 0, sizeof in.cur);             /* sin visor: soltar todo */
    *st = in.cur; st->buttons |= latched;                            /* una pulsacion corta no se pierde */
    if (in.quit) kexit = 1;
}

/* elige el hilo siguiente; si no hay ninguno listo avanza el tiempo virtual hasta el primer plazo */
static int g32(u32 a, u32 *v);
static void p32(u32 a, u32 v);
static u32 knew(int type, int reset);
#include "dsp.h"
static void k_schedule(void) {
    while (gsp.on && !kexit && gsp.next <= ktick) gsp_vblank();
    while (dsp.on && !kexit && dsp.next <= ktick) dsp_frame();
    k_expire();
    for (;;) {
        int b = k_pick();
        if (b >= 0) { kcur = b; return; }
        u64 mn = ~0ull; int any = 0;
        for (int i = 0; i < K_MAXOBJ; i++)
            if (kobj[i].type == O_THREAD && (kobj[i].tstate == T_WAIT || kobj[i].tstate == T_SLEEP) && kobj[i].has_dl) { any = 1; if (kobj[i].deadline < mn) mn = kobj[i].deadline; }
        int alive = 0;
        for (int i = 0; i < K_MAXOBJ; i++) if (kobj[i].type == O_THREAD && kobj[i].tstate != T_DEAD) alive = 1;
        if (!alive) { kexit = 1; return; }
        int au_first = dsp.on && (!gsp.on || dsp.next < gsp.next);
        u64 hw = au_first ? dsp.next : gsp.next;
        if ((gsp.on || dsp.on) && (!any || hw < mn)) {        /* nadie listo: avanzar hasta el proximo VBlank o trama de audio */
            if (hw > ktick) ktick = hw;
            if (au_first) dsp_frame(); else gsp_vblank();
            if (kexit) return;
        } else {
            if (!any) { kerr("interbloqueo: todos los hilos esperan sin plazo"); kexit = 1; return; }
            if (mn > ktick) ktick = mn;
        }
        k_expire();
    }
}

enum { SV_SRV = 1, SV_APT, SV_HID, SV_FS, SV_PTM, SV_GSP, SV_OTHER, SV_FILE, SV_DIR, SV_DSP };
static void fs_close_slot(int s);
static void k_free_obj(int i) {
    if (kobj[i].type == O_SESSION && (kobj[i].reset == SV_FILE || kobj[i].reset == SV_DIR) && kobj[i].count) fs_close_slot((int)kobj[i].count - 1);
    if (kobj[i].type == O_THREAD) kslot_used[kobj[i].tslot] = 0;
    kobj[i].type = O_FREE;
}

static void k_zero(u32 a, u32 n) { u8 *p = k_xl(a, n, 1); if (p) memset(p, 0, n); }

/* ---- hito 9: svc y servicios que pide libctru al arrancar ---- */
static int k_trace, k_slot = -1;
static u32 klin_commit, kapt_param, kmap_hi;
static int kapt_resume;
static void k_wake(int o);

static int g32(u32 a, u32 *v) { u8 *p = k_xl(a, 4, 0); if (!p) return 0; memcpy(v, p, 4); return 1; }
static void p32(u32 a, u32 v) { u8 *p = k_xl(a, 4, 1); if (p) memcpy(p, &v, 4); else kerr("el kernel escribe fuera de la memoria guest"); }

static u32 knew(int type, int reset) {
    int o = kalloc_obj(type);
    if (o < 0) { kerr("sin objetos de kernel libres"); return 0; }
    kobj[o].reset = reset;
    return hdl(o);
}

#include "fs.h"
#include "sysfont.h"

static void k_arbitrate(u32 *R) {
    int cur = kcur, a = hidx(R[0]);
    u32 addr = R[1], type = R[2], v;
    s32 val = (s32)R[3];
    s64 ns = (s64)(((u64)R[5] << 32) | R[4]);
    if (a < 0 || kobj[a].type != O_ARB) { R[0] = R_INVALID_HANDLE; return; }
    R[0] = RES_OK;
    if (type == 0) {                                          /* SIGNAL: val hilos (negativo: todos) */
        for (s32 n = 0; val < 0 || n < val; n++) {
            int best = -1;
            for (int i = 0; i < K_MAXOBJ; i++)
                if (kobj[i].type == O_THREAD && kobj[i].tstate == T_WAIT && kobj[i].wait_obj == -2 && kobj[i].waddr == addr &&
                    (best < 0 || kobj[i].prio < kobj[best].prio || (kobj[i].prio == kobj[best].prio && kobj[i].wait_seq < kobj[best].wait_seq))) best = i;
            if (best < 0) break;
            kobj[best].cpu.R[0] = RES_OK;
            k_ready(best);
        }
        return;
    }
    if (type > 4 || !g32(addr, &v)) { R[0] = R_BADARG; return; }
    if ((s32)v < val) {
        if (type == 2 || type == 4) p32(addr, v - 1);
        k_block(cur, T_WAIT, -2, type >= 3 ? ns : -1);
        kobj[cur].waddr = addr;
    }
}

static void k_waitn(u32 *R) {
    int cur = kcur;
    u32 hp = R[1], cnt = R[2], all = R[3];
    s64 ns = (s64)(((u64)R[4] << 32) | R[0]);
    KObj *t = &kobj[cur];
    if (cnt > 8) { kerr("WaitSynchronizationN con mas de 8 objetos"); return; }
    int nsig = 0;
    for (u32 i = 0; i < cnt; i++) {
        u32 h;
        if (!g32(hp + 4 * i, &h) || hidx(h) < 0) { R[0] = R_INVALID_HANDLE; return; }
        t->wlist[i] = hidx(h);
        if (obj_signaled(t->wlist[i], cur)) {
            nsig++;
            if (!all) { obj_acquire(t->wlist[i], cur); R[0] = RES_OK; R[1] = i; return; }
        }
    }
    t->wn = (int)cnt;
    if (all) {
        if ((u32)nsig != cnt) { kerr("WaitSynchronizationN(waitAll) bloqueante sin implementar"); return; }
        for (u32 i = 0; i < cnt; i++) obj_acquire(t->wlist[i], cur);
        R[0] = RES_OK; R[1] = 0; return;
    }
    if (ns == 0) { R[0] = R_TIMEOUT; return; }
    k_block(cur, T_WAIT, -3, ns);
}

/* peticion IPC: el bufer de ordenes esta en TLS+0x80 */
static void k_ipc(int svc_id, u32 cb) {
    u32 hdr, w[8];
    if (!g32(cb, &hdr)) { kerr("bufer IPC no accesible"); return; }
    for (int i = 0; i < 8; i++) if (!g32(cb + 4 + 4 * i, &w[i])) w[i] = 0;
    if (k_trace) fprintf(stderr, "  ipc servicio=%d cabecera=0x%08x args=%08x %08x %08x %08x\n", svc_id, hdr, w[0], w[1], w[2], w[3]);
#define REPLY(h) do { p32(cb, (h)); p32(cb + 4, RES_OK); } while (0)
    if (svc_id == SV_SRV) {
        if (hdr == 0x00010002u) { REPLY(0x00010040u); return; }                            /* RegisterClient */
        if (hdr == 0x00020000u) { REPLY(0x00020042u); p32(cb + 8, 0); p32(cb + 12, knew(O_SEM, 0)); return; }   /* EnableNotification */
        if (hdr == 0x00050100u) {                                                           /* GetServiceHandle */
            char nm[9] = { 0 };
            memcpy(nm, w, 8);
            int id = !strncmp(nm, "APT:", 4) ? SV_APT : !strcmp(nm, "hid:USER") || !strcmp(nm, "hid:SPVR") ? SV_HID : !strncmp(nm, "fs:", 3) ? SV_FS : !strncmp(nm, "ptm:", 4) ? SV_PTM : !strcmp(nm, "gsp::Gpu") ? SV_GSP : !strcmp(nm, "dsp::DSP") ? SV_DSP : SV_OTHER;
            if (id == SV_OTHER && !strncmp(nm, "cfg:", 4)) { p32(cb, 0x00050040u); p32(cb + 4, 0xD8E06406u); return; }   /* sin cfg: libctru usa sus valores */
            if (k_trace) fprintf(stderr, "  srv: GetServiceHandle(%s)\n", nm);
            if (id == SV_OTHER) { char m[64]; snprintf(m, sizeof m, "servicio sin implementar: %s", nm); kerr(m); return; }
            REPLY(0x00050042u); p32(cb + 8, 0); p32(cb + 12, knew(O_SESSION, id));
            return;
        }
        if (hdr == 0x000C0080u) { REPLY(0x000C0040u); return; }                            /* PublishToSubscriber */
        if (hdr == 0x000B0000u) { REPLY(0x000B0080u); p32(cb + 8, 0x100u); return; }        /* ReceiveNotification */
        if (hdr == 0x00090040u || hdr == 0x000A0040u) { REPLY((hdr & 0xFFFF0000u) | 0x40u); return; }   /* Subscribe / Unsubscribe */
    }
    if (svc_id == SV_APT) {
        u32 op = hdr >> 16;
        if (op == 0x0001) {                                  /* GetLockHandle: atributos, estado, 0, mutex */
            REPLY(0x000100C2u); p32(cb + 8, 0); p32(cb + 12, 0); p32(cb + 16, 0x04000000u); p32(cb + 20, knew(O_MUTEX, 0));
            return;
        }
        if (op == 0x0002) {                                  /* Initialize: eventos de notificacion y de reanudacion */
            u32 e0 = knew(O_EVENT, 0), e1 = knew(O_EVENT, 0);
            kapt_resume = hidx(e1);
            REPLY(0x00020043u); p32(cb + 8, 0x04000000u); p32(cb + 12, e0); p32(cb + 16, e1);
            return;
        }
        if (op == 0x0003) {                                  /* Enable: la aplicacion recibe la orden de despertar */
            REPLY(0x00030040u);
            kapt_param = 1;
            if (kapt_resume >= 0) { kobj[kapt_resume].sig = 1; k_wake(kapt_resume); }
            return;
        }
        if (op == 0x000D || op == 0x000E) {                  /* Receive/GlanceParameter: emisor, orden, tamano, handle */
            REPLY((op << 16) | 0x0104u);
            p32(cb + 8, 0x101u); p32(cb + 12, kapt_param); p32(cb + 16, 0); p32(cb + 20, 0); p32(cb + 24, 0);
            if (op == 0x000D) kapt_param = 0;
            return;
        }
        if (op == 0x0044 && g_lin_sz) {                      /* GetSharedFont: direccion y bloque de memoria compartida */
            u32 va = LIN_BASE + g_lin_sz - KFONT_SZ;
            u8 *p = k_xl(va, KFONT_SZ, 1);
            if (p) sysfont_build(p, va);
            REPLY(0x00440082u); p32(cb + 8, va); p32(cb + 12, 0); p32(cb + 16, knew(O_MEMBLOCK, 0));
            return;
        }
        if (op == 0x004B) { REPLY(0x004B0082u); p32(cb + 8, 0); return; }        /* AppletUtility */
        if (hdr == 0x01020000u) { REPLY(0x01020080u); p32(cb + 8, 0); return; }  /* CheckNew3DS: no */
        if (hdr == 0x01010000u) { REPLY(0x01010080u); p32(cb + 8, 0); return; }
        if (op == 0x0022 || op == 0x0027 || op == 0x0028 || op == 0x003E) { REPLY((op << 16) | 0x40u); return; }   /* cierre de la aplicacion */
        if (op == 0x000B) { REPLY(0x000B0080u); p32(cb + 8, 0); return; }        /* InquireNotification: ninguna */
        if (op == 0x0004 || op == 0x0043) { REPLY((op << 16) | 0x40u); return; }  /* Finalize, NotifyToWait */
    }
    if (svc_id == SV_GSP) {
        u32 op = hdr >> 16;
        if (op == 0x0013) {                                  /* RegisterInterruptRelayQueue: evento -> hilo 0 y memoria compartida */
            gsp.event = hidx(w[2]);
            gsp.shmem = knew(O_MEMBLOCK, 0);
            gsp.on = 1; gsp.next = ktick + VBLANK_TICKS;
            REPLY(0x00130082u); p32(cb + 8, 0); p32(cb + 12, 0); p32(cb + 16, gsp.shmem);
            return;
        }
        if (op == 0x0014) { gsp.on = 0; REPLY(0x00140040u); return; }
        if (op == 0x000C) { REPLY(0x000C0040u); gx_run_queue(); return; }          /* TriggerCmdReqQueue */
        /* derechos, caches, LCD forzado a negro y registros del LCD: no hay hardware que tocar */
        if (op == 0x0001 || op == 0x0002 || op == 0x0005 || op == 0x0008 || op == 0x0009 || op == 0x000B ||
            op == 0x0016 || op == 0x0017 || op == 0x001E || op == 0x001F) { REPLY((op << 16) | 0x40u); return; }
        if (op == 0x0018) { REPLY(0x00180240u); for (int i = 0; i < 8; i++) p32(cb + 8 + 4 * i, 0); return; }   /* ImportDisplayCaptureInfo */
    }
    if (svc_id == SV_PTM) {                                  /* consola antigua: ningun ajuste de New 3DS */
        if (hdr == 0x040A0000u) { REPLY(0x040A0080u); p32(cb + 8, 0); return; }
        if ((hdr >> 16) == 0x0818u) { REPLY((hdr & 0xFFFF0000u) | 0x40u); return; }
    }
    if (svc_id == SV_HID) {
        if (hdr == 0x000A0000u) {                                                           /* GetIPCHandles: memoria compartida + 5 eventos */
            REPLY(0x000A0047u); p32(cb + 8, 0x14000000u);
            hidm.shmem = knew(O_MEMBLOCK, 0);
            p32(cb + 12, hidm.shmem);
            for (int i = 0; i < 5; i++) { u32 h = knew(O_EVENT, 0); if (i < 2) hidm.ev[i] = hidx(h); p32(cb + 16 + 4 * i, h); }
            return;
        }
        if (hdr == 0x00110000u || hdr == 0x00120000u) { REPLY((hdr & 0xFFFF0000u) | 0x40u); return; }
    }
    if (svc_id == SV_FS && fs_user_ipc(hdr, cb)) return;
    if (svc_id == SV_DSP && dsp_ipc(hdr, cb)) return;
    if ((svc_id == SV_FILE || svc_id == SV_DIR) && k_slot >= 0 && (svc_id == SV_FILE ? fs_file_ipc : fs_dir_ipc)(k_slot, hdr, cb)) return;
#undef REPLY
    {
        static const char *nm[] = { "?", "srv:", "APT", "hid", "fs", "ptm", "gsp", "?", "archivo", "directorio", "dsp" };
        char m[96];
        snprintf(m, sizeof m, "orden IPC sin implementar: %s 0x%08x", nm[svc_id > SV_DSP ? 0 : svc_id], hdr);
        kerr(m);
    }
}

static int k_svc_ext(u32 n, u32 *R) {
    int cur = kcur;
    switch (n) {
    case 0x1E: R[0] = RES_OK; R[1] = knew(O_MEMBLOCK, 0); return 1;           /* CreateMemoryBlock */
    case 0x1F: {                                                              /* MapMemoryBlock: r0 bloque, r1 direccion */
        if (R[1] >= MAP_BASE && R[1] < MAP_BASE + g_map_sz && R[1] + 0x2000u > kmap_hi) kmap_hi = R[1] + 0x2000u;
        if (gsp.shmem && R[0] == gsp.shmem) { gsp.addr = R[1]; k_zero(R[1], 0x1000); }
        if (hidm.shmem && R[0] == hidm.shmem) { hidm.addr = R[1]; k_zero(R[1], 0x2b0); }
        R[0] = RES_OK; return 1;
    }
    case 0x20: R[0] = RES_OK; return 1;                                       /* UnmapMemoryBlock */
    case 0x02: {                                                              /* QueryMemory r2 -> base, tamano, permisos, estado, flags */
        u32 a = R[2];
        if (a < MAP_BASE || a >= LIN_BASE) { kerr("QueryMemory fuera de la ventana compartida"); return 1; }
        u32 base = a < kmap_hi ? MAP_BASE : kmap_hi, end = a < kmap_hi ? kmap_hi : LIN_BASE;
        R[0] = RES_OK; R[1] = base; R[2] = end - base; R[3] = a < kmap_hi ? 3u : 0u; R[4] = a < kmap_hi ? 11u : 0u; R[5] = 0;
        return 1;
    }
    case 0x21: R[0] = RES_OK; R[1] = knew(O_ARB, 0); return 1;                /* CreateAddressArbiter */
    case 0x22: k_arbitrate(R); return 1;
    case 0x25: k_waitn(R); return 1;
    case 0x27: {                                                              /* DuplicateHandle: r1 original */
        int o = hidx(R[1]);
        if (o < 0) { R[0] = R_INVALID_HANDLE; return 1; }
        kobj[o].refs++;
        R[0] = RES_OK; R[1] = hdl(o);
        return 1;
    }
    case 0x2D: {                                                              /* ConnectToPort: r1 nombre */
        u8 *p = k_xl(R[1], 5, 0);
        if (!p || memcmp(p, "srv:", 5) != 0) { kerr("ConnectToPort: solo existe srv:"); return 1; }
        R[0] = RES_OK; R[1] = knew(O_SESSION, SV_SRV);
        return 1;
    }
    case 0x32: {                                                              /* SendSyncRequest */
        int o = hidx(R[0]);
        if (o < 0 || kobj[o].type != O_SESSION) { R[0] = R_INVALID_HANDLE; return 1; }
        k_slot = (int)kobj[o].count - 1;                                      /* archivo o directorio abierto */
        k_ipc(kobj[o].reset, kobj[cur].cpu.tls + 0x80u);
        R[0] = RES_OK;
        return 1;
    }
    case 0x38: R[0] = RES_OK; R[1] = knew(O_RESLIMIT, 0); return 1;           /* GetResourceLimit */
    case 0x39: case 0x3A: {                                                   /* valores limite / actuales: r0 salida, r2 nombres, r3 n */
        u32 nm;
        for (u32 i = 0; i < R[3] && i < 16; i++) {
            if (!g32(R[2] + 4 * i, &nm)) { R[0] = R_BADARG; return 1; }
            u32 v = 0;
            if (nm == 1) v = n == 0x39 ? K_COMMIT_LIMIT : 0;                  /* 1 = memoria comprometida */
            else { kerr("GetResourceLimit: recurso sin implementar"); }
            p32(R[0] + 8 * i, v); p32(R[0] + 8 * i + 4, 0);
        }
        R[0] = RES_OK;
        return 1;
    }
    }
    return 0;
}

static void k_svc(u32 n) {
    if (k_trace) fprintf(stderr, "svc 0x%02x hilo %d r0=%08x r1=%08x r2=%08x r3=%08x lr=%08x\n", n, kcur, kobj[kcur].cpu.R[0], kobj[kcur].cpu.R[1], kobj[kcur].cpu.R[2], kobj[kcur].cpu.R[3], kobj[kcur].cpu.R[14]);
    Cpu *c = &kobj[kcur].cpu;
    u32 *R = c->R;
    int cur = kcur;
    switch (n) {
    case 0x01: {                                              /* ControlMemory: r0 op, r1 addr0, r2 addr1, r3 size */
        u32 op = R[0] & 0xFFFFu, a0 = R[1], size = (R[3] + 0xFFFu) & ~0xFFFu;
        if (R[0] & 0x10000u) {                                /* memoria lineal: reserva creciente en LIN_BASE */
            if (op == 3 && !a0 && g_lin_sz && size <= g_lin_sz - KFONT_SZ - klin_commit) { R[1] = LIN_BASE + klin_commit; klin_commit += size; k_zero(R[1], size); R[0] = RES_OK; }
            else if (op == 1) { R[0] = RES_OK; R[1] = a0; }
            else R[0] = R_NOMEM;
            break;
        }
        if (op == 3) {
            u32 base = a0 ? a0 : GRAM_T + kheap_commit;
            if (base < kheap_lo || size > kheap_hi - kheap_lo || base > kheap_hi - size) { R[0] = R_NOMEM; break; }
            if (base - GRAM_T + size > kheap_commit) kheap_commit = base - GRAM_T + size;
            k_zero(base, size);
            R[0] = RES_OK; R[1] = base;
        } else if (op == 1) { R[0] = RES_OK; R[1] = a0; }
        else { kunknown(0x100000 | op); R[0] = R_BADARG; }
        break;
    }
    case 0x03: kexit = 1; break;                                /* ExitProcess */
    case 0x08: {                                              /* CreateThread: r0 prio, r1 entry, r2 arg, r3 stack_top */
        int slot = -1;
        for (int i = 0; i < K_MAXTHR; i++) if (!kslot_used[i]) { slot = i; break; }
        int t = slot < 0 ? -1 : kalloc_obj(O_THREAD);
        if (t < 0) { R[0] = R_NOMEM; break; }
        KObj *x = &kobj[t];
        kslot_used[slot] = 1; x->tslot = slot; x->tid = knext_tid++; x->prio = (s32)R[0];
        memset(&x->cpu, 0, sizeof x->cpu);
        x->cpu.R[0] = R[2]; x->cpu.R[13] = R[3]; x->cpu.R[14] = EXIT_THR_TRAMP; x->cpu.R[15] = R[1];
        x->cpu.tls = ktls_base + (u32)slot * K_TLS_SZ;
        k_zero(x->cpu.tls, K_TLS_SZ);
        k_ready(t);
        R[0] = RES_OK; R[1] = hdl(t);
        break;
    }
    case 0x09: {                                              /* ExitThread */
        kobj[cur].tstate = T_DEAD;
        k_wake(cur);
        if (kobj[cur].detached) k_free_obj(cur);
        break;
    }
    case 0x0A: {                                              /* SleepThread: r1:r0 ns */
        s64 ns = (s64)(((u64)R[1] << 32) | R[0]);
        if (ns <= 0) kobj[cur].seq = ++kseq;                  /* ceder el turno */
        else { k_block(cur, T_SLEEP, -1, ns); }
        break;
    }
    case 0x13: {                                              /* CreateMutex: r1 bloqueado al crear */
        int m = kalloc_obj(O_MUTEX);
        if (m < 0) { R[0] = R_NOMEM; break; }
        if (R[1] & 1) { kobj[m].owner = cur; kobj[m].count = 1; }
        R[0] = RES_OK; R[1] = hdl(m);
        break;
    }
    case 0x14: {                                              /* ReleaseMutex */
        int m = hidx(R[0]);
        if (m < 0 || kobj[m].type != O_MUTEX) { R[0] = R_INVALID_HANDLE; break; }
        if (kobj[m].owner != cur) { R[0] = R_BADARG; break; }
        if (--kobj[m].count == 0) { kobj[m].owner = -1; k_wake(m); }
        R[0] = RES_OK;
        break;
    }
    case 0x15: {                                              /* CreateSemaphore: r1 inicial, r2 maximo */
        int s = kalloc_obj(O_SEM);
        if (s < 0) { R[0] = R_NOMEM; break; }
        kobj[s].scount = (s32)R[1]; kobj[s].smax = (s32)R[2];
        R[0] = RES_OK; R[1] = hdl(s);
        break;
    }
    case 0x16: {                                              /* ReleaseSemaphore: r1 sem, r2 cantidad -> r1 cuenta previa */
        int s = hidx(R[1]);
        if (s < 0 || kobj[s].type != O_SEM) { R[0] = R_INVALID_HANDLE; break; }
        s32 add = (s32)R[2], prev = kobj[s].scount;
        if (add < 0 || prev + add > kobj[s].smax) { R[0] = R_BADARG; break; }
        kobj[s].scount += add;
        k_wake(s);
        R[0] = RES_OK; R[1] = (u32)prev;
        break;
    }
    case 0x17: {                                              /* CreateEvent: r1 tipo de reinicio */
        int e = kalloc_obj(O_EVENT);
        if (e < 0) { R[0] = R_NOMEM; break; }
        kobj[e].reset = (int)(R[1] & 3);
        R[0] = RES_OK; R[1] = hdl(e);
        break;
    }
    case 0x18: case 0x19: {                                   /* SignalEvent / ClearEvent */
        int e = hidx(R[0]);
        if (e < 0 || kobj[e].type != O_EVENT) { R[0] = R_INVALID_HANDLE; break; }
        if (n == 0x18) { kobj[e].sig = 1; k_wake(e); if (kobj[e].reset == 2) kobj[e].sig = 0; }
        else kobj[e].sig = 0;
        R[0] = RES_OK;
        break;
    }
    case 0x23: {                                              /* CloseHandle */
        int o = hidx(R[0]);
        if (o < 0 || R[0] == PSEUDO_THREAD) { R[0] = R_INVALID_HANDLE; break; }
        if (kobj[o].refs > 0) kobj[o].refs--;
        else if (kobj[o].type == O_THREAD && kobj[o].tstate != T_DEAD) kobj[o].detached = 1;
        else k_free_obj(o);
        R[0] = RES_OK;
        break;
    }
    case 0x24: {                                              /* WaitSynchronization1: r0 handle, r3:r2 ns */
        int o = hidx(R[0]);
        if (o < 0) { R[0] = R_INVALID_HANDLE; break; }
        s64 ns = (s64)(((u64)R[3] << 32) | R[2]);
        if (obj_signaled(o, cur)) { obj_acquire(o, cur); R[0] = RES_OK; }
        else if (ns == 0) R[0] = R_TIMEOUT;
        else k_block(cur, T_WAIT, o, ns);
        break;
    }
    case 0x28: {                                              /* GetSystemTick */
        u64 t = ktick;
        R[0] = (u32)t; R[1] = (u32)(t >> 32);
        break;
    }
    case 0x35: R[0] = RES_OK; R[1] = 1; break;                    /* GetProcessId */
    case 0x37: {                                              /* GetThreadId: r1 hilo */
        int t = hidx(R[1]);
        if (t < 0 || kobj[t].type != O_THREAD) { R[0] = R_INVALID_HANDLE; break; }
        R[0] = RES_OK; R[1] = kobj[t].tid;
        break;
    }
    case 0x0B: {                                              /* GetThreadPriority: r1 hilo */
        int t = hidx(R[1]);
        if (t < 0 || kobj[t].type != O_THREAD) { R[0] = R_INVALID_HANDLE; break; }
        R[0] = RES_OK; R[1] = (u32)kobj[t].prio;
        break;
    }
    case 0x0C: {                                              /* SetThreadPriority: r0 hilo, r1 prioridad */
        int t = hidx(R[0]);
        if (t < 0 || kobj[t].type != O_THREAD) { R[0] = R_INVALID_HANDLE; break; }
        kobj[t].prio = (s32)R[1]; R[0] = RES_OK;
        break;
    }
    case 0x11: R[0] = 0; break;                                 /* GetCurrentProcessorNumber */
    case 0x3C:                                                 /* Break */
        snprintf(kmsg, sizeof kmsg, "svcBreak(%u) en pc=0x%08x", R[0], R[15] - 4);
        kfail = 1; kexit = 1;
        break;
    case 0x3D: {                                              /* OutputDebugString: r0 direccion, r1 longitud */
        u32 len = R[1] > 512 ? 512 : R[1];
        u8 *p = k_xl(R[0], len, 0);
        if (!p) { R[0] = R_BADARG; break; }
        klogf((const char *)p, len);
        if (len == 0 || p[len - 1] != '\n') klogf("\n", 1);
        break;
    }
    default:
        if (k_svc_ext(n, R)) break;
        kunknown(n);
        R[0] = R_INVALID_SVC;
        break;
    }
}

/* ---- maquinas: referencia (interprete) y traductor ---- */
static struct { Cpu s; u32 pc; u64 steps; } rm;
static u32 jpc;
static void ref_get(Cpu *c) { *c = rm.s; c->R[15] = rm.pc; }
static void ref_set(const Cpu *c) { rm.s = *c; rm.pc = c->R[15]; rm.s.stop = 0; }
static void jit_get(Cpu *c) {
    memset(c, 0, sizeof *c);
    for (u32 i = 0; i < 15; i++) c->R[i] = r32(h_ctx - OFF_GREG + 4 * i);
    c->R[15] = jpc;
    c->nzcv = r32(h_ctx - OFF_FLAGS) >> 28;
    for (u32 i = 0; i < 32; i++) c->S[i] = r32(h_ctx - OFF_VFP + 4 * i);
    c->fpscr = r32(h_ctx - OFF_VFP + 0x80);
    c->tls = r32(h_ctx - OFF_TLS);
    c->excl = r32(h_ctx - OFF_EXCL);
    c->ge = (r32(h_ctx - OFF_GE) >> 16) & 15;
}
static void jit_set(const Cpu *c) {
    for (u32 i = 0; i < 15; i++) w32(h_ctx - OFF_GREG + 4 * i, c->R[i]);
    jpc = c->R[15];
    w32(h_ctx - OFF_FLAGS, c->nzcv << 28);
    for (u32 i = 0; i < 32; i++) w32(h_ctx - OFF_VFP + 4 * i, c->S[i]);
    w32(h_ctx - OFF_VFP + 0x80, c->fpscr);
    w32(h_ctx - OFF_TLS, c->tls);
    w32(h_ctx - OFF_EXCL, c->excl);
    w32(h_ctx - OFF_GE, c->ge << 16);
}
static u8 *xl_jit(u32 a, u32 size, int wr) {
    (void)wr;
    { u32 o = ram_off(a, size); if (o != ~0u) return P(h_ram + o); }
    if (a >= GCODE_T && a - GCODE_T + size <= GCODE_SZ) return P(h_gcode + (a - GCODE_T));
    return NULL;
}

#define K_ENV_OFF 0x2000u                        /* tras los 16 bloques TLS, bajo la pila principal */
#define K_ENV_SZ  0x400u
static u32 g3_argoff;                            /* 1 si el ejecutable tiene la cabecera _prm de libctru */
static void k_reset(void) {
    memset(kobj, 0, sizeof kobj);
    memset(kslot_used, 0, sizeof kslot_used);
    kcur = 0; kexit = 0; kfail = 0; ktick = 0; kseq = 0; kwseq = 0; knext_tid = 1; ksvc_n = 0; kunk_n = 0;
    klog_n = 0; kmsg[0] = 0; dsp_reset(); fs_reset(); klin_commit = 0; kapt_param = 0; pica_reset(); memset(&gsp, 0, sizeof gsp); gsp.event = -1; memset(&hidm, 0, sizeof hidm); hidm.ev[0] = hidm.ev[1] = -1; kmap_hi = MAP_BASE; kapt_resume = -1; k_trace = getenv("KTRACE") != NULL;
    kheap_lo = GRAM_T; kheap_hi = GRAM_T + g_ram_sz - K_RESERVED; kheap_commit = 0;
    ktls_base = GRAM_T + g_ram_sz - K_RESERVED;
}
/* crea el hilo principal con el punto de entrada del programa */
static void k_start_main(u32 entry) {
    int t = kalloc_obj(O_THREAD);
    KObj *x = &kobj[t];
    kslot_used[0] = 1; x->tslot = 0; x->tid = knext_tid++; x->prio = 0x30;
    memset(&x->cpu, 0, sizeof x->cpu);
    x->cpu.R[13] = GRAM_T + g_ram_sz - 0x100u;
    x->cpu.R[14] = EXIT_PROC_TRAMP;
    x->cpu.R[15] = entry;
    x->cpu.tls = ktls_base;
    k_ready(t);
    kcur = t;
}

static int ref_resume(u32 *imm) {
    rm.s.stop = 0;
    while (!rm.s.stop) {
        if (++rm.steps > 2000000000ull) ifail("el programa no termina", rm.pc, 0);
        rm.pc = rstep(&rm.s, rm.pc);
    }
    *imm = rm.s.svc;
    return 1;
}
static int jit_resume(u32 *imm) {
    jit_run(jpc);
    u32 reason = r32(h_ctx - OFF_STOPR), arg = r32(h_ctx - OFF_STOPA), spc = r32(h_ctx - OFF_STOPPC);
    if (reason == 1) { *imm = arg; jpc = (spc & 1) ? spc + 2 : spc + 4; return 1; }
    if (reason == 2) snprintf(kmsg, sizeof kmsg, "instruccion no soportada por el traductor 0x%08x en pc=0x%08x", arg, spc);
    else snprintf(kmsg, sizeof kmsg, "parada inesperada del traductor: motivo %u, argumento 0x%08x, pc=0x%08x", reason, arg, spc);
    kfail = 1;
    return 0;
}

/* ejecuta el proceso hasta que termina; devuelve 0 si fue bien */
static int k_run(int jit) {
    fs_overlay = !jit;
    if (!jit) {
        km.get = ref_get; km.set = ref_set; k_xl = xl_ref;
        if_active = 1;
        if (setjmp(if_jmp)) { if_active = 0; snprintf(kmsg, sizeof kmsg, "la referencia no puede ejecutarlo: %s", if_msg); return 1; }
    } else {
        km.get = jit_get; km.set = jit_set; k_xl = xl_jit;
    }
    if (g_cfg_sz) {                                            /* valores de una 3DS antigua con firmware reciente */
        u8 *cf = k_xl(CFG_BASE, CFG_SZ, 1);
        if (cf) {
            memset(cf, 0, CFG_SZ);
            cf[0x02] = 58; cf[0x03] = 2;                      /* version del kernel 2.58 */
            wrle32(cf + 0x40, 0x04000000u);                  /* memoria para aplicaciones */
            cf[0x1004] = 1;                                   /* plataforma: CTR */
        }
    }
    if (g3_argoff) {                                          /* lista de servicios vacia y argv[0] */
        u8 *p = k_xl(ktls_base + K_ENV_OFF, K_ENV_SZ, 1);
        if (p) {
            memset(p, 0, K_ENV_SZ);
            wrle32(p + 4, 1);
            snprintf((char *)p + 8, K_ENV_SZ - 8, "sdmc:%s", fs_self_v);
        }
    }
    km.set(&kobj[kcur].cpu);
    while (!kexit && !kfail) {
        u32 imm = 0;
        if (jit) { if (!jit_resume(&imm)) break; }
        else ref_resume(&imm);
        ksvc_n++;
        km.get(&kobj[kcur].cpu);
        kobj[kcur].cpu.excl = 0;
        k_svc(imm);
        ktick += SVC_TICKS;
        if (kexit || kfail) break;
        k_schedule();
        if (kexit || kfail) break;
        km.set(&kobj[kcur].cpu);
    }
    if_active = 0;
    return kfail ? 1 : 0;
}

/* ---------------------------------------------------------------------
 *  Cargador .3dsx
 * --------------------------------------------------------------------- */
static u32 al4k(u32 v) { return (v + 0xFFFu) & ~0xFFFu; }
static u32 g3_data_lo, g3_data_hi, g3_entry;
static int load_3dsx(const char *path) {
    static u8 buf[4u * 1024 * 1024];               /* codigo y reubicaciones; el RomFS se lee luego con fs: */
    FILE *f = fopen(path, "rb");
    if (!f) { printf("no puedo abrir %s\n", path); return 0; }
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (n < 32 || memcmp(buf, "3DSX", 4) != 0) { printf("%s: no es un .3dsx\n", path); return 0; }
    u32 hsz = rdle16(buf + 4), rsz = rdle16(buf + 6);
    u32 sz[3] = { rdle32(buf + 0x10), rdle32(buf + 0x14), rdle32(buf + 0x18) }, bss = rdle32(buf + 0x1C);
    if (hsz < 32 || rsz < 8 || bss > sz[2] || hsz + 3u * rsz > n) { printf("%s: cabecera .3dsx no valida\n", path); return 0; }
    u32 dfile = sz[2] - bss;
    u32 a[3] = { GCODE_T, 0, 0 };
    a[1] = a[0] + al4k(sz[0]); a[2] = a[1] + al4k(sz[1]);
    u32 end = a[2] + al4k(sz[2]);
    if (end > EXIT_PROC_TRAMP) { printf("%s: no cabe en la region de codigo (%u KB)\n", path, (end - GCODE_T) >> 10); return 0; }
    u32 off[3] = { hsz + 3u * rsz, 0, 0 };
    off[1] = off[0] + sz[0]; off[2] = off[1] + sz[1];
    u32 relo = off[2] + dfile;
    if (relo > n) { printf("%s: segmentos truncados\n", path); return 0; }
    memset(gcode_mem, 0, end - GCODE_T);
    memcpy(gcode_mem + (a[0] - GCODE_T), buf + off[0], sz[0]);
    memcpy(gcode_mem + (a[1] - GCODE_T), buf + off[1], sz[1]);
    memcpy(gcode_mem + (a[2] - GCODE_T), buf + off[2], dfile);
    u32 cut1 = al4k(sz[0]), cut2 = cut1 + al4k(sz[1]);
    u32 rp = relo;
    for (int s = 0; s < 3; s++) {
        u32 cnt[2] = { rdle32(buf + hsz + (u32)s * rsz), rdle32(buf + hsz + (u32)s * rsz + 4) };
        u32 words = sz[s] / 4;
        u8 *seg = gcode_mem + (a[s] - GCODE_T);
        for (int tt = 0; tt < 2; tt++) {
            u32 pos = 0;
            for (u32 i = 0; i < cnt[tt]; i++, rp += 4) {
                if (rp + 4 > n) { printf("%s: tabla de reubicaciones truncada\n", path); return 0; }
                pos += rdle16(buf + rp);
                u32 patch = rdle16(buf + rp + 2);
                for (u32 k = 0; k < patch && pos < words; k++, pos++) {
                    u32 v = rdle32(seg + 4 * pos), t;
                    if (v < cut1) t = a[0] + v; else if (v < cut2) t = a[1] + v - cut1; else t = a[2] + v - cut2;
                    if (tt == 0) { if (v >> 28) { printf("%s: reubicacion absoluta con valor no valido 0x%08x\n", path, v); return 0; } }
                    else t = t - (a[s] + 4 * pos);
                    wrle32(seg + 4 * pos, t);
                }
            }
        }
    }
    wrle32(gcode_mem + (EXIT_PROC_TRAMP - GCODE_T), 0xEF000003u);        /* svc 3 */
    wrle32(gcode_mem + (EXIT_THR_TRAMP - GCODE_T), 0xEF000009u);         /* svc 9 */
    gcode_dirty = EXIT_THR_TRAMP + 4 - GCODE_T;
    g3_entry = a[0]; g3_data_lo = a[2]; g3_data_hi = end;
    fs_setup(path);
    g3_argoff = sz[0] >= 0x20 && !memcmp(gcode_mem + 4, "_prm", 4);
    if (g3_argoff) {                                /* como el Homebrew Launcher: __service_ptr y __system_arglist */
        u32 env = GRAM_T + g_ram_sz - K_RESERVED + K_ENV_OFF;
        wrle32(gcode_mem + 0x08, env);
        wrle32(gcode_mem + 0x18, env + 4);
    }
    return 1;
}

static int vid_wanted;
static int run_3dsx_case(const char *label, const char *path) {
    static u8 ref_ram[GRAM_MAX], ref_code[GCODE_SZ], pristine[GCODE_SZ];
    memcpy(gcode_mem, gcode_base, gcode_dirty);
    gcode_dirty = 0;
    if (!load_3dsx(path)) return 1;
    u32 used = gcode_dirty;
    memcpy(pristine, gcode_mem, used);
    sync_code(used);

    const char *lv = getenv("LIVE");
    live = vid_wanted && lv && *lv == '1';
    static char rlog[K_LOGSZ]; int rlog_n = 0, rexit = 0; u32 rsvc = 0, runk_n = 0, runk[8]; u64 rtick = 0; char rmsg[240] = "";
    int rbad = 0;
    if (!live) {                                  /* en modo interactivo la referencia no recibiria la misma entrada */
    /* referencia */
    memset(gram, 0, RAM_TOT);
    g_cw_lo = g3_data_lo; g_cw_hi = g3_data_hi;
    xl = xl_ref; host_mode = 0;
    k_reset();
    k_start_main(g3_entry);
    memset(&rm, 0, sizeof rm);
    dsp_to_host = 0;                                          /* el sonido solo lo da el traductor */
    rbad = k_run(0);
    g_cw_lo = g_cw_hi = 0;
    rlog_n = klog_n;
    memcpy(rlog, klog, (size_t)klog_n);
    rsvc = ksvc_n; rtick = ktick; rexit = kexit;
    memcpy(rmsg, kmsg, sizeof rmsg);
    runk_n = kunk_n; memcpy(runk, kunk, sizeof runk);
    memcpy(ref_ram, gram, RAM_TOT);
    memcpy(ref_code, gcode_mem, used);
    memcpy(gcode_mem, pristine, used);                                  /* el traductor parte de los datos originales */
    sync_code(used);

    }

    /* traductor */
    jit_reset();
    memset(P(h_ram), 0, RAM_TOT);
    for (u32 i = 0; i < 16; i++) w32(h_ctx - OFF_GREG + 4 * i, 0);
    w32(h_ctx - OFF_FLAGS, 0);
    k_reset();
    k_start_main(g3_entry);
    if (vid_wanted) vid_start();
    unsigned alarm_old = g_alarm;
    if (live) { g_alarm = 0; in_open(); }
    dsp_to_host = 1;
    au_open(live);
    int sbad = k_run(1);
    au_close();
    vid_stop();
    g_alarm = alarm_old;
    if (live) printf("entrada: %u paquetes del visor\n", in.packets);

    int bad = 0;
    if (rbad) { printf("[%s] %s: la referencia falla: %s\n", label, path, rmsg); bad = 1; }
    if (sbad) { printf("[%s] %s: el traductor falla: %s\n", label, path, kmsg); bad = 1; }
    if (!bad && !live) {
        if (rlog_n != klog_n || memcmp(rlog, klog, (size_t)klog_n) != 0) { printf("[%s] %s: la salida de depuracion difiere\n", label, path); bad = 1; }
        if (rsvc != ksvc_n || rtick != ktick || rexit != kexit) { printf("[%s] %s: difiere el estado del kernel (svc %u/%u, ticks %llu/%llu)\n", label, path, rsvc, ksvc_n, (unsigned long long)rtick, (unsigned long long)ktick); bad = 1; }
        if (memcmp(ref_ram, P(h_ram), RAM_TOT) != 0) {
            for (u32 i = 0; i < RAM_TOT; i++)
                if (ref_ram[i] != P(h_ram)[i]) { printf("[%s] %s: la RAM difiere en guest 0x%08x (esperado %02x, obtenido %02x)\n", label, path, GRAM_T + i, ref_ram[i], P(h_ram)[i]); break; }
            bad = 1;
        }
        if (memcmp(ref_code + (g3_data_lo - GCODE_T), P(h_gcode) + (g3_data_lo - GCODE_T), g3_data_hi - g3_data_lo) != 0) {
            printf("[%s] %s: los datos del programa difieren\n", label, path);
            bad = 1;
        }
    }
    if (runk_n || kunk_n) {
        printf("[%s] %s: llamadas al sistema sin implementar:", label, path);
        for (u32 i = 0; i < kunk_n && i < 8; i++) printf(" 0x%x", kunk[i]);
        printf("\n");
        (void)runk;
        bad = 1;
    }
    if (strstr(klog, "FALLO")) { printf("[%s] %s: el programa informa de un fallo\n", label, path); bad = 1; }
    printf("[%s] %s: salida del guest:\n", label, path);
    for (int i = 0, st = 0; i < klog_n; i++) {
        if (i == st) printf("    | ");
        putchar(klog[i]);
        if (klog[i] == '\n') st = i + 1;
    }
    if (pica.draws) printf("[%s] %s: GPU: %u dibujos, %u triangulos, %u pixeles\n", label, path, pica.draws, pica.tris, pica.pixels);
    if (pica.draws && gsp.n) printf("[%s] %s: GPU por VBlank: dibujo %.2f ms, rellenos %.2f ms, copias %.2f ms\n", label, path, pica.us_list / 1000.0 / gsp.n, pica.us_fill / 1000.0 / gsp.n, pica.us_copy / 1000.0 / gsp.n);
    if (gsp.scr[0].frames || gsp.scr[1].frames) {
        printf("[%s] %s: pantallas presentadas %u/%u, %u VBlank\n", label, path, gsp.scr[0].frames, gsp.scr[1].frames, gsp.n);
        if (getenv("DUMP")) { char nm[512]; snprintf(nm, sizeof nm, "%s-%s.bmp", getenv("DUMP"), label); k_xl = xl_jit; gsp_dump(nm); printf("[%s] pantallas volcadas en %s\n", label, nm); }
    }
    if (bad) return 1;
    unsigned nthr = 0;
    for (int i = 0; i < K_MAXOBJ; i++) if (kobj[i].type == O_THREAD) nthr++;
    printf("[%s] %s: OK | svc %u, hilos creados %u, bloques traducidos %d, ticks virtuales %llu\n", label, path, ksvc_n, knext_tid - 1, nblocks, (unsigned long long)ktick);
    (void)nthr;
    return 0;
}

/* =====================================================================
 *  FUZZER THUMB (hito 8): instrucciones sueltas y programas con saltos, BL/BLX y cambios ARM<->Thumb
 * ===================================================================== */
enum { T_SHIFT, T_ADDSUB, T_IMM8, T_ALU, T_HI, T_LIT, T_LSREG, T_LSIMM, T_SPREL, T_ADDPC, T_SPADJ, T_PUSHPOP, T_LDM, T_EXT, T_N };
static const char *tname[T_N] = { "shift", "addsub", "imm8", "alu", "hi", "lit", "lsreg", "lsimm", "sprel", "addpc", "spadj", "pushpop", "ldm", "ext" };

/* genera una instruccion Thumb de 16 bits.  lim: los registros destino son < lim (8 en el fuzzer de instrucciones,
 * 5 en los programas); prog: restricciones de los programas (base fija r7, sin tocar sp/lr, sin push/pop) */
static u32 gen_t(int cls, int lim, int prog, u32 *setr, u32 *setv, int *nset) {
    u32 h = 0;
    *nset = 0;
    u32 rd = rn_((u32)lim), rs = rn_(8), rm = rn_(8);
    switch (cls) {
    case T_SHIFT: h = (rn_(3) << 11) | (rn_(32) << 6) | (rs << 3) | rd; break;
    case T_ADDSUB: h = 0x1800u | (rn_(2) << 10) | (rn_(2) << 9) | (rn_(8) << 6) | (rs << 3) | rd; break;
    case T_IMM8: h = 0x2000u | (rn_(4) << 11) | (rd << 8) | rn_(256); break;
    case T_ALU: h = 0x4000u | (rn_(16) << 6) | (rs << 3) | rd; break;
    case T_HI: {
        u32 op = rn_(3), rdx, rsx;
        for (;;) {
            if (prog) { rdx = rn_(10); if (rdx >= 5) rdx += 3; }               /* r0-r4, r8-r12 */
            else rdx = rn_(15);
            rsx = rn_(16);
            if (rdx < 8 && rsx < 8) continue;                                   /* bajo-bajo no es valido en ARMv4T */
            if (rdx == 15) continue;
            break;
        }
        h = 0x4400u | (op << 8) | ((rdx >> 3) << 7) | (rsx << 3) | (rdx & 7);
        break;
    }
    case T_LIT: h = 0x4800u | (rd << 8) | rn_(256); break;
    case T_LSREG: {
        u32 op = rn_(8);
        while (rm == rs) rm = rn_(8);
        h = 0x5000u | (op << 9) | (rm << 6) | (rs << 3) | rd;
        SET(rs, rbase());
        SET(rm, rn_(64) * 4 + ((op == 2 || op == 3 || op == 6) ? rn_(4) : 0));
        break;
    }
    case T_LSIMM: {
        u32 k = rn_(3), l = rn_(2);
        if (prog) rs = 7; else SET(rs, rbase());
        h = (k == 0 ? 0x6000u : k == 1 ? 0x7000u : 0x8000u) | (l << 11) | (rn_(32) << 6) | (rs << 3) | rd;
        break;
    }
    case T_SPREL:
        h = 0x9000u | (rn_(2) << 11) | (rd << 8) | rn_(256);
        if (!prog) SET(13, rbase());
        break;
    case T_ADDPC: h = 0xA000u | (rn_(2) << 11) | (rd << 8) | rn_(256); break;
    case T_SPADJ: h = 0xB000u | (rn_(2) << 7) | rn_(128); break;
    case T_PUSHPOP: {
        u32 l = rn_(2), list;
        list = rn_(256);
        u32 extra = l ? 0 : rn_(2);                                             /* pop {pc} se prueba en los programas */
        if (!list && !extra) list = 1u << rn_(8);
        h = 0xB400u | (l << 11) | (extra << 8) | list;
        SET(13, rbase() + 0x100u);
        break;
    }
    case T_LDM: {
        u32 l = rn_(2), rb = prog ? 7 : rn_(8), list = rn_(prog ? 31 : 255) + 1;
        if (prog && !l) list &= 31;
        if (!l) list &= ~(1u << rb);
        if (!list) list = 1u << (rb == 0 ? 1 : 0);
        if (prog) list &= 31;
        if (!list) list = 1;
        if (!prog) SET(rb, rbase());
        h = 0xC000u | (l << 11) | (rb << 8) | list;
        break;
    }
    default: {                                                                  /* ext / rev */
        if (rn_(2)) h = 0xB200u | (rn_(4) << 6) | (rs << 3) | rd;
        else { static const u32 ops[3] = { 0, 1, 3 }; h = 0xBA00u | (ops[rn_(3)] << 6) | (rs << 3) | rd; }
        break;
    }
    }
    return h & 0xFFFFu;
}

/* ---- una instruccion Thumb suelta ---- */
static void run_ref_t(const Trial *t, Out *o) {
    Cpu s;
    memset(&s, 0, sizeof s);
    memcpy(s.R, t->R, sizeof s.R); s.nzcv = t->nzcv;
    memset(gram, 0, g_ram_sz);
    memcpy(gram + WIN_LO, t->win, WIN_SZ);
    xl = xl_ref; host_mode = 0;
    tstep(&s, GPC + 2u * (t->w >> 16));
    memcpy(o->R, s.R, sizeof o->R); o->nzcv = s.nzcv;
    memcpy(o->win, gram + WIN_LO, WIN_SZ);
}
static void run_subject_t(const Trial *t, Out *o) {
    hn = 0;
    emit_prologue();
    u32 len, pc = GPC + 2u * (t->w >> 16), h2;
    memcpy(&h2, gcode_mem + (pc - GCODE_T) + 2, 2);
    h2 &= 0xFFFF;
    translate_thumb_one(t->w & 0xFFFF, h2, pc, &len);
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

static int fuzz_thumb(const char *label, u32 trials, u32 seed, int maxfail) {
    rs_ = (seed ? seed : 1) ^ 0x7B0Bu;
    u32 count[T_N] = { 0 }, fails[T_N] = { 0 };
    int total_fail = 0;
    static Trial t;
    static Out ref, got;
    for (u32 k = 0; k < trials && total_fail < maxfail; k++) {
        int cls = (int)rn_(T_N);
        u32 setr[4], setv[4];
        int nset;
        for (int i = 0; i < 15; i++) t.R[i] = rnd();
        t.R[15] = 0; t.nzcv = rnd() & 15;
        for (u32 i = 0; i < WIN_SZ; i += 4) { u32 v = rnd(); memcpy(t.win + i, &v, 4); }
        u32 h = gen_t(cls, 8, 0, setr, setv, &nset);
        for (int i = 0; i < nset; i++) t.R[setr[i]] = setv[i];
        t.cls = cls;
        t.w = h | (rn_(2) << 16);
        u32 pc = GPC + 2u * (t.w >> 16);
        u8 save[2];
        memcpy(save, gcode_mem + (pc - GCODE_T), 2);
        wrle16(gcode_mem + (pc - GCODE_T), h);
        run_ref_t(&t, &ref);
        run_subject_t(&t, &got);
        memcpy(gcode_mem + (pc - GCODE_T), save, 2);
        count[cls]++;
        int bad = 0;
        for (int i = 0; i < 15; i++) if (ref.R[i] != got.R[i]) bad = 1;
        if ((ref.nzcv & 15) != (got.nzcv & 15)) bad = 1;
        if (memcmp(ref.win, got.win, WIN_SZ) != 0) bad = 1;
        if (bad) {
            fails[cls]++; total_fail++;
            printf("[%s] DIFERENCIA Thumb en prueba %u, clase %s, instruccion 0x%04x (pc %s)\n", label, k, tname[cls], h, (t.w >> 16) ? "GPC+2" : "GPC");
            describe_regs("inicial ", t.R, t.nzcv);
            describe_regs("esperado", ref.R, ref.nzcv);
            describe_regs("obtenido", got.R, got.nzcv);
            for (u32 i = 0; i < WIN_SZ; i++)
                if (ref.win[i] != got.win[i]) { printf("  memoria difiere en guest 0x%08x: esperado %02x, obtenido %02x\n", GRAM_T + WIN_LO + i, ref.win[i], got.win[i]); break; }
        }
    }
    printf("[%s] Thumb, resultados por clase (pruebas / diferencias):", label);
    for (int i = 0; i < T_N; i++) printf(" %s %u/%u", tname[i], count[i], fails[i]);
    printf("\n[%s] Thumb: %s\n", label, total_fail ? "HAY DIFERENCIAS" : "TODO OK");
    return total_fail;
}

/* ---- programas Thumb aleatorios ---- */
static u16 th[1100];
static int tn;
static struct { int at, kind, ttype, tidx; } tfx[64];
static int ntfx;
static struct { int ttype, tidx; } tpool[16];
static int ntpool;
enum { F_BCOND, F_B, F_BL, F_BLX, F_LDRLIT };
enum { TG_BLOCK, TG_THUMB, TG_ARM };
static void temit(u32 h) { if (tn >= 1090) pfail("programa Thumb demasiado largo"); th[tn++] = (u16)h; }
static void tfix(int kind, int ttype, int tidx) {
    if (ntfx >= 63) pfail("demasiados saltos Thumb");
    tfx[ntfx].at = tn; tfx[ntfx].kind = kind; tfx[ntfx].ttype = ttype; tfx[ntfx].tidx = tidx; ntfx++;
}
static int tpool_add(int ttype, int tidx) {
    if (ntpool >= 15) pfail("demasiadas constantes");
    tpool[ntpool].ttype = ttype; tpool[ntpool].tidx = tidx; return ntpool++;
}
static int t_infn;
static void t_body(int n) {
    for (int i = 0; i < n; i++) {
        u32 sr[4], sv[4]; int ns;
        int cls;
        do { cls = (int)rn_(T_N); } while (cls == T_LSREG || cls == T_SPADJ || cls == T_PUSHPOP || (t_infn && cls == T_SPREL));
        temit(gen_t(cls, 5, 1, sr, sv, &ns));
    }
}
static void t_arm_fn(void) {
    int n = 1 + (int)rn_(4);
    static const u32 ops[] = { 0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15 };
    for (int i = 0; i < n; i++) {
        u32 op = ops[rn_(12)], s = rn_(2), c = rn_(4) ? (u32)AL : rcond(), rd = rn_(5), rn = (op == 13 || op == 15) ? 0 : rn_(5), w;
        if (rn_(2)) w = (c << 28) | 0x02000000u | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | rn_(256);
        else w = (c << 28) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | (rn_(32) << 7) | (rn_(4) << 5) | rn_(5);
        temit(w & 0xFFFF); temit(w >> 16);
    }
    temit(0xFF1E); temit(0xE12F);                                               /* bx lr */
}

static void gen_thumb_program(void) {
    tn = 0; ntfx = 0; ntpool = 0; t_infn = 0;
    int nb = 3 + (int)rn_(5), nt = 1 + (int)rn_(3), na = 1 + (int)rn_(2);
    int bstart[16];
    int blocks_fx_first[16];
    for (int b = 0; b < nb; b++) {
        bstart[b] = tn; blocks_fx_first[b] = ntfx;
        int kind = (int)rn_(9);
        if (kind == 3) {                                                         /* bucle contado con r5 */
            temit(0x2500u | (1 + rn_(5)));                                       /* movs r5,#n */
            int top = tn;
            t_body(1 + (int)rn_(3));
            temit(0x3D01);                                                       /* subs r5,#1 */
            temit(0xD100u | ((u32)(top - (tn + 2)) & 0xFF));                     /* bne top */
            continue;
        }
        t_body(1 + (int)rn_(5));
        switch (kind) {
        case 1: tfix(F_BCOND, TG_BLOCK, b + 2 > nb ? nb : b + 2); temit(0xD000u | (rn_(14) << 8)); break;
        case 2: tfix(F_B, TG_BLOCK, b + 2 > nb ? nb : b + 2); temit(0xE000); break;
        case 4: tfix(F_BL, TG_THUMB, (int)rn_((u32)nt)); temit(0xF000); temit(0xF800); break;
        case 5: tfix(F_BLX, TG_ARM, (int)rn_((u32)na)); temit(0xF000); temit(0xE800); break;
        case 6: {                                                                /* ldr r6,=funcion ; blx r6 */
            int th_ = (int)rn_(2);
            int p = tpool_add(th_ ? TG_THUMB : TG_ARM, (int)rn_((u32)(th_ ? nt : na)));
            tfix(F_LDRLIT, 0, p); temit(0x4E00); temit(0x47B0);
            break;
        }
        case 7: { int p = tpool_add(TG_BLOCK, b + 2 > nb ? nb : b + 2); tfix(F_LDRLIT, 0, p); temit(0x4E00); temit(0x4730); break; }   /* bx r6 */
        case 8: { int p = tpool_add(TG_BLOCK, b + 2 > nb ? nb : b + 2); tfix(F_LDRLIT, 0, p); temit(0x4E00); temit(0x46B7); break; }   /* mov pc,r6 */
        default: break;
        }
    }
    bstart[nb] = tn;
    temit(0xDF00u | rn_(256));                                                   /* svc */
    int poolat = (tn + 1) & ~1;                                                  /* halfwords; 4 bytes = 2 halfwords */
    while (tn < poolat) temit(0);
    int poolbase = tn;
    for (int i = 0; i < ntpool * 2; i++) temit(0);
    int tpos[4], apos[4];
    t_infn = 1;
    for (int f = 0; f < nt; f++) {
        tpos[f] = tn;
        int style = (int)rn_(3);
        if (style == 0) { t_body(1 + (int)rn_(4)); temit(0x4770); }              /* bx lr */
        else if (style == 1) { temit(0xB500); t_body(1 + (int)rn_(4)); temit(0xBD00); }               /* push {lr} ... pop {pc} */
        else { temit(0xB50F); t_body(1 + (int)rn_(3)); temit(0xBD0F); }                                      /* push {r0-r3,lr} ... pop {r0-r3,pc} */
    }
    t_infn = 0;
    while (tn & 1) temit(0);
    for (int f = 0; f < na; f++) { apos[f] = tn; t_arm_fn(); }
    /* resolver */
    for (int i = 0; i < ntfx; i++) {
        int at = tfx[i].at;
        u32 tgt;
        if (tfx[i].kind == F_LDRLIT) { tgt = 0; }
        else if (tfx[i].ttype == TG_BLOCK) tgt = (u32)bstart[tfx[i].tidx] * 2;
        else if (tfx[i].ttype == TG_THUMB) tgt = (u32)tpos[tfx[i].tidx] * 2;
        else tgt = (u32)apos[tfx[i].tidx] * 2;
        int from = at * 2;
        switch (tfx[i].kind) {
        case F_BCOND: { int off = ((int)tgt - (from + 4)) / 2; if (off < -128 || off > 127) pfail("bcond fuera de rango"); th[at] |= (u16)(off & 0xFF); break; }
        case F_B: { int off = ((int)tgt - (from + 4)) / 2; if (off < -1024 || off > 1023) pfail("b fuera de rango"); th[at] |= (u16)(off & 0x7FF); break; }
        case F_BL: case F_BLX: {
            int base = tfx[i].kind == F_BLX ? ((from + 4) & ~3) : from + 4;
            int off = ((int)tgt - base) / 2;
            th[at] = (u16)(0xF000 | ((off >> 11) & 0x7FF));
            th[at + 1] = (u16)((tfx[i].kind == F_BL ? 0xF800 : 0xE800) | (off & 0x7FF));
            break;
        }
        default: {
            int pb = (poolbase + 2 * tfx[i].tidx) * 2, imm = (pb - ((from + 4) & ~3)) / 4;
            if (imm < 0 || imm > 255) pfail("ldr literal fuera de rango");
            th[at] |= (u16)imm;
            break;
        }
        }
    }
    for (int p = 0; p < ntpool; p++) {
        u32 v;
        if (tpool[p].ttype == TG_BLOCK) v = GCODE_T + (u32)bstart[tpool[p].tidx] * 2 + 1;
        else if (tpool[p].ttype == TG_THUMB) v = GCODE_T + (u32)tpos[tpool[p].tidx] * 2 + 1;
        else v = GCODE_T + (u32)apos[tpool[p].tidx] * 2;
        th[poolbase + 2 * p] = (u16)v; th[poolbase + 2 * p + 1] = (u16)(v >> 16);
    }
    (void)blocks_fx_first;
}

static int fuzz_tprog(const char *label, u32 trials, u32 seed, int maxfail) {
    rs_ = (seed ? seed : 1) ^ 0x7B1Cu;
    int fails = 0;
    u64 tot_guest = 0, tot_blocks = 0;
    static Trial t;
    static Out ref, got;
    u32 saved = g_entry_pc;
    g_entry_pc = GCODE_T | 1u;
    for (u32 k = 0; k < trials && fails < maxfail; k++) {
        gen_state(&t);
        t.R[7] = rbase(); t.R[13] = GRAM_T + 0xB000u + rn_(0x100) * 4;
        gen_thumb_program();
        static u32 buf[600];
        memset(buf, 0, sizeof buf);
        memcpy(buf, th, (size_t)tn * 2);
        load_guest_code(buf, (tn + 1) / 2);
        u32 rsvc, reason, gsvc;
        u64 steps;
        if (getenv("TDEBUG")) { printf("prog %u:", k); for (int i = 0; i < tn; i++) printf(" %04x", th[i]); printf("\n"); fflush(stdout); }
        run_ref_prog(&t, &ref, &rsvc, &steps);
        run_subject_prog(&t, &got, &reason, &gsvc);
        tot_guest += steps; tot_blocks += (u64)nblocks;
        int bad = !same_out(&ref, &got) || reason != 1 || gsvc != rsvc;
        if (bad) {
            fails++;
            printf("[%s] DIFERENCIA en el programa Thumb %u (%d halfwords). parada: motivo %u (esperado 1), svc %u (esperado %u)\n", label, k, tn, reason, gsvc, rsvc);
            describe_regs("inicial ", t.R, t.nzcv);
            describe_regs("esperado", ref.R, ref.nzcv);
            describe_regs("obtenido", got.R, got.nzcv);
            if (reason != 1) printf("  pc de parada: 0x%08x\n", r32(h_ctx - OFF_STOPPC));
            printf("  programa:");
            for (int i = 0; i < tn; i++) printf(" %04x", th[i]);
            printf("\n");
        }
    }
    g_entry_pc = saved;
    printf("[%s] programas Thumb: %s | instrucciones guest ejecutadas %llu, bloques traducidos %llu\n", label, fails ? "HAY DIFERENCIAS" : "TODO OK", (unsigned long long)tot_guest, (unsigned long long)tot_blocks);
    return fails;
}

int main(int argc, char **argv) {
    u32 trials = 100000, ptrials = 20000, vtrials = 60000, strials = 60000, seed = 12345;
    static int only_native;
    int only = -1, native = 1, maxfail = 5, m_insn = 1, m_prog = 1, m_fib = 1, m_vfp = 1, m_sys = 1, m_thumb = 1, nelf = 0;
    const char *elfs[32], *x3dsx[32], *emit_path = NULL;
    int n3dsx = 0;
    double target = 1.0;
    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "--trials") && a + 1 < argc) trials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--ptrials") && a + 1 < argc) ptrials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--vtrials") && a + 1 < argc) vtrials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--strials") && a + 1 < argc) strials = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--seed") && a + 1 < argc) seed = (u32)atoi(argv[++a]);
        else if (!strcmp(argv[a], "--maxfail") && a + 1 < argc) maxfail = atoi(argv[++a]);
        else if (!strcmp(argv[a], "--no-native")) native = 0;
        else if (!strcmp(argv[a], "--only-native")) only_native = 1;
        else if (!strcmp(argv[a], "--elf") && a + 1 < argc && nelf < 32) elfs[nelf++] = argv[++a];
        else if (!strcmp(argv[a], "--3dsx") && a + 1 < argc && n3dsx < 32) x3dsx[n3dsx++] = argv[++a];
        else if (!strcmp(argv[a], "--emit-fib-elf") && a + 1 < argc) emit_path = argv[++a];
        else if (!strcmp(argv[a], "--mode") && a + 1 < argc) {
            ++a;
            m_insn = !strcmp(argv[a], "insn") || !strcmp(argv[a], "all");
            m_prog = !strcmp(argv[a], "prog") || !strcmp(argv[a], "all");
            m_fib = !strcmp(argv[a], "fib") || !strcmp(argv[a], "all");
            m_vfp = !strcmp(argv[a], "vfp") || !strcmp(argv[a], "all");
            m_sys = !strcmp(argv[a], "sys") || !strcmp(argv[a], "all");
            m_thumb = !strcmp(argv[a], "thumb") || !strcmp(argv[a], "all");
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
    printf("arm11jit7: puntero de %d bits, compilador %s\n", (int)(sizeof(void *) * 8), __VERSION__);
    if (!enc_selftest()) return 1;
    printf("autotest de codificaciones conocidas: OK\n");
    { u32 x = 0x9E3779B9u; for (u32 i = 0; i < GCODE_SZ; i += 4) { x = x * 1664525u + 1013904223u; memcpy(gcode_mem + i, &x, 4); } }
    memcpy(gcode_base, gcode_mem, GCODE_SZ);
    if (nelf || n3dsx) { m_insn = m_prog = m_fib = m_vfp = m_sys = m_thumb = 0; g_ram_sz = GRAM_SZ; g_alarm = 120; }
    if (n3dsx) { g_ram_sz = 0x600000u; g_lin_sz = 0x600000u + KFONT_SZ; g_map_sz = 0x100000u; g_cfg_sz = CFG_SZ; g_vram_sz = VRAM_SZ; }   /* un .3dsx real (libctru): heap, memoria lineal y ventana de memoria compartida */

    int bad = 0;
    (void)only_native;
    for (int pass = 0; pass < 2; pass++) {
        const char *label = pass ? "nativo" : "arnes";
#ifdef __arm__
        if (pass == 0 && only_native) continue;
        vid_wanted = pass == 1 || !native;
#else
        vid_wanted = 1;
#endif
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
        if (m_thumb) bad += fuzz_thumb(label, trials, seed, maxfail);
        if (m_prog || m_thumb || m_fib || nelf || n3dsx) jit_init();
        if (m_prog) bad += fuzz_prog(label, ptrials, seed, maxfail);
        if (m_thumb) bad += fuzz_tprog(label, ptrials, seed, maxfail);
        if (m_fib) bad += bench_fib(label, target);
        for (int i = 0; i < nelf; i++) bad += run_elf_case(label, elfs[i], target);
        for (int i = 0; i < n3dsx; i++) bad += run_3dsx_case(label, x3dsx[i]);
    }
    return bad ? 1 : 0;
}
