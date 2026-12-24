/*
 * arm11bench.c - microbenchmark de un interprete ARMv6 (subconjunto) con
 * dispatch "threaded" (goto computado) y decodificacion previa en cache.
 *
 * Objetivo: medir cuantos MIPS "guest" (instrucciones ARM emuladas por
 * segundo) puede sacar tu CPU. Es una COTA SUPERIOR de lo que daria un
 * interprete real de la 3DS: aqui no hay traduccion de memoria por paginas,
 * ni temporizacion de ciclos, ni Thumb, ni VFP, ni coprocesadores.
 *
 * Referencia aproximada (estimacion, no medida):
 *   - 3DS vieja: el nucleo de juego va a 268 MHz  -> ~200-270 MIPS guest
 *   - New 3DS:   nucleos a 804 MHz                -> ~600-800 MIPS guest
 *
 * Uso: ./bench [segundos_por_pasada]   (por defecto 1.0)
 * Compilar en PC para probar: gcc -O2 -o bench arm11bench.c
 * Compilar con -DCOUNT para validar el conteo de instrucciones.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;

#define MEM_SIZE (1u << 20)
#define MEM_MASK (MEM_SIZE - 1)
#define CODE_WORDS 64
#define IN_BASE 0x1000u
#define OUT_BASE 0x2000u
#define N_ELEMS 256u

static u8 mem[MEM_SIZE];

/* ---------- Identificadores de handler ---------- */
/* 0..15  : procesamiento de datos con operando inmediato (opcode 0..15)
 * 16..31 : procesamiento de datos con registro desplazado por inmediato */
enum { H_MUL = 32, H_LS, H_B, H_SWI, H_UNDEF, H_COUNT };

typedef struct {
    u32 imm;
    u8 op, cond, rd, rn;
    u8 rm, rs, sht, shi;
    u8 s, cs, u, p;
    u8 b, l, wb, ls_reg;
} Insn;

static Insn prog[CODE_WORDS];
static u32 code[CODE_WORDS];
static int code_len;

static u16 cmask[16];

static void init_cond(void) {
    for (int cond = 0; cond < 16; cond++) {
        u16 m = 0;
        for (int f = 0; f < 16; f++) {
            int N = (f >> 3) & 1, Z = (f >> 2) & 1, C = (f >> 1) & 1, V = f & 1;
            int p;
            switch (cond) {
            case 0: p = Z; break;
            case 1: p = !Z; break;
            case 2: p = C; break;
            case 3: p = !C; break;
            case 4: p = N; break;
            case 5: p = !N; break;
            case 6: p = V; break;
            case 7: p = !V; break;
            case 8: p = C && !Z; break;
            case 9: p = !C || Z; break;
            case 10: p = (N == V); break;
            case 11: p = (N != V); break;
            case 12: p = !Z && (N == V); break;
            case 13: p = Z || (N != V); break;
            case 14: p = 1; break;
            default: p = 0; break;
            }
            if (p) m |= (u16)(1u << f);
        }
        cmask[cond] = m;
    }
}

/* ---------- Desplazador del operando 2 (shift por inmediato) ---------- */
static inline u32 shift_imm_op(u32 v, u32 type, u32 n, u32 cin, u32 *cout) {
    switch (type) {
    case 0: /* LSL */
        if (n == 0) { *cout = cin; return v; }
        *cout = (v >> (32 - n)) & 1;
        return v << n;
    case 1: /* LSR (0 significa 32) */
        if (n == 0) { *cout = v >> 31; return 0; }
        *cout = (v >> (n - 1)) & 1;
        return v >> n;
    case 2: /* ASR (0 significa 32) */
        if (n == 0) { *cout = v >> 31; return (u32)((s32)v >> 31); }
        *cout = (v >> (n - 1)) & 1;
        return (u32)((s32)v >> n);
    default: /* ROR (0 significa RRX) */
        if (n == 0) { *cout = v & 1; return (cin << 31) | (v >> 1); }
        *cout = (v >> (n - 1)) & 1;
        return (v >> n) | (v << (32 - n));
    }
}

/* ---------- Decodificacion previa ---------- */
static void decode(u32 w, u32 idx, Insn *o) {
    memset(o, 0, sizeof *o);
    o->cond = (u8)(w >> 28);
    o->op = H_UNDEF;
    u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15;
    u32 top = (w >> 25) & 7;

    if ((w & 0x0FC000F0u) == 0x00000090u) { /* MUL / MLA */
        u32 d = (w >> 16) & 15, acc = (w >> 12) & 15, rs = (w >> 8) & 15;
        if (d == 15 || acc == 15 || rs == 15 || rm == 15) return;
        o->rd = (u8)d; o->rn = (u8)acc; o->rs = (u8)rs; o->rm = (u8)rm;
        o->s = (w >> 20) & 1;
        o->b = (w >> 21) & 1; /* A: acumular */
        o->op = H_MUL;
        return;
    }
    if (top == 0 || top == 1) { /* procesamiento de datos */
        u32 opc = (w >> 21) & 15, s = (w >> 20) & 1, isimm = (w >> 25) & 1;
        if (!isimm && (w & 0x10)) return;        /* shift por registro: no soportado */
        if (opc >= 8 && opc <= 11 && !s) return; /* MRS/MSR y similares */
        if (rn == 15 || rd == 15 || (!isimm && rm == 15)) return;
        o->rn = (u8)rn; o->rd = (u8)rd; o->rm = (u8)rm; o->s = (u8)s;
        if (isimm) {
            u32 rot = ((w >> 8) & 15) * 2, imm = w & 0xFF;
            o->imm = rot ? ((imm >> rot) | (imm << (32 - rot))) : imm;
            o->cs = rot != 0;
            o->op = (u8)opc;
        } else {
            o->sht = (w >> 5) & 3;
            o->shi = (w >> 7) & 31;
            o->op = (u8)(16 + opc);
        }
        return;
    }
    if (top == 2 || top == 3) { /* LDR / STR (palabra o byte) */
        if (top == 3 && (w & 0x10)) return;
        u32 wbit = (w >> 21) & 1;
        o->p = (w >> 24) & 1; o->u = (w >> 23) & 1; o->b = (w >> 22) & 1;
        o->l = (w >> 20) & 1;
        o->wb = (u8)(!o->p || wbit);
        o->ls_reg = (top == 3);
        o->rn = (u8)rn; o->rd = (u8)rd; o->rm = (u8)rm;
        if (rn == 15 || rd == 15 || (o->ls_reg && rm == 15)) return;
        if (o->ls_reg) { o->sht = (w >> 5) & 3; o->shi = (w >> 7) & 31; }
        else o->imm = w & 0xFFF;
        o->op = H_LS;
        return;
    }
    if (top == 5) { /* B / BL */
        s32 off = ((s32)(w << 8)) >> 8;
        s32 t = (s32)idx + 2 + off;
        if (t < 0 || t >= CODE_WORDS) return;
        o->imm = (u32)t;
        o->l = (w >> 24) & 1;
        o->op = H_B;
        return;
    }
    if (top == 7 && ((w >> 24) & 1)) { o->op = H_SWI; return; } /* SWI */
}

/* ---------- Registros e interprete ---------- */
static u32 G_R[16];
static u32 G_nzcv;
static u64 G_fetched;

#ifdef COUNT
#define COUNT_INC() (fetched++)
#else
#define COUNT_INC() ((void)0)
#endif

static void run(void) {
    static void *labels[H_COUNT] = {
        &&AND_I, &&EOR_I, &&SUB_I, &&RSB_I, &&ADD_I, &&ADC_I, &&SBC_I, &&RSC_I,
        &&TST_I, &&TEQ_I, &&CMP_I, &&CMN_I, &&ORR_I, &&MOV_I, &&BIC_I, &&MVN_I,
        &&AND_R, &&EOR_R, &&SUB_R, &&RSB_R, &&ADD_R, &&ADC_R, &&SBC_R, &&RSC_R,
        &&TST_R, &&TEQ_R, &&CMP_R, &&CMN_R, &&ORR_R, &&MOV_R, &&BIC_R, &&MVN_R,
        &&MUL_H, &&LS_H, &&B_H, &&SWI_H, &&UNDEF_H
    };
    u32 R[16];
    u32 nzcv = G_nzcv;
    u8 *m = mem;
    const Insn *ip = prog, *i;
    u64 fetched = 0;
    memcpy(R, G_R, sizeof R);
    (void)fetched;

#define DISPATCH_NOW() do { \
        i = ip; COUNT_INC(); \
        if (__builtin_expect(!((cmask[i->cond] >> nzcv) & 1), 0)) goto SKIP; \
        goto *labels[i->op]; \
    } while (0)
#define NEXT() do { ip++; DISPATCH_NOW(); } while (0)

#define OP2_IMM() u32 b = i->imm; u32 sc = i->cs ? (b >> 31) : ((nzcv >> 1) & 1)
#define OP2_REG() u32 sc; u32 b = shift_imm_op(R[i->rm], i->sht, i->shi, (nzcv >> 1) & 1, &sc)

#define LOGIC_END(EXPR, WRITE) do { \
        u32 r_ = (EXPR); \
        if (WRITE) R[i->rd] = r_; \
        if (i->s) nzcv = ((r_ >> 31) << 3) | ((u32)(r_ == 0) << 2) | (sc << 1) | (nzcv & 1); \
        NEXT(); \
    } while (0)

#define ARITH_END(X, Y, CIN, WRITE) do { \
        u32 x_ = (X), y_ = (Y); \
        u64 t_ = (u64)x_ + y_ + (CIN); \
        u32 r_ = (u32)t_; \
        if (WRITE) R[i->rd] = r_; \
        if (i->s) { \
            u32 c_ = (u32)(t_ >> 32), v_ = ((x_ ^ r_) & (y_ ^ r_)) >> 31; \
            nzcv = ((r_ >> 31) << 3) | ((u32)(r_ == 0) << 2) | (c_ << 1) | v_; \
        } \
        NEXT(); \
    } while (0)

#define DP_LOGIC(NAME, EXPR, WRITE) \
    NAME##_I: { u32 a = R[i->rn]; OP2_IMM(); (void)a; LOGIC_END(EXPR, WRITE); } \
    NAME##_R: { u32 a = R[i->rn]; OP2_REG(); (void)a; LOGIC_END(EXPR, WRITE); }

#define DP_ARITH(NAME, X, Y, CIN, WRITE) \
    NAME##_I: { u32 a = R[i->rn]; OP2_IMM(); (void)sc; ARITH_END(X, Y, CIN, WRITE); } \
    NAME##_R: { u32 a = R[i->rn]; OP2_REG(); (void)sc; ARITH_END(X, Y, CIN, WRITE); }

#define CARRY_IN() ((nzcv >> 1) & 1)

    DISPATCH_NOW();

SKIP:
    ip++;
    DISPATCH_NOW();

    DP_LOGIC(AND, a & b, 1)
    DP_LOGIC(EOR, a ^ b, 1)
    DP_ARITH(SUB, a, ~b, 1, 1)
    DP_ARITH(RSB, b, ~a, 1, 1)
    DP_ARITH(ADD, a, b, 0, 1)
    DP_ARITH(ADC, a, b, CARRY_IN(), 1)
    DP_ARITH(SBC, a, ~b, CARRY_IN(), 1)
    DP_ARITH(RSC, b, ~a, CARRY_IN(), 1)
    DP_LOGIC(TST, a & b, 0)
    DP_LOGIC(TEQ, a ^ b, 0)
    DP_ARITH(CMP, a, ~b, 1, 0)
    DP_ARITH(CMN, a, b, 0, 0)
    DP_LOGIC(ORR, a | b, 1)
    DP_LOGIC(MOV, b, 1)
    DP_LOGIC(BIC, a & ~b, 1)
    DP_LOGIC(MVN, ~b, 1)

MUL_H: {
        u32 r = R[i->rm] * R[i->rs];
        if (i->b) r += R[i->rn];
        R[i->rd] = r;
        if (i->s) nzcv = ((r >> 31) << 3) | ((u32)(r == 0) << 2) | (nzcv & 3);
        NEXT();
    }

LS_H: {
        u32 base = R[i->rn], off;
        if (i->ls_reg) {
            u32 dummy;
            off = shift_imm_op(R[i->rm], i->sht, i->shi, (nzcv >> 1) & 1, &dummy);
        } else {
            off = i->imm;
        }
        u32 res = i->u ? base + off : base - off;
        u32 addr = i->p ? res : base;
        if (i->l) {
            u32 val, a = addr & MEM_MASK;
            if (i->b) {
                val = m[a];
            } else {
                u32 t, rot = (a & 3) * 8;
                memcpy(&t, m + (a & ~3u), 4);
                val = rot ? ((t >> rot) | (t << (32 - rot))) : t;
            }
            if (i->wb) R[i->rn] = res;
            R[i->rd] = val;
        } else {
            u32 val = R[i->rd], a = addr & MEM_MASK;
            if (i->b) m[a] = (u8)val;
            else memcpy(m + (a & ~3u), &val, 4);
            if (i->wb) R[i->rn] = res;
        }
        NEXT();
    }

B_H: {
        if (i->l) R[14] = (u32)((ip - prog) + 1) * 4;
        ip = prog + i->imm;
        DISPATCH_NOW();
    }

SWI_H:
    memcpy(G_R, R, sizeof R);
    G_nzcv = nzcv;
    G_fetched = fetched;
    return;

UNDEF_H:
    fprintf(stderr, "Instruccion no soportada en indice %ld (0x%08x)\n",
            (long)(ip - prog), (unsigned)code[ip - prog]);
    exit(2);
}

/* ---------- Mini ensamblador para el programa guest ---------- */
#define AL 14u
#define NE 1u
enum { OP_AND, OP_EOR, OP_SUB, OP_RSB, OP_ADD, OP_ADC, OP_SBC, OP_RSC,
       OP_TST, OP_TEQ, OP_CMP, OP_CMN, OP_ORR, OP_MOV, OP_BIC, OP_MVN };
enum { LSL, LSR, ASR, ROR };

static u32 dp_imm(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 rot, u32 imm8) {
    return (c << 28) | (1u << 25) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | (rot << 8) | imm8;
}
static u32 dp_reg(u32 c, u32 op, u32 s, u32 rn, u32 rd, u32 shi, u32 sht, u32 rm) {
    return (c << 28) | (op << 21) | (s << 20) | (rn << 16) | (rd << 12) | (shi << 7) | (sht << 5) | rm;
}
static u32 mul_(u32 c, u32 rd, u32 rm, u32 rs) {
    return (c << 28) | (rd << 16) | (rs << 8) | 0x90u | rm;
}
/* LDR/STR con offset inmediato; p=0 -> post-indexado */
static u32 ls_imm(u32 c, u32 l, u32 p, u32 rn, u32 rd, u32 off) {
    return (c << 28) | (1u << 26) | (p << 24) | (1u << 23) | (l << 20) | (rn << 16) | (rd << 12) | off;
}
static u32 br(u32 c, u32 idx, u32 target) {
    return (c << 28) | (5u << 25) | (((u32)((s32)target - (s32)idx - 2)) & 0xFFFFFFu);
}

static void emit(u32 w) { code[code_len++] = w; }

/*
 * Programa guest (por cada "pasada exterior"):
 *   mov r1,#0x1000 ; mov r2,#0x100 ; mov r5,#0x2000
 * inner:                                   (10 instrucciones x 256 vueltas)
 *   ldr r3,[r1],#4
 *   eor r0,r0,r3
 *   add r0,r0,r0,lsl #5
 *   mul r6,r3,r0
 *   add r0,r0,r6,lsr #11
 *   tst r3,#1
 *   addne r0,r0,#3
 *   str r0,[r5],#4
 *   subs r2,r2,#1
 *   bne inner
 *   subs r4,r4,#1 ; bne outer ; swi 0
 * Instrucciones por pasada exterior: 3 + 256*10 + 2 = 2565 ; total = iters*2565 + 1
 */
static void build_program(void) {
    code_len = 0;
    emit(dp_imm(AL, OP_MOV, 0, 0, 1, 10, 1));            /* 0 */
    emit(dp_imm(AL, OP_MOV, 0, 0, 2, 12, 1));            /* 1 */
    emit(dp_imm(AL, OP_MOV, 0, 0, 5, 10, 2));            /* 2 */
    emit(ls_imm(AL, 1, 0, 1, 3, 4));                     /* 3 inner */
    emit(dp_reg(AL, OP_EOR, 0, 0, 0, 0, LSL, 3));        /* 4 */
    emit(dp_reg(AL, OP_ADD, 0, 0, 0, 5, LSL, 0));        /* 5 */
    emit(mul_(AL, 6, 3, 0));                             /* 6 */
    emit(dp_reg(AL, OP_ADD, 0, 0, 0, 11, LSR, 6));       /* 7 */
    emit(dp_imm(AL, OP_TST, 1, 3, 0, 0, 1));             /* 8 */
    emit(dp_imm(NE, OP_ADD, 0, 0, 0, 0, 3));             /* 9 */
    emit(ls_imm(AL, 0, 0, 5, 0, 4));                     /* 10 */
    emit(dp_imm(AL, OP_SUB, 1, 2, 2, 0, 1));             /* 11 */
    emit(br(NE, 12, 3));                                 /* 12 */
    emit(dp_imm(AL, OP_SUB, 1, 4, 4, 0, 1));             /* 13 */
    emit(br(NE, 14, 0));                                 /* 14 */
    emit(0xEF000000u);                                   /* 15 swi 0 */
    for (int k = 0; k < code_len; k++) decode(code[k], (u32)k, &prog[k]);
    for (int k = code_len; k < CODE_WORDS; k++) { memset(&prog[k], 0, sizeof prog[k]); prog[k].op = H_UNDEF; prog[k].cond = AL; }
}

/* ---------- Referencia nativa ---------- */
static void fill_input(void) {
    u32 x = 12345u;
    for (u32 k = 0; k < N_ELEMS; k++) {
        x = x * 1664525u + 1013904223u;
        memcpy(mem + IN_BASE + 4 * k, &x, 4);
    }
    memset(mem + OUT_BASE, 0, 4 * N_ELEMS);
}

static u32 ref_run(u32 iters, u32 *out) {
    u32 in[N_ELEMS], sum = 0;
    memcpy(in, mem + IN_BASE, sizeof in);
    for (u32 it = 0; it < iters; it++)
        for (u32 k = 0; k < N_ELEMS; k++) {
            u32 r3 = in[k];
            sum ^= r3;
            sum += sum << 5;
            u32 r6 = r3 * sum;
            sum += r6 >> 11;
            if (r3 & 1) sum += 3;
            out[k] = sum;
        }
    return sum;
}

static void guest_run(u32 iters) {
    memset(G_R, 0, sizeof G_R);
    G_R[4] = iters;
    G_nzcv = 0;
    run();
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    double target = argc > 1 ? atof(argv[1]) : 1.0;
    if (target < 0.1) target = 0.1;
    init_cond();
    build_program();
    fill_input();

    printf("arm11bench: puntero de %d bits, compilador %s\n", (int)(sizeof(void *) * 8), __VERSION__);

    /* 1) Verificacion de correctitud contra una version nativa */
    u32 ref_out[N_ELEMS], got_out[N_ELEMS];
    u32 ref_sum = ref_run(3, ref_out);
    guest_run(3);
    memcpy(got_out, mem + OUT_BASE, sizeof got_out);
    int ok = (G_R[0] == ref_sum) && memcmp(ref_out, got_out, sizeof ref_out) == 0;
    printf("verificacion contra referencia nativa: %s\n", ok ? "OK" : "FALLO");
#ifdef COUNT
    printf("instrucciones contadas: %llu (esperadas %u)\n", (unsigned long long)G_fetched, 3u * 2565u + 1u);
#endif
    if (!ok) return 1;

    /* 2) Calibracion */
    u32 iters = 50;
    for (;;) {
        double t0 = now();
        guest_run(iters);
        double dt = now() - t0;
        if (dt >= 0.05) { iters = (u32)((double)iters * target / dt); if (iters < 1) iters = 1; break; }
        iters *= 4;
    }

    /* 3) Tres pasadas medidas */
    double best = 0;
    for (int pass = 1; pass <= 3; pass++) {
        double t0 = now();
        guest_run(iters);
        double dt = now() - t0;
        double minstr = ((double)iters * 2565.0 + 1.0) / dt / 1e6;
        if (minstr > best) best = minstr;
        printf("pasada %d: %.2f s, %.1f MIPS guest\n", pass, dt, minstr);
    }
    printf("MEJOR: %.1f MIPS guest\n", best);
    printf("Referencia: 3DS vieja ~200-270 MIPS, New 3DS ~600-800 MIPS (solo el nucleo de juego).\n");
    printf("Esto es una cota SUPERIOR: el interprete real sera bastante mas lento.\n");
    if (best < 100) printf("Veredicto: inviable (ni siquiera con este interprete simplificado).\n");
    else if (best < 250) printf("Veredicto: insuficiente para ir a velocidad real; solo juegos muy ligeros con frameskip.\n");
    else if (best < 600) printf("Veredicto: pasa la primera prueba solo para 3DS vieja; el interprete real probablemente no llegue.\n");
    else printf("Veredicto: sorprendentemente alto; vale la pena seguir con la siguiente prueba (GLES).\n");
    return 0;
}
