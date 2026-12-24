/*
 * arm11jit2.c - HITO 2 del traductor ARM -> ARM (guest ARMv6K -> host ARMv7 AArch32).
 *
 * Que anade respecto a arm11jit.c (hito 1):
 *   - Memoria guest NO plana: direcciones tipo 3DS (RAM en 0x08000000) traducidas con una
 *     TABLA DE PAGINAS plana (4 MB, 1 entrada de 4 bytes por pagina de 4 KB). Cada acceso
 *     cuesta 3 instrucciones host y NO toca los flags:
 *         lsr r12, addr, #12 ; ldr r12,[r9,r12,lsl #2] ; ldr/str rd,[addr,r12]
 *   - Pila: push/pop (STMDB/LDMIA sobre sp) y llamadas BL / retornos (BX lr, POP {..,pc}).
 *   - Despachador para saltos indirectos con tabla de bloques (guest pc -> host), que
 *     guarda y restaura los flags NZCV.
 *   - Un programa guest realista: fibonacci(20) recursivo.
 *   - ARNES de pruebas: un interprete del codigo HOST generado, que corre en cualquier PC,
 *     para verificar el traductor ANTES de ejecutarlo de verdad en el TV.
 *
 * Mapa de registros host:
 *   r0-r7 = guest r0-r7 | r8 = guest sp | r9 = base de la tabla de paginas (contexto)
 *   r10 = pc guest de destino (despachador) | r11,r12,r14 = temporales
 *   guest lr vive en memoria: [r9-4]
 *
 * Esto sigue siendo un PROTOTIPO DE VIABILIDAD: traduce de golpe todo el programa guest
 * (sin traduccion perezosa de bloques), no maneja fallos de pagina ni accesos desalineados
 * que crucen paginas. Sirve para medir el coste real de memoria, pila y saltos indirectos.
 *
 * Uso: ./benchjit2 [segundos_por_pasada]
 *      ./benchjit2 --selftest   (solo el arnes; funciona en cualquier PC)
 *      ./benchjit2 --dump       (imprime el codigo host generado)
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
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;

#define AL 14u
#define NE 1u
#define LT 11u

enum { OP_AND, OP_EOR, OP_SUB, OP_RSB, OP_ADD, OP_ADC, OP_SBC, OP_RSC,
       OP_TST, OP_TEQ, OP_CMP, OP_CMN, OP_ORR, OP_MOV, OP_BIC, OP_MVN };
enum { LSL, LSR, ASR, ROR };

/* ---- Mapa de memoria guest (parecido al de la 3DS) ---- */
#define GRAM      0x08000000u
#define GRAM_SIZE 0x00100000u
#define GCODE     0x00100000u
#define SP_INIT   (GRAM + 0xF0000u)
#define FIB_N     20

/* ---- Disposicion del contexto host (offsets respecto a r9) ---- */
#define OFF_REGS 0x100   /* r9-0x100: r0..r7 y sp (entrada/salida) */
#define OFF_BT   0xC00   /* r9-0xC00: tabla de bloques, 256 entradas de 8 bytes */
#define OFF_LR   4       /* r9-4: guest lr */
#define PT_BYTES (4u << 20)
#define BLK_PRE  0x1000u

/* ---------- Codificadores de instrucciones ARM ---------- */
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
/* LDR/STR con offset inmediato de 12 bits (u=1 suma, u=0 resta) */
static u32 e_lsi(u32 c, u32 l, u32 b, u32 p, u32 u, u32 rn, u32 rd, u32 off) {
    return (c << 28) | (1u << 26) | (p << 24) | (u << 23) | (b << 22) | (l << 20) | (rn << 16) | (rd << 12) | off;
}
/* LDR/STR [rn, rm, lsl #shi] pre-indexado, suma, sin writeback */
static u32 e_lsr(u32 c, u32 l, u32 b, u32 rn, u32 rd, u32 rm, u32 shi) {
    return (c << 28) | 0x07800000u | (b << 22) | (l << 20) | (rn << 16) | (rd << 12) | (shi << 7) | rm;
}
static u32 e_br(u32 c, u32 idx, u32 target) {
    return (c << 28) | (5u << 25) | (((u32)((s32)target - (s32)idx - 2)) & 0xFFFFFFu);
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
/* LDMIA / STMIA sin writeback */
static u32 e_ldm(u32 c, u32 l, u32 rn, u32 list) { return (c << 28) | 0x08800000u | (l << 20) | (rn << 16) | list; }
static u32 e_mrs(u32 c, u32 rd) { return (c << 28) | 0x010F0000u | (rd << 12); }
static u32 e_msr(u32 c, u32 rm) { return (c << 28) | 0x0128F000u | rm; }
static u32 e_bx(u32 c, u32 rm) { return (c << 28) | 0x012FFF10u | rm; }
#define UDF 0xE7F000F0u

static int enc_selftest(void) {
    struct { const char *n; u32 got, want; } t[] = {
        { "mov r9,r0",              e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, 0, 0),     0xE1A09000u },
        { "ldr r12,[r9,r12,lsl#2]", e_lsr(AL, 1, 0, 9, 12, 12, 2),              0xE799C10Cu },
        { "ldr r3,[r8,r11]",        e_lsr(AL, 1, 0, 8, 3, 11, 0),               0xE798300Bu },
        { "ubfx r11,r10,#2,#8",     e_ubfx(AL, 11, 10, 2, 8),                   0xE7E7B15Au },
        { "movw r11,#0x1234",       e_movw(AL, 11, 0x1234),                     0xE301B234u },
        { "movt r10,#0x10",         e_movt(AL, 10, 0x10),                       0xE340A010u },
        { "ldm r10,{r0-r7}",        e_ldm(AL, 1, 10, 0xFF),                     0xE89A00FFu },
        { "stm r10,{r0-r7}",        e_ldm(AL, 0, 10, 0xFF),                     0xE88A00FFu },
        { "mrs r14,APSR",           e_mrs(AL, 14),                              0xE10FE000u },
        { "msr APSR_nzcvq,r14",     e_msr(AL, 14),                              0xE128F00Eu },
        { "bx r11",                 e_bx(AL, 11),                               0xE12FFF1Bu },
        { "ldr r12,[r11,#-0xC00]",  e_lsi(AL, 1, 0, 1, 0, 11, 12, 0xC00),       0xE51BCC00u },
        { "mul r6,r3,r0",           e_mul(AL, 6, 3, 0),                         0xE0060093u },
    };
    int ok = 1;
    for (unsigned k = 0; k < sizeof t / sizeof t[0]; k++)
        if (t[k].got != t[k].want) {
            printf("autotest codificacion FALLO: %s dio %08x, esperado %08x\n", t[k].n, t[k].got, t[k].want);
            ok = 0;
        }
    return ok;
}

/* ---------- Programa guest: fibonacci recursivo ---------- */
static u32 gcode[32];
static int gn;
static void g(u32 w) { gcode[gn++] = w; }
enum { I_LOOP = 1, I_FIB = 7, I_BASE = 18 };

static void build_program(void) {
    gn = 0;
    g(e_dp_imm(AL, OP_MOV, 0, 0, 7, 0));                    /*  0 mov r7,#0          */
    g(e_dp_imm(AL, OP_MOV, 0, 0, 0, FIB_N));                /*  1 loop: mov r0,#20   */
    g(e_br(AL, 2, I_FIB) | (1u << 24));                     /*  2 bl fib             */
    g(e_dp_reg(AL, OP_ADD, 0, 7, 7, 0, LSL, 0));            /*  3 add r7,r7,r0       */
    g(e_dp_imm(AL, OP_SUB, 1, 6, 6, 1));                    /*  4 subs r6,r6,#1      */
    g(e_br(NE, 5, I_LOOP));                                 /*  5 bne loop           */
    g(0xEF000000u);                                         /*  6 swi 0              */
    g(0xE92D4030u);                                         /*  7 fib: push {r4,r5,lr} */
    g(e_dp_imm(AL, OP_CMP, 1, 0, 0, 2));                    /*  8 cmp r0,#2          */
    g(e_br(LT, 9, I_BASE));                                 /*  9 blt base           */
    g(e_dp_reg(AL, OP_MOV, 0, 0, 4, 0, LSL, 0));            /* 10 mov r4,r0          */
    g(e_dp_imm(AL, OP_SUB, 0, 4, 0, 1));                    /* 11 sub r0,r4,#1       */
    g(e_br(AL, 12, I_FIB) | (1u << 24));                    /* 12 bl fib             */
    g(e_dp_reg(AL, OP_MOV, 0, 0, 5, 0, LSL, 0));            /* 13 mov r5,r0          */
    g(e_dp_imm(AL, OP_SUB, 0, 4, 0, 2));                    /* 14 sub r0,r4,#2       */
    g(e_br(AL, 15, I_FIB) | (1u << 24));                    /* 15 bl fib             */
    g(e_dp_reg(AL, OP_ADD, 0, 0, 0, 0, LSL, 5));            /* 16 add r0,r0,r5       */
    g(0xE8BD8030u);                                         /* 17 pop {r4,r5,pc}     */
    g(0xE8BD8030u);                                         /* 18 base: pop {r4,r5,pc} */
}

static u32 fib_ref(int n) { return n < 2 ? (u32)n : fib_ref(n - 1) + fib_ref(n - 2); }
static u64 fib_count(int n) { return n < 2 ? 4 : 11 + fib_count(n - 1) + fib_count(n - 2); }
static u64 guest_total(u32 iters) { return (u64)iters * (fib_count(FIB_N) + 5) + 2; }

/* ---------- Traductor ---------- */
static u32 hbuf[512];
static int hn;
static int hostidx[40], ep_idx, disp_idx, fatal_idx;
static int fix_at[64], fix_tgt[64], nfix;
enum { TG_EP = -1, TG_DISP = -2, TG_FATAL = -3 };

static void hemit(u32 w) { hbuf[hn++] = w; }
static void hfix(u32 c, int tgt) { fix_at[nfix] = hn; fix_tgt[nfix++] = tgt; hemit(e_b(c, 0)); }
static void bad(int k, u32 w, const char *why) {
    fprintf(stderr, "No puedo traducir la instruccion guest %d (0x%08x): %s\n", k, (unsigned)w, why);
    exit(2);
}
/* registro guest -> registro host (-1 si no esta soportado) */
static int gm(u32 r) { if (r <= 7) return (int)r; if (r == 13) return 8; return -1; }

/* dst = src +/- offset de la instruccion LDR/STR guest (r11 como temporal si hace falta) */
static void emit_addr(u32 c, u32 up, int isreg, u32 rm, u32 sht, u32 shi, u32 imm, u32 dst, u32 src) {
    u32 op = up ? OP_ADD : OP_SUB;
    if (isreg) hemit(e_dp_reg(c, op, 0, src, dst, shi, sht, rm));
    else if (imm <= 255) hemit(e_dp_imm(c, op, 0, src, dst, imm));
    else { hemit(e_movw(c, 11, imm)); hemit(e_dp_reg(c, op, 0, src, dst, 0, 0, 11)); }
}
/* r12 = diferencia host-guest de la pagina que contiene 'addr' (sin tocar flags) */
static void emit_page(u32 c, u32 addr) {
    hemit(e_dp_reg(c, OP_MOV, 0, 0, 12, 12, LSR, addr));   /* mov r12, addr, lsr #12 */
    hemit(e_lsr(c, 1, 0, 9, 12, 12, 2));                   /* ldr r12, [r9, r12, lsl #2] */
}

static void translate(void) {
    hn = 0; nfix = 0;
    hemit(0xE92D4FF0u);                                    /* push {r4-r11,lr} */
    hemit(e_dp_reg(AL, OP_MOV, 0, 0, 9, 0, LSL, 0));       /* mov r9,r0 */
    hemit(0xE328F000u);                                    /* msr APSR_nzcvq,#0 */
    hemit(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));      /* sub r10,r9,#0x100 */
    hemit(e_ldm(AL, 1, 10, 0xFF));                         /* ldm r10,{r0-r7} */
    hemit(e_lsi(AL, 1, 0, 1, 1, 10, 8, 32));               /* ldr r8,[r10,#32] (sp) */

    for (int k = 0; k < gn; k++) {
        u32 w = gcode[k], c = w >> 28, top = (w >> 25) & 7;
        hostidx[k] = hn;
        if ((w & 0x0FC000F0u) == 0x90u) {                                   /* MUL/MLA */
            int a = gm((w >> 16) & 15), b = gm((w >> 12) & 15), s = gm((w >> 8) & 15), d = gm(w & 15);
            if (a < 0 || b < 0 || s < 0 || d < 0) bad(k, w, "MUL con registros no soportados");
            hemit((w & ~0x000FFF0Fu) | ((u32)a << 16) | ((u32)b << 12) | ((u32)s << 8) | (u32)d);
        } else if ((w & 0x0FFFFFFFu) == 0x012FFF1Eu) {                      /* BX lr */
            hemit(e_lsi(c, 1, 0, 1, 0, 9, 10, OFF_LR));                     /* ldr r10,[r9,#-4] */
            hfix(c, TG_DISP);
        } else if (top == 0 || top == 1) {                                  /* datos */
            u32 opc = (w >> 21) & 15, s = (w >> 20) & 1, isimm = (w >> 25) & 1;
            if (!isimm && (w & 0x10)) bad(k, w, "shift por registro no soportado");
            if (opc >= 8 && opc <= 11 && !s) bad(k, w, "MRS/MSR no soportado");
            int rn = gm((w >> 16) & 15), rd = gm((w >> 12) & 15), rm = isimm ? 0 : gm(w & 15);
            if (rn < 0 || rd < 0 || rm < 0) bad(k, w, "usa registros no soportados (solo r0-r7 y sp)");
            u32 nw = (w & ~0x000FF000u) | ((u32)rn << 16) | ((u32)rd << 12);
            if (!isimm) nw = (nw & ~0xFu) | (u32)rm;
            hemit(nw);
        } else if (top == 2 || top == 3) {                                  /* LDR/STR */
            u32 p = (w >> 24) & 1, u = (w >> 23) & 1, b = (w >> 22) & 1, wb = (w >> 21) & 1, l = (w >> 20) & 1;
            u32 sht = (w >> 5) & 3, shi = (w >> 7) & 31, imm = w & 0xFFF;
            int isreg = (top == 3);
            int rn = gm((w >> 16) & 15), rd = gm((w >> 12) & 15), rm = isreg ? gm(w & 15) : 0;
            if (rn < 0 || rd < 0 || rm < 0 || (isreg && (w & 0x10))) bad(k, w, "LDR/STR no soportado");
            u32 addr;
            if (p) {
                emit_addr(c, u, isreg, (u32)rm, sht, shi, imm, 11, (u32)rn);
                if (wb) hemit(e_dp_reg(c, OP_MOV, 0, 0, (u32)rn, 0, LSL, 11));
                addr = 11;
            } else addr = (u32)rn;
            emit_page(c, addr);
            hemit(e_lsr(c, l, b, addr, (u32)rd, 12, 0));                    /* ldr/str rd,[addr,r12] */
            if (!p) emit_addr(c, u, isreg, (u32)rm, sht, shi, imm, (u32)rn, (u32)rn);
        } else if (top == 4) {                                              /* PUSH / POP */
            u32 list = w & 0xFFFF;
            int n = __builtin_popcount(list);
            if ((w & 0x0FFF0000u) == 0x092D0000u) {                         /* stmdb sp!,{..} */
                if (list & 0xBF00u) bad(k, w, "push: solo r0-r7 y lr");
                hemit(e_dp_imm(c, OP_SUB, 0, 8, 11, 4u * (u32)n));          /* r11 = sp - 4n */
                emit_page(c, 11);
                hemit(e_dp_reg(c, OP_ADD, 0, 11, 12, 0, LSL, 12));          /* r12 = r11 + addend */
                if (list & 0x4000u) hemit(e_lsi(c, 1, 0, 1, 0, 9, 14, OFF_LR)); /* ldr r14,[r9,#-4] */
                hemit(e_ldm(c, 0, 12, list));                               /* stmia r12,{..} */
                hemit(e_dp_imm(c, OP_SUB, 0, 8, 8, 4u * (u32)n));
            } else if ((w & 0x0FFF0000u) == 0x08BD0000u) {                  /* ldmia sp!,{..} */
                if (list & 0x3F00u) bad(k, w, "pop: solo r0-r7, lr y pc");
                if ((list & 0x4000u) && (list & 0x8000u)) bad(k, w, "pop con lr y pc a la vez no soportado");
                u32 hl = (list & 0xFFu) | ((list & 0x4000u) ? 0x4000u : 0) | ((list & 0x8000u) ? 0x0400u : 0);
                hemit(e_dp_reg(c, OP_MOV, 0, 0, 11, 0, LSL, 8));            /* r11 = sp */
                emit_page(c, 11);
                hemit(e_dp_reg(c, OP_ADD, 0, 11, 12, 0, LSL, 12));
                hemit(e_ldm(c, 1, 12, hl));                                 /* pc -> r10 */
                hemit(e_dp_imm(c, OP_ADD, 0, 8, 8, 4u * (u32)n));
                if (list & 0x4000u) hemit(e_lsi(c, 0, 0, 1, 0, 9, 14, OFF_LR)); /* str r14,[r9,#-4] */
                if (list & 0x8000u) hfix(c, TG_DISP);
            } else bad(k, w, "LDM/STM generico no soportado");
        } else if (top == 5) {                                              /* B / BL */
            s32 off = ((s32)(w << 8)) >> 8;
            int t = k + 2 + off;
            if (t < 0 || t >= gn) bad(k, w, "destino de salto fuera del programa");
            if ((w >> 24) & 1) {
                u32 ret = GCODE + 4u * (u32)(k + 1);
                hemit(e_movw(c, 10, ret & 0xFFFFu));
                hemit(e_movt(c, 10, ret >> 16));
                hemit(e_lsi(c, 0, 0, 1, 0, 9, 10, OFF_LR));                 /* str r10,[r9,#-4] */
            }
            hfix(c, t);
        } else if (top == 7 && ((w >> 24) & 1)) {                           /* SWI -> fin */
            hfix(c, TG_EP);
        } else bad(k, w, "instruccion no soportada");
    }

    ep_idx = hn;                                           /* epilogo */
    hemit(e_dp_imm_rot(AL, OP_SUB, 0, 9, 10, 12, 1));      /* sub r10,r9,#0x100 */
    hemit(e_ldm(AL, 0, 10, 0xFF));                         /* stm r10,{r0-r7} */
    hemit(e_lsi(AL, 0, 0, 1, 1, 10, 8, 32));               /* str r8,[r10,#32] */
    hemit(0xE8BD8FF0u);                                    /* pop {r4-r11,pc} */

    disp_idx = hn;                                         /* despachador de saltos indirectos */
    hemit(e_mrs(AL, 14));                                  /* guarda flags */
    hemit(e_ubfx(AL, 11, 10, 2, 8));                       /* indice = (pc>>2)&255 */
    hemit(e_dp_reg(AL, OP_ADD, 0, 9, 11, 3, LSL, 11));     /* r11 = r9 + indice*8 */
    hemit(e_lsi(AL, 1, 0, 1, 0, 11, 12, OFF_BT));          /* ldr r12,[r11,#-0xC00] (etiqueta) */
    hemit(e_dp_reg(AL, OP_CMP, 1, 12, 0, 0, LSL, 10));     /* cmp r12,r10 */
    hfix(NE, TG_FATAL);
    hemit(e_lsi(AL, 1, 0, 1, 0, 11, 11, OFF_BT - 4));      /* ldr r11,[r11,#-0xBFC] (host) */
    hemit(e_msr(AL, 14));                                  /* restaura flags */
    hemit(e_bx(AL, 11));
    fatal_idx = hn;
    hemit(UDF);
    hostidx[gn] = hn;

    for (int f = 0; f < nfix; f++) {
        int tg = fix_tgt[f];
        int ti = tg == TG_EP ? ep_idx : tg == TG_DISP ? disp_idx : tg == TG_FATAL ? fatal_idx : hostidx[tg];
        u32 c = hbuf[fix_at[f]] >> 28;
        hbuf[fix_at[f]] = e_b(c, ti - (fix_at[f] + 2));
    }
}

/* ---------- Maquina: memoria host (real o simulada por el arnes) ---------- */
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

static u8 *P(u32 a) { return use_harness ? hmem + a : (u8 *)(uintptr_t)a; }
static void w32(u32 a, u32 v) { memcpy(P(a), &v, 4); }
static u32 r32(u32 a) { u32 v; memcpy(&v, P(a), 4); return v; }
static void die(const char *m) { perror(m); exit(3); }

static void setup_machine(void) {
    if (use_harness) {
        free(hmem);
        hmem = calloc(1, HMEM_SIZE);
        if (!hmem) die("calloc");
        h_code = CODE_OFF; h_ctx = BLOCK_OFF + BLK_PRE; h_ram = RAM_OFF;
    } else {
        nat_blk = mmap(NULL, PT_BYTES + BLK_PRE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_ram = mmap(NULL, GRAM_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        nat_code = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nat_blk == MAP_FAILED || nat_ram == MAP_FAILED || nat_code == MAP_FAILED) die("mmap");
        h_ctx = (u32)(uintptr_t)nat_blk + BLK_PRE;
        h_ram = (u32)(uintptr_t)nat_ram;
        h_code = (u32)(uintptr_t)nat_code;
    }
}

static void install(void) {
    memcpy(P(h_code), hbuf, (size_t)hn * 4);
    if (!use_harness) {
        __builtin___clear_cache((char *)nat_code, (char *)nat_code + (size_t)hn * 4);
        if (mprotect(nat_code, 4096, PROT_READ | PROT_EXEC) != 0) die("mprotect(PROT_EXEC)");
    }
    for (int k = 0; k < gn; k++) {                         /* tabla de bloques */
        u32 pc = GCODE + 4u * (u32)k, idx = (pc >> 2) & 255;
        w32(h_ctx - OFF_BT + idx * 8, pc);
        w32(h_ctx - OFF_BT + idx * 8 + 4, h_code + 4u * (u32)hostidx[k]);
    }
    for (u32 p = 0; p < (GRAM_SIZE >> 12); p++)            /* tabla de paginas */
        w32(h_ctx + ((GRAM >> 12) + p) * 4, h_ram - GRAM);
}

static void set_regs(u32 iters) {
    for (int i = 0; i < 9; i++) w32(h_ctx - OFF_REGS + 4u * (u32)i, 0);
    w32(h_ctx - OFF_REGS + 4u * 6, iters);
    w32(h_ctx - OFF_REGS + 32, SP_INIT);
    w32(h_ctx - OFF_LR, 0);
}

static int check(u32 iters) {
    u32 r[9], want[9] = { 0 };
    for (int i = 0; i < 9; i++) r[i] = r32(h_ctx - OFF_REGS + 4u * (u32)i);
    want[0] = fib_ref(FIB_N);
    want[7] = iters * fib_ref(FIB_N);
    want[8] = SP_INIT;
    int ok = 1;
    for (int i = 0; i < 9; i++)
        if (r[i] != want[i]) {
            printf("  registro %s: obtenido 0x%08x, esperado 0x%08x\n", i == 8 ? "sp" : (const char[]){ 'r', (char)('0' + i), 0 }, r[i], want[i]);
            ok = 0;
        }
    return ok;
}

/* ---------- Arnes: interprete del codigo HOST generado ---------- */
typedef struct { u32 R[16]; u32 nzcv; } HCpu;
static u16 cmask[16];
static u8 is_start[512];
static u64 st_fetched, st_exec, st_guest;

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
static void hfail(const char *m, u32 pc, u32 w) {
    printf("ARNES: %s (pc=0x%x, palabra/dato=0x%08x)\n", m, pc, w);
    exit(5);
}
static u32 hrd32(u32 a, u32 pc) { u32 v; if (a > HMEM_SIZE - 4) hfail("lectura fuera de rango", pc, a); memcpy(&v, hmem + a, 4); return v; }
static void hwr32(u32 a, u32 v, u32 pc) { if (a > HMEM_SIZE - 4) hfail("escritura fuera de rango", pc, a); memcpy(hmem + a, &v, 4); }
static u32 hrd8(u32 a, u32 pc) { if (a >= HMEM_SIZE) hfail("lectura fuera de rango", pc, a); return hmem[a]; }
static void hwr8(u32 a, u32 v, u32 pc) { if (a >= HMEM_SIZE) hfail("escritura fuera de rango", pc, a); hmem[a] = (u8)v; }

static u32 h_shift(u32 v, u32 type, u32 n, u32 cin, u32 *cout) {
    switch (type) {
    case 0: if (n == 0) { *cout = cin; return v; } *cout = (v >> (32 - n)) & 1; return v << n;
    case 1: if (n == 0) { *cout = v >> 31; return 0; } *cout = (v >> (n - 1)) & 1; return v >> n;
    case 2: if (n == 0) { *cout = v >> 31; return (u32)((s32)v >> 31); } *cout = (v >> (n - 1)) & 1; return (u32)((s32)v >> n);
    default: if (n == 0) { *cout = v & 1; return (cin << 31) | (v >> 1); } *cout = (v >> (n - 1)) & 1; return (v >> n) | (v << (32 - n));
    }
}

static void h_dp(HCpu *s, u32 w, u32 pc) {
    u32 opc = (w >> 21) & 15, S = (w >> 20) & 1, I = (w >> 25) & 1, rn = (w >> 16) & 15, rd = (w >> 12) & 15, rm = w & 15;
    u32 cin = (s->nzcv >> 1) & 1, b, sc = cin;
    if (rn == 15 || rd == 15 || (!I && rm == 15)) hfail("DP con pc", pc, w);
    if (I) {
        u32 rot = ((w >> 8) & 15) * 2, imm = w & 0xFF;
        b = rot ? ((imm >> rot) | (imm << (32 - rot))) : imm;
        if (rot) sc = b >> 31;
    } else {
        if (w & 0x10) hfail("shift por registro", pc, w);
        b = h_shift(s->R[rm], (w >> 5) & 3, (w >> 7) & 31, cin, &sc);
    }
    u32 a = s->R[rn], res = 0, x = 0, y = 0, ci = 0;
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
    default:     arith = 1; x = a; y = b; wr = 0; break; /* CMN */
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

static void hstep(HCpu *s) {
    u32 *R = s->R, pc = R[15], w = hrd32(pc, pc), next = pc + 4, c = w >> 28;
    u32 widx = (pc - h_code) / 4;
    st_fetched++;
    if (pc >= h_code && widx < 512 && is_start[widx]) st_guest++;
    if (!((cmask[c] >> s->nzcv) & 1)) { R[15] = next; return; }
    st_exec++;
    if ((w & 0x0FC000F0u) == 0x90u) {                                       /* MUL/MLA */
        u32 rd = (w >> 16) & 15, rn = (w >> 12) & 15, rs = (w >> 8) & 15, rm = w & 15;
        u32 r = R[rm] * R[rs];
        if (w & (1u << 21)) r += R[rn];
        R[rd] = r;
        if (w & (1u << 20)) s->nzcv = ((r >> 31) << 3) | ((u32)(r == 0) << 2) | (s->nzcv & 3);
    } else if ((w & 0x0FE00070u) == 0x07E00050u) {                          /* UBFX */
        u32 rd = (w >> 12) & 15, lsb = (w >> 7) & 31, wd = ((w >> 16) & 31) + 1, rn = w & 15;
        u32 v = R[rn] >> lsb;
        R[rd] = wd >= 32 ? v : (v & ((1u << wd) - 1));
    } else if ((w & 0x0FF00000u) == 0x03000000u) {                          /* MOVW */
        R[(w >> 12) & 15] = (((w >> 16) & 15) << 12) | (w & 0xFFF);
    } else if ((w & 0x0FF00000u) == 0x03400000u) {                          /* MOVT */
        u32 rd = (w >> 12) & 15;
        R[rd] = (R[rd] & 0xFFFFu) | (((((w >> 16) & 15) << 12) | (w & 0xFFF)) << 16);
    } else if ((w & 0x0FFF0FFFu) == 0x010F0000u) {                          /* MRS */
        R[(w >> 12) & 15] = s->nzcv << 28;
    } else if ((w & 0x0FFFF000u) == 0x0328F000u) {                          /* MSR imm */
        u32 rot = ((w >> 8) & 15) * 2, imm = w & 0xFF;
        u32 v = rot ? ((imm >> rot) | (imm << (32 - rot))) : imm;
        s->nzcv = v >> 28;
    } else if ((w & 0x0FFFFFF0u) == 0x0128F000u) {                          /* MSR reg */
        s->nzcv = R[w & 15] >> 28;
    } else if ((w & 0x0FFFFFF0u) == 0x012FFF10u) {                          /* BX */
        next = R[w & 15] & ~1u;
    } else if (w == UDF) {
        hfail("UDF: el codigo llego a la ruta fatal del despachador (salto indirecto sin bloque)", pc, w);
    } else {
        switch ((w >> 25) & 7) {
        case 0: case 1: h_dp(s, w, pc); break;
        case 2: case 3: {                                                   /* LDR/STR */
            u32 isreg = (w >> 25) & 1, P_ = (w >> 24) & 1, U = (w >> 23) & 1, B = (w >> 22) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
            u32 rn = (w >> 16) & 15, rd = (w >> 12) & 15, off, dummy;
            if (rn == 15 || rd == 15) hfail("LDR/STR con pc", pc, w);
            if (isreg) {
                if (w & 0x10) hfail("LDR/STR con shift por registro", pc, w);
                off = h_shift(R[w & 15], (w >> 5) & 3, (w >> 7) & 31, (s->nzcv >> 1) & 1, &dummy);
            } else off = w & 0xFFF;
            u32 base = R[rn], res = U ? base + off : base - off, addr = P_ ? res : base;
            if (L) {
                u32 v = B ? hrd8(addr, pc) : hrd32(addr, pc);
                if (!P_ || W) R[rn] = res;
                R[rd] = v;
            } else {
                u32 v = R[rd];
                if (B) hwr8(addr, v, pc); else hwr32(addr, v, pc);
                if (!P_ || W) R[rn] = res;
            }
            break;
        }
        case 4: {                                                           /* LDM/STM */
            u32 P_ = (w >> 24) & 1, U = (w >> 23) & 1, W = (w >> 21) & 1, L = (w >> 20) & 1;
            u32 rn = (w >> 16) & 15, list = w & 0xFFFF, n = (u32)__builtin_popcount(list), base = R[rn];
            u32 start = U ? (P_ ? base + 4 : base) : (P_ ? base - 4 * n : base - 4 * n + 4), cnt = 0;
            for (u32 i = 0; i < 16; i++) {
                if (!(list & (1u << i))) continue;
                u32 a = start + 4 * cnt++;
                if (L) { u32 v = hrd32(a, pc); if (i == 15) next = v & ~1u; else R[i] = v; }
                else hwr32(a, R[i], pc);
            }
            if (W) R[rn] = U ? base + 4 * n : base - 4 * n;
            break;
        }
        case 5: {                                                           /* B */
            if ((w >> 24) & 1) hfail("BL en codigo host", pc, w);
            next = pc + 8 + 4u * (u32)(((s32)(w << 8)) >> 8);
            break;
        }
        default: hfail("instruccion host no soportada por el arnes", pc, w);
        }
    }
    R[15] = next;
}

static void hrun(u64 maxsteps) {
    HCpu s;
    memset(&s, 0, sizeof s);
    s.R[0] = h_ctx; s.R[13] = HSTACK_TOP; s.R[14] = HMAGIC; s.R[15] = h_code;
    st_fetched = st_exec = st_guest = 0;
    while (s.R[15] != HMAGIC) {
        if (st_fetched > maxsteps) hfail("demasiados pasos (bucle infinito?)", s.R[15], 0);
        hstep(&s);
    }
}

/* ---------- Ejecucion nativa en ARM ---------- */
#ifdef __arm__
static void on_sig(int sg, siginfo_t *si, void *uc_) {
    ucontext_t *uc = (ucontext_t *)uc_;
    unsigned long pc = uc->uc_mcontext.arm_pc;
    fprintf(stderr, "\nSENAL %d en pc=0x%08lx, direccion=%p\n", sg, pc, si->si_addr);
    if (pc >= h_code && pc < h_code + 4096)
        fprintf(stderr, "  dentro del codigo traducido, palabra host #%lu\n", (pc - h_code) / 4);
    else
        fprintf(stderr, "  fuera del codigo traducido\n");
    _exit(4);
}
static void native_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sig; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGBUS, &sa, NULL);
}
static void native_call(void) { ((void (*)(void *))(uintptr_t)h_code)((void *)(uintptr_t)h_ctx); }
static double now(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec * 1e-9; }
#endif

int main(int argc, char **argv) {
    int dump = 0, selftest_only = 0;
    double target = 1.0;
    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "--dump")) dump = 1;
        else if (!strcmp(argv[a], "--selftest")) selftest_only = 1;
        else target = atof(argv[a]);
    }
    if (target < 0.1) target = 0.1;
    init_cond();
    printf("arm11jit2: puntero de %d bits, compilador %s\n", (int)(sizeof(void *) * 8), __VERSION__);
    if (!enc_selftest()) return 1;
    printf("autotest de codificaciones conocidas: OK\n");
    build_program();
    translate();
    printf("traduccion: %d instrucciones guest -> %d palabras host (con prologo, epilogo y despachador)\n", gn, hn);
    if (dump) {
        for (int k = 0; k < hn; k++) printf("host[%03d] = 0x%08x\n", k, (unsigned)hbuf[k]);
        return 0;
    }

    /* 1) Verificacion en el arnes (interprete del codigo host) */
    use_harness = 1;
    setup_machine();
    install();
    memset(is_start, 0, sizeof is_start);
    for (int k = 0; k < gn; k++) is_start[hostidx[k]] = 1;
    const u32 hit = 2;
    set_regs(hit);
    hrun(400000000ull);
    int ok = check(hit);
    u64 want = guest_total(hit);
    printf("arnes: resultado de fib(%d) x%u: %s\n", FIB_N, hit, ok ? "OK" : "FALLO");
    printf("arnes: instrucciones guest ejecutadas %llu (esperadas %llu): %s\n",
           (unsigned long long)st_guest, (unsigned long long)want, st_guest == want ? "OK" : "FALLO");
    if (!ok || st_guest != want) return 1;
    printf("arnes: %.2f instrucciones host por instruccion guest (%.2f contando solo las ejecutadas)\n",
           (double)st_fetched / (double)st_guest, (double)st_exec / (double)st_guest);

#ifdef __arm__
    if (!selftest_only) {
        use_harness = 0;
        setup_machine();
        install();
        native_signals();
        set_regs(hit);
        native_call();
        ok = check(hit);
        printf("nativo: verificacion %s\n", ok ? "OK" : "FALLO");
        if (!ok) return 1;

        u32 iters = 4;
        for (;;) {
            set_regs(iters);
            double t0 = now();
            native_call();
            double dt = now() - t0;
            if (dt >= 0.05) { iters = (u32)((double)iters * target / dt); if (iters < 1) iters = 1; break; }
            iters *= 4;
        }
        double best = 0;
        for (int pass = 1; pass <= 3; pass++) {
            set_regs(iters);
            double t0 = now();
            native_call();
            double dt = now() - t0;
            if (!check(iters)) { printf("nativo: resultado incorrecto en la pasada %d\n", pass); return 1; }
            double mips = (double)guest_total(iters) / dt / 1e6;
            if (mips > best) best = mips;
            printf("pasada %d: %.2f s, %.1f MIPS guest\n", pass, dt, mips);
        }
        printf("MEJOR (hito 2, fibonacci con memoria paginada y pila): %.1f MIPS guest\n", best);
        printf("Referencias en este TV: interprete 31.6 MIPS; hito 1 (bucle ideal) 922 MIPS;\n");
        printf("la 3DS vieja necesita ~200-270 MIPS y la New 3DS ~600-800.\n");
    }
#else
    (void)selftest_only; (void)target;
    printf("(en esta maquina solo se ejecuta el arnes; el codigo nativo requiere ARM)\n");
#endif
    return 0;
}
