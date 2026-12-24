/* PICA200 por software: renderizador de referencia para las listas de ordenes de la GPU. Se incluye desde
 * arm11jit7.c (usa k_xl, kerr, kexit, VRAM_BASE, LIN_BASE, gx_tiled, gx_decode, gx_encode y gsp_bpp).
 *
 * Cubre: cargas de registros, vertex shader (sin geometry shader), atributos en bufer y fijos, triangulos en lista,
 * tira y abanico, recorte, descarte de caras, tijera, 6 etapas de combinacion, test alfa, profundidad y mezcla,
 * y 3 unidades de textura 2D (todos los formatos, ETC1 incluido; mas cercano y bilineal; los 4 modos de repeticion).
 * Solo se usa el nivel 0: sin mipmaps. NO cubre (se para con un mensaje): cubemaps y texturas procedurales, iluminacion, niebla, stencil, operaciones logicas distintas de copia,
 * modo inmediato. Calcula en float de 32 bits, no en float24 como el hardware: puede haber diferencias de redondeo. */

#define PICA_REGS 0x300
static struct {
    u32 r[PICA_REGS];
    u32 code[512], desc[128];
    u32 code_at, desc_at;
    float fu[96][4];
    u32 fu_index, fu_buf[4], fu_n;
    float fixed[16][4];
    u32 fix_index, fix_buf[3], fix_n;
    u32 lut[24][256], lut_gen;
    u32 tlut[6][256], tlut_gen;                /* textura procedural y niebla */
    float imm[16][4];                          /* modo inmediato: el vertice que se esta formando */
    u32 imm_attr, imm_n;
    u32 draws, tris, pixels;
    u8 stage[6], nstage;                      /* etapas de combinacion que hay que evaluar en este dibujo */
    u64 us_list, us_fill, us_copy;            /* tiempo real gastado, para saber donde optimizar */
    int irq;                                  /* se ha escrito FINALIZE: hay que avisar */
} pica;

#ifdef PICA_GL
static void gl_reset(void);
static void gl_flush_list(void);
static void gl_fill(u32 start, u32 end, u32 val);
#else
static void gl_reset(void) {}
static void gl_flush_list(void) {}
#endif
static void pica_reset(void) { memset(&pica, 0, sizeof pica); gl_reset(); }
static void pica_fail(const char *m, u32 v) {
    if (kexit) return;
    char b[160];
    snprintf(b, sizeof b, "GPU: %s (0x%08x)", m, v);
    kerr(b);
    kexit = 1;
}
/* direccion fisica -> puntero del guest */
static u8 *pica_mem(u32 phys, u32 size, int wr) {
    if (phys >= 0x20000000u && phys < 0x28000000u) return k_xl(LIN_BASE + (phys - 0x20000000u), size, wr);
    if (phys >= 0x18000000u && phys < 0x18600000u) return k_xl(VRAM_BASE + (phys - 0x18000000u), size, wr);
    return NULL;
}
static float f_bits(u32 v) { float f; memcpy(&f, &v, 4); return f; }
static float f24(u32 v) {                                        /* 1 signo, 7 exponente (sesgo 63), 16 mantisa */
    u32 m = v & 0xFFFF, e = (v >> 16) & 0x7F, s = (v >> 23) & 1;
    if (!e && !m) return s ? -0.0f : 0.0f;
    return f_bits((s << 31) | ((e == 0x7F ? 255u : e + 64u) << 23) | (m << 7));
}
static void f24x4(const u32 d[3], float out[4]) {                /* 4 float24 empaquetados en 3 palabras, w primero */
    out[3] = f24(d[0] >> 8);
    out[2] = f24(((d[0] & 0xFF) << 16) | (d[1] >> 16));
    out[1] = f24(((d[1] & 0xFFFF) << 8) | (d[2] >> 24));
    out[0] = f24(d[2] & 0xFFFFFF);
}

/* ---------------- vertex shader ---------------- */
typedef struct { float in[16][4], tmp[16][4], out[16][4]; int a[3], cond[2]; u32 steps; float scratch[3][4]; } Vsh;

static void vsh_src(const Vsh *s, u32 reg, int idx, u32 neg, u32 swz, float v[4]) {
    static const float zero[4] = { 0, 0, 0, 0 };
    const float *p = zero;
    if (reg < 0x10) p = s->in[reg];
    else if (reg < 0x20) p = s->tmp[reg - 0x10];
    else {
        int k = (int)reg - 0x20 + (idx ? s->a[idx - 1] : 0);
        if (k >= 0 && k < 96) p = pica.fu[k];
    }
    for (int i = 0; i < 4; i++) { float x = p[(swz >> (6 - 2 * i)) & 3]; v[i] = neg ? -x : x; }
}
static float pica_mul(float a, float b) { float r = a * b; if (r != r && a == a && b == b) r = 0; return r; }  /* 0*inf = 0 */
static void vsh_store(Vsh *s, u32 dst, u32 d, const float v[4]) {
    float *p = dst < 0x10 ? s->out[dst] : s->tmp[(dst - 0x10) & 15];
    for (int i = 0; i < 4; i++) if (d & (8u >> i)) p[i] = v[i];
}
static int vsh_cond(const Vsh *s, u32 w) {
    int x = s->cond[0] == (int)((w >> 25) & 1), y = s->cond[1] == (int)((w >> 24) & 1);
    switch ((w >> 22) & 3) {
    case 0: return x || y;
    case 1: return x && y;
    case 2: return x;
    default: return y;
    }
}
static int vsh_cmp(u32 op, float a, float b) {
    switch (op) {
    case 0: return a == b;
    case 1: return a != b;
    case 2: return a < b;
    case 3: return a <= b;
    case 4: return a > b;
    case 5: return a >= b;
    default: return 1;
    }
}
/* bloque abierto (CALL, IF o LOOP): al llegar a 'end' se vuelve a 'back' o se repite el bucle */
typedef struct { u32 end, back, left; int loop, step; } VFrame;

static void vsh_run(Vsh *s) {
    VFrame fr[16];
    int nf = 0;
    u32 pc = pica.r[0x2BA] & 0xFFFF;
    for (;;) {
        if (pc >= 512 || ++s->steps > 65536u) { pica_fail("el vertex shader no termina", pc); return; }
        u32 w = pica.code[pc], op = w >> 26, next = pc + 1;
        float a[4], b[4], c[4], v[4];
        if (op >= 0x30) {                                                        /* MADI y MAD */
            int inv = op < 0x38;
            u32 d = pica.desc[w & 31], idx = (w >> 22) & 3;
            u32 s1 = (w >> 17) & 31, s2 = inv ? (w >> 12) & 31 : (w >> 10) & 127, s3 = inv ? (w >> 5) & 127 : (w >> 5) & 31;
            vsh_src(s, s1, 0, (d >> 4) & 1, (d >> 5) & 255, a);
            vsh_src(s, s2, inv ? 0 : (int)idx, (d >> 13) & 1, (d >> 14) & 255, b);
            vsh_src(s, s3, inv ? (int)idx : 0, (d >> 22) & 1, (d >> 23) & 255, c);
            for (int i = 0; i < 4; i++) v[i] = pica_mul(a[i], b[i]) + c[i];
            vsh_store(s, (w >> 24) & 31, d & 15, v);
        } else if (op < 0x20 || op == 0x2E || op == 0x2F) {                      /* aritmetica y CMP */
            int inv = op >= 0x18 && op <= 0x1B;
            u32 d = pica.desc[w & 127], idx = (w >> 19) & 3;
            u32 s1 = inv ? (w >> 14) & 31 : (w >> 12) & 127, s2 = inv ? (w >> 7) & 127 : (w >> 7) & 31, dst = (w >> 21) & 31;
            vsh_src(s, s1, inv ? 0 : (int)idx, (d >> 4) & 1, (d >> 5) & 255, a);
            vsh_src(s, s2, inv ? (int)idx : 0, (d >> 13) & 1, (d >> 14) & 255, b);
            int store = 1;
            switch (op) {
            case 0x00: for (int i = 0; i < 4; i++) v[i] = a[i] + b[i]; break;
            case 0x01: case 0x02: case 0x03: case 0x18: {                         /* DP3, DP4, DPH, DPHI */
                if (op == 0x03 || op == 0x18) a[3] = 1.0f;
                float t = pica_mul(a[0], b[0]) + pica_mul(a[1], b[1]) + pica_mul(a[2], b[2]);
                if (op != 0x01) t += pica_mul(a[3], b[3]);
                for (int i = 0; i < 4; i++) v[i] = t;
                break;
            }
            case 0x04: case 0x19: v[0] = 1.0f; v[1] = pica_mul(a[1], b[1]); v[2] = a[2]; v[3] = b[3]; break;   /* DST */
            case 0x05: { float t = exp2f(a[0]); for (int i = 0; i < 4; i++) v[i] = t; break; }
            case 0x06: { float t = log2f(a[0]); for (int i = 0; i < 4; i++) v[i] = t; break; }
            case 0x08: for (int i = 0; i < 4; i++) v[i] = pica_mul(a[i], b[i]); break;
            case 0x09: case 0x1A: for (int i = 0; i < 4; i++) v[i] = a[i] >= b[i] ? 1.0f : 0.0f; break;
            case 0x0A: case 0x1B: for (int i = 0; i < 4; i++) v[i] = a[i] < b[i] ? 1.0f : 0.0f; break;
            case 0x0B: for (int i = 0; i < 4; i++) v[i] = floorf(a[i]); break;
            case 0x0C: for (int i = 0; i < 4; i++) v[i] = a[i] > b[i] ? a[i] : b[i]; break;
            case 0x0D: for (int i = 0; i < 4; i++) v[i] = a[i] < b[i] ? a[i] : b[i]; break;
            case 0x0E: { float t = 1.0f / a[0]; for (int i = 0; i < 4; i++) v[i] = t; break; }
            case 0x0F: { float t = 1.0f / sqrtf(a[0]); for (int i = 0; i < 4; i++) v[i] = t; break; }
            case 0x12:                                                             /* MOVA */
                for (int i = 0; i < 2; i++) if (d & (8u >> i)) s->a[i] = (a[i] > -128.0f && a[i] < 128.0f) ? (int)a[i] : 0;
                store = 0; break;
            case 0x13: memcpy(v, a, sizeof v); break;
            case 0x2E: case 0x2F:
                s->cond[0] = vsh_cmp((w >> 24) & 7, a[0], b[0]);
                s->cond[1] = vsh_cmp((w >> 21) & 7, a[1], b[1]);
                store = 0; break;
            default: pica_fail("instruccion de shader no soportada", w); return;
            }
            if (store) vsh_store(s, dst, d & 15, v);
        } else {                                                                 /* control de flujo */
            u32 num = w & 0xFF, dst = (w >> 10) & 0xFFF, id = (w >> 22) & 15;
            int boolu = (int)((pica.r[0x2B0] >> id) & 1);
            switch (op) {
            case 0x21: break;                                                    /* NOP */
            case 0x22: return;                                                   /* END */
            case 0x20: case 0x23:                                                /* BREAK, BREAKC */
                if (op == 0x20 || vsh_cond(s, w)) {
                    while (nf && !fr[nf - 1].loop) nf--;
                    if (nf) next = fr[--nf].end;
                }
                break;
            case 0x24: case 0x25: case 0x26:                                     /* CALL, CALLC, CALLU */
                if (op == 0x24 || (op == 0x25 ? vsh_cond(s, w) : boolu)) {
                    if (nf >= 16) { pica_fail("pila del shader llena", pc); return; }
                    fr[nf++] = (VFrame){ dst + num, next, 0, 0, 0 };
                    next = dst;
                }
                break;
            case 0x27: case 0x28:                                                /* IFU, IFC */
                if (op == 0x27 ? boolu : vsh_cond(s, w)) {
                    if (nf >= 16) { pica_fail("pila del shader llena", pc); return; }
                    fr[nf++] = (VFrame){ dst, dst + num, 0, 0, 0 };
                } else next = dst;
                break;
            case 0x29: {                                                         /* LOOP */
                u32 iu = pica.r[0x2B1 + (id & 3)];
                if (nf >= 16) { pica_fail("pila del shader llena", pc); return; }
                s->a[2] = (int)((iu >> 8) & 255);
                fr[nf++] = (VFrame){ dst + 1, next, iu & 255, 1, (int)((iu >> 16) & 255) };
                break;
            }
            case 0x2C: if (vsh_cond(s, w)) next = dst; break;                    /* JMPC */
            case 0x2D: if (boolu != (int)(num & 1)) next = dst; break;           /* JMPU */
            default: pica_fail("instruccion de shader no soportada", w); return;
            }
        }
        pc = next;
        while (nf && pc == fr[nf - 1].end) {
            VFrame *f = &fr[nf - 1];
            if (!f->loop) { pc = f->back; nf--; }
            else if (f->left) { f->left--; s->a[2] += f->step; pc = f->back; break; }
            else nf--;
        }
    }
}

#ifdef __arm__
#include "pica_jit.h"
#endif
static void vsh_exec(Vsh *s) {
#ifdef __arm__
    VjFn fn = vj_get();
    if (fn) { fn(s, pica.fu); return; }
#endif
    vsh_run(s);
}

/* ---------------- vertices ---------------- */
enum { V_X, V_Y, V_Z, V_W, V_QUAT = 4, V_R = 8, V_VIEW = 18, V_U0 = 12, V_U1 = 14, V_U2 = 22, PV_N = 24 };                   /* indices segun la semantica del mapa de salida */
typedef struct { float v[PV_N]; } PVtx;

/* lee el vertice numero idx, ejecuta el shader y reparte las salidas segun SH_OUTMAP */
static void pica_shade(float attr[16][4], PVtx *o);
static void pica_vertex(u32 idx, PVtx *o) {
    float attr[16][4];
    u32 lo = pica.r[0x201], hi = pica.r[0x202], nattr = (hi >> 28) + 1, fixmask = (hi >> 16) & 0xFFF;
    for (u32 i = 0; i < 16; i++) {
        if (i < 12 && i < nattr && !((fixmask >> i) & 1)) { attr[i][0] = attr[i][1] = attr[i][2] = 0; attr[i][3] = 1; }
        else memcpy(attr[i], pica.fixed[i], sizeof attr[i]);
    }
    u32 base = (pica.r[0x200] & 0x1FFFFFFEu) << 3;
    for (u32 b = 0; b < 12; b++) {
        const u32 *cfg = &pica.r[0x203 + 3 * b];
        u32 ncomp = cfg[2] >> 28, stride = (cfg[2] >> 16) & 0xFF;
        if (!ncomp) continue;
        u64 comps = cfg[1] | ((u64)(cfg[2] & 0xFFFF) << 32);
        u32 addr = base + (cfg[0] & 0x0FFFFFFFu) + idx * stride, off = 0;
        for (u32 k = 0; k < ncomp && k < 12; k++) {
            u32 c = (u32)(comps >> (4 * k)) & 15;
            if (c >= 12) { off = ((off + 3) & ~3u) + (c - 11) * 4; continue; }
            u32 f = (c < 8 ? lo >> (4 * c) : hi >> (4 * (c - 8))) & 15, type = f & 3, n = (f >> 2) + 1;
            u32 es = type == 3 ? 4 : type == 2 ? 2 : 1;
            off = (off + es - 1) & ~(es - 1);
            const u8 *p = pica_mem(addr + off, es * n, 0);
            if (!p) { pica_fail("atributo fuera de memoria", addr + off); return; }
            off += es * n;
            if ((fixmask >> c) & 1) continue;
            attr[c][0] = attr[c][1] = attr[c][2] = 0; attr[c][3] = 1;
            for (u32 j = 0; j < n; j++) {
                const u8 *q = p + j * es;
                if (type == 0) attr[c][j] = (float)(s8)q[0];
                else if (type == 1) attr[c][j] = (float)q[0];
                else if (type == 2) attr[c][j] = (float)(s16)(q[0] | ((u32)q[1] << 8));
                else attr[c][j] = f_bits(rdle32(q));
            }
        }
    }
    pica_shade(attr, o);
}
static void pica_shade(float attr[16][4], PVtx *o) {
    Vsh s;
    memset(&s, 0, sizeof s);
    u64 perm = pica.r[0x2BB] | ((u64)pica.r[0x2BC] << 32);
    u32 nin = (pica.r[0x2B9] & 15) + 1;
    for (u32 i = 0; i < nin; i++) memcpy(s.in[(perm >> (4 * i)) & 15], attr[i], sizeof attr[i]);
    vsh_exec(&s);
    memset(o, 0, sizeof *o);
    o->v[V_W] = 1;
    for (int i = 0; i < 4; i++) o->v[V_R + i] = 1;
    u32 mask = pica.r[0x2BD] & 0xFFFF, total = pica.r[0x4F] & 7, slot_n = 0;
    for (u32 reg = 0; reg < 16 && slot_n < total; reg++) {
        if (!((mask >> reg) & 1)) continue;
        u32 map = pica.r[0x50 + slot_n++];
        for (u32 k = 0; k < 4; k++) {
            u32 sem = (map >> (8 * k)) & 31;
            if (sem < PV_N) o->v[sem] = s.out[reg][k];
        }
    }
}

/* ---------------- texturas ---------------- */
/* cada unidad se descodifica entera a RGBA y solo se repite si cambian sus bytes o su descripcion */
typedef struct {
    u32 w, h, fmt, size, addr, border;
    int wrap_s, wrap_t, mag_linear, min_linear, used, valid;
    u8 *px, *raw;
    u32 gen;                                  /* cambia cada vez que se descodifica de nuevo */
} Tex;
static Tex ptex[3];
static const u8 tex_bits[14] = { 32, 24, 16, 16, 16, 16, 16, 8, 8, 8, 4, 4, 4, 8 };

/* un bloque ETC1 de 4x4: deja RGB en out[y][x] */
static void etc1_block(u64 v, u8 out[4][4][4]) {
    static const int mod[8][2] = { {2,8}, {5,17}, {9,29}, {13,42}, {18,60}, {24,80}, {33,106}, {47,183} };
    int flip = (int)(v >> 32) & 1, diff = (int)(v >> 33) & 1, tab[2] = { (int)(v >> 37) & 7, (int)(v >> 34) & 7 };
    int base[2][3];
    for (int c = 0; c < 3; c++) {
        int top = 56 - 8 * c;                                             /* R, G, B */
        if (diff) {
            int b = (int)(v >> (top + 3)) & 31, d = (int)(v >> top) & 7;
            int b2 = (b + (d >= 4 ? d - 8 : d)) & 31;
            base[0][c] = b << 3 | b >> 2; base[1][c] = b2 << 3 | b2 >> 2;
        } else {
            base[0][c] = ((int)(v >> (top + 4)) & 15) * 17; base[1][c] = ((int)(v >> top) & 15) * 17;
        }
    }
    for (int x = 0; x < 4; x++)
        for (int y = 0; y < 4; y++) {
            int i = x * 4 + y, half = (flip ? y : x) >= 2;
            int m = mod[tab[half]][(v >> i) & 1];
            if ((v >> (16 + i)) & 1) m = -m;
            for (int c = 0; c < 3; c++) { int q = base[half][c] + m; out[y][x][c] = (u8)(q < 0 ? 0 : q > 255 ? 255 : q); }
        }
}
static u64 rdle64(const u8 *p) { u64 v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | p[i]; return v; }

/* descodifica en el orden de memoria: la fila 0 es la primera guardada */
static void tex_decode(const Tex *t) {
    static const u8 mx[8] = { 0, 1, 4, 5, 16, 17, 20, 21 };
    if (t->fmt >= 12) {
        u32 bytes = t->fmt == 13 ? 16 : 8;
        const u8 *p = t->raw;
        for (u32 ty = 0; ty < t->h; ty += 8)
            for (u32 tx = 0; tx < t->w; tx += 8)
                for (u32 sub = 0; sub < 4; sub++, p += bytes) {
                    u8 b[4][4][4];
                    u64 alpha = t->fmt == 13 ? rdle64(p) : ~0ull;
                    etc1_block(rdle64(p + bytes - 8), b);
                    for (u32 y = 0; y < 4; y++)
                        for (u32 x = 0; x < 4; x++) {
                            u8 *d = t->px + ((ty + (sub >> 1) * 4 + y) * t->w + tx + (sub & 1) * 4 + x) * 4;
                            memcpy(d, b[y][x], 3);
                            d[3] = (u8)(((alpha >> (4 * (x * 4 + y))) & 15) * 17);
                        }
                }
        return;
    }
    u32 bits = tex_bits[t->fmt];
    for (u32 y = 0; y < t->h; y++)
        for (u32 x = 0; x < t->w; x++) {
            u32 pos = (y & ~7u) * t->w + (x & ~7u) * 8u + mx[x & 7] + (mx[y & 7] << 1);
            const u8 *p = t->raw + pos * bits / 8;
            u8 *d = t->px + (y * t->w + x) * 4;
            u32 n = bits == 4 ? (p[0] >> ((pos & 1) * 4)) & 15 : 0;
            switch (t->fmt) {
            case 0: case 1: case 2: case 3: case 4: gx_decode(t->fmt, p, d); break;
            case 5: d[0] = d[1] = d[2] = p[1]; d[3] = p[0]; break;                        /* IA8 */
            case 6: d[0] = p[1]; d[1] = p[0]; d[2] = 0; d[3] = 255; break;                /* RG8 */
            case 7: d[0] = d[1] = d[2] = p[0]; d[3] = 255; break;                         /* I8 */
            case 8: d[0] = d[1] = d[2] = 0; d[3] = p[0]; break;                           /* A8 */
            case 9: d[0] = d[1] = d[2] = (u8)((p[0] >> 4) * 17); d[3] = (u8)((p[0] & 15) * 17); break;   /* IA4 */
            case 10: d[0] = d[1] = d[2] = (u8)(n * 17); d[3] = 255; break;                /* I4 */
            default: d[0] = d[1] = d[2] = 0; d[3] = (u8)(n * 17); break;                  /* A4 */
            }
        }
}
static int tex_load(int u) {
    static const u16 base[3] = { 0x81, 0x91, 0x99 };
    static const u16 type[3] = { 0x8E, 0x96, 0x9E };
    static const u16 addr[3] = { 0x85, 0x95, 0x9D };
    Tex *t = &ptex[u];
    u32 dim = pica.r[base[u] + 1], par = pica.r[base[u] + 2], fmt = pica.r[type[u]] & 15, at = pica.r[addr[u]] << 3;
    u32 w = (dim >> 16) & 0x7FF, h = dim & 0x7FF;
    if (u == 0 && ((par >> 28) & 7) != 0 && ((par >> 28) & 7) != 2) { pica_fail("tipo de textura sin implementar (cubemap o sombra)", par); return 0; }
    if (fmt > 13 || w < 8 || h < 8 || w > 1024 || h > 1024 || ((w | h) & 7)) { pica_fail("textura no valida", dim); return 0; }
    u32 size = w * h * tex_bits[fmt] / 8;
    const u8 *src = pica_mem(at, size, 0);
    if (!src) { pica_fail("textura fuera de memoria", at); return 0; }
    t->border = pica.r[base[u]];
    t->mag_linear = (par >> 1) & 1; t->min_linear = (par >> 2) & 1;
    t->wrap_t = (par >> 8) & 7; t->wrap_s = (par >> 12) & 7;
    if (t->valid && t->w == w && t->h == h && t->fmt == fmt && !memcmp(t->raw, src, size)) return 1;
    free(t->px); free(t->raw);
    t->px = malloc((size_t)w * h * 4); t->raw = malloc(size);
    if (!t->px || !t->raw) { t->valid = 0; pica_fail("sin memoria para la textura", size); return 0; }
    memcpy(t->raw, src, size);
    t->w = w; t->h = h; t->fmt = fmt; t->size = size; t->valid = 1;
    tex_decode(t);
    { static u32 gen; t->gen = ++gen; }
    return 1;
}
static int tex_wrap(int mode, int x, int size) {
    switch (mode & 3) {
    case 0: return x < 0 ? 0 : x >= size ? size - 1 : x;
    case 1: return x < 0 || x >= size ? -1 : x;                           /* borde */
    case 2: x %= size; return x < 0 ? x + size : x;
    default: x %= 2 * size; if (x < 0) x += 2 * size; return x < size ? x : 2 * size - 1 - x;
    }
}
static void tex_texel(const Tex *t, int s, int v, u8 out[4]) {
    s = tex_wrap(t->wrap_s, s, (int)t->w); v = tex_wrap(t->wrap_t, v, (int)t->h);
    if (s < 0 || v < 0) { for (int k = 0; k < 4; k++) out[k] = (u8)(t->border >> (8 * k)); return; }
    memcpy(out, t->px + ((t->h - 1 - (u32)v) * t->w + (u32)s) * 4, 4);    /* v = 0 es la ultima fila guardada */
}
static void tex_sample(const Tex *t, float u, float v, int linear, u8 out[4]) {
    float x = u * (float)t->w, y = v * (float)t->h;
    if (!(x > -1e6f && x < 1e6f && y > -1e6f && y < 1e6f)) x = y = 0;
    if (!linear) { tex_texel(t, (int)floorf(x), (int)floorf(y), out); return; }
    x -= 0.5f; y -= 0.5f;
    int ix = (int)floorf(x), iy = (int)floorf(y);
    int fx = (int)((x - (float)ix) * 256.0f), fy = (int)((y - (float)iy) * 256.0f);
    u8 q[4][4];
    tex_texel(t, ix, iy, q[0]); tex_texel(t, ix + 1, iy, q[1]); tex_texel(t, ix, iy + 1, q[2]); tex_texel(t, ix + 1, iy + 1, q[3]);
    for (int k = 0; k < 4; k++) {
        int a = q[0][k] * (256 - fx) + q[1][k] * fx, b = q[2][k] * (256 - fx) + q[3][k] * fx;
        out[k] = (u8)((a * (256 - fy) + b * fy + 32768) >> 16);
    }
}

/* ---------------- fragmentos ---------------- */
typedef struct {
    u8 *color, *depth;
    u32 w, h, cfmt, dbytes, dmax;
    int sx0, sy0, sx1, sy1, smode;
} Target;

static int pica_test(u32 func, u32 a, u32 b) {
    switch (func) {
    case 0: return 0;
    case 1: return 1;
    case 2: return a == b;
    case 3: return a != b;
    case 4: return a < b;
    case 5: return a <= b;
    case 6: return a > b;
    default: return a >= b;
    }
}
static int clamp255(int x) { return x < 0 ? 0 : x > 255 ? 255 : x; }
static int tev_rgb_op(u32 op, const u8 s[4], int k) {
    switch (op) {
    case 0: return s[k];
    case 1: return 255 - s[k];
    case 2: return s[3];
    case 3: return 255 - s[3];
    case 4: return s[0];
    case 5: return 255 - s[0];
    case 8: return s[1];
    case 9: return 255 - s[1];
    case 12: return s[2];
    case 13: return 255 - s[2];
    default: return s[k];
    }
}
static int tev_a_op(u32 op, const u8 s[4]) {
    static const int ch[4] = { 3, 0, 1, 2 };
    int v = s[ch[(op >> 1) & 3]];
    return (op & 1) ? 255 - v : v;
}
static int tev_fn(u32 f, int a, int b, int c) {
    switch (f) {
    case 0: return a;
    case 1: return a * b / 255;
    case 2: return a + b;
    case 3: return a + b - 128;
    case 4: return (a * c + b * (255 - c)) / 255;
    case 5: return a - b;
    case 8: return (a * b + 255 * c) / 255;
    case 9: return clamp255(a + b) * c / 255;
    default: return a;
    }
}
static const u16 tev_base[6] = { 0xC0, 0xC8, 0xD0, 0xD8, 0xF0, 0xF8 };

/* Una etapa que solo repite la anterior no cambia nada. Se descartan si ninguna etapa lee el bufer (fuente 13),
 * que es lo unico que depende de la posicion de cada etapa. nstage 0 significa "sale el color primario". */
#include "pica_light.h"
#include "pica_proc.h"
static int proc_used;
static void pica_plan(void) {
    int usebuf = 0;
    for (int i = 0; i < 6; i++)
        for (int j = 0; j < 6; j++)
            if (((pica.r[tev_base[i]] >> (j < 3 ? 4 * j : 16 + 4 * (j - 3))) & 15) == 13) usebuf = 1;
    pica.nstage = 0;
    for (int i = 0; i < 6; i++) {
        const u32 *r = &pica.r[tev_base[i]];
        int same = i > 0 && !usebuf && (r[0] & 0x000F000Fu) == 0x000F000Fu && !(r[1] & 0x0000700Fu) && !(r[2] & 0x000F000Fu) && !(r[4] & 0x00030003u);
        if (!same) pica.stage[pica.nstage++] = (u8)i;
    }
    const u32 *r = &pica.r[tev_base[0]];
    if (pica.nstage == 1 && !(r[0] & 0x000F000Fu) && !(r[1] & 0x0000700Fu) && !(r[2] & 0x000F000Fu) && !(r[4] & 0x00030003u)) pica.nstage = 0;
}
static void pica_combine(const u8 prim[4], const u8 tex[4][4], u8 out[4]) {
    if (!pica.nstage) { memcpy(out, prim, 4); return; }
    u8 prev[4] = { 0, 0, 0, 0 }, buf[4] = { 0, 0, 0, 0 }, next[4];
    u32 init = pica.r[0xFD], upd = pica.r[0xE0];
    for (int k = 0; k < 4; k++) next[k] = (u8)(init >> (8 * k));
    for (int n = 0; n < pica.nstage; n++) {
        int i = pica.stage[n];
        const u32 *r = &pica.r[tev_base[i]];
        u8 cst[4], in[6][4], res[4];
        for (int k = 0; k < 4; k++) cst[k] = (u8)(r[3] >> (8 * k));
        for (int j = 0; j < 6; j++) {
            u32 src = (r[0] >> (j < 3 ? 4 * j : 16 + 4 * (j - 3))) & 15;
            const u8 *p = src == 0 ? prim : src == 1 ? frag_light[0] : src == 2 ? frag_light[1] : src >= 3 && src <= 6 ? tex[src - 3] : src == 13 ? buf : src == 14 ? cst : prev;
            memcpy(in[j], p, 4);
        }
        u32 frgb = r[2] & 15, fa = (r[2] >> 16) & 15;
        int a[3], b[3];
        for (int j = 0; j < 3; j++) b[j] = tev_a_op((r[1] >> (12 + 4 * j)) & 7, in[3 + j]);
        for (int k = 0; k < 3; k++) {
            for (int j = 0; j < 3; j++) a[j] = tev_rgb_op((r[1] >> (4 * j)) & 15, in[j], k);
            res[k] = (u8)clamp255(tev_fn(frgb, a[0], a[1], a[2]));
        }
        res[3] = (u8)clamp255(tev_fn(fa, b[0], b[1], b[2]));
        if (frgb == 6 || frgb == 7) {                                        /* DOT3 */
            int sum = 0;
            for (int k = 0; k < 3; k++) {
                int x = tev_rgb_op(r[1] & 15, in[0], k), y = tev_rgb_op((r[1] >> 4) & 15, in[1], k);
                sum += ((2 * x - 255) * (2 * y - 255) + 128) / 256;
            }
            res[0] = res[1] = res[2] = (u8)clamp255(sum);
            if (frgb == 7) res[3] = res[0];
        }
        for (int k = 0; k < 4; k++) {
            u32 sc = (r[4] >> (k < 3 ? 0 : 16)) & 3;
            prev[k] = (u8)clamp255(res[k] << (sc < 3 ? sc : 0));
        }
        memcpy(buf, next, 4);
        if (i < 4) {
            if ((upd >> (8 + i)) & 1) memcpy(next, prev, 3);
            if ((upd >> (12 + i)) & 1) next[3] = prev[3];
        }
    }
    memcpy(out, prev, 4);
}
static int blend_factor(u32 f, const u8 s[4], const u8 d[4], const u8 c[4], int k) {
    switch (f) {
    case 0: return 0;
    case 1: return 255;
    case 2: return s[k];
    case 3: return 255 - s[k];
    case 4: return d[k];
    case 5: return 255 - d[k];
    case 6: return s[3];
    case 7: return 255 - s[3];
    case 8: return d[3];
    case 9: return 255 - d[3];
    case 10: return c[k];
    case 11: return 255 - c[k];
    case 12: return c[3];
    case 13: return 255 - c[3];
    case 14: return k == 3 ? 255 : (s[3] < 255 - d[3] ? s[3] : 255 - d[3]);
    default: return 255;
    }
}
static void pica_blend(const u8 s[4], const u8 d[4], u8 o[4]) {
    u32 f = pica.r[0x101], cc = pica.r[0x103];
    u8 c[4] = { (u8)cc, (u8)(cc >> 8), (u8)(cc >> 16), (u8)(cc >> 24) };
    for (int k = 0; k < 4; k++) {
        u32 eq = (f >> (k < 3 ? 0 : 8)) & 7;
        u32 fs = (f >> (k < 3 ? 16 : 24)) & 15, fd = (f >> (k < 3 ? 20 : 28)) & 15;
        int a = s[k] * blend_factor(fs, s, d, c, k), b = d[k] * blend_factor(fd, s, d, c, k), v;
        switch (eq) {
        case 1: v = (a - b) / 255; break;
        case 2: v = (b - a) / 255; break;
        case 3: v = s[k] < d[k] ? s[k] : d[k]; break;
        case 4: v = s[k] > d[k] ? s[k] : d[k]; break;
        default: v = (a + b) / 255; break;
        }
        o[k] = (u8)clamp255(v);
    }
}
static void pica_fragment(const Target *t, int x, int y, float z, const u8 prim[4], const u8 tex[4][4]) {
    if (t->smode) {
        int inside = x >= t->sx0 && x <= t->sx1 && y >= t->sy0 && y <= t->sy1;
        if (t->smode == 3 ? !inside : inside) return;
    }
    u8 src[4];
    pica_combine(prim, tex, src);
    u32 at = pica.r[0x104];
    if ((at & 1) && !pica_test((at >> 4) & 7, src[3], (at >> 8) & 255)) return;
    if ((pica.r[0xE0] & 7) == 5) fog_apply(z, src);
    u32 pos = gx_tiled((u32)x, t->h - 1 - (u32)y, t->w), dm = pica.r[0x107];
    if (t->depth) {
        u8 *p = t->depth + pos * t->dbytes;
        u32 nz = z <= 0 ? 0 : z >= 1 ? t->dmax : (u32)(z * (float)t->dmax);
        u32 oz = p[0] | ((u32)p[1] << 8) | (t->dbytes > 2 ? (u32)p[2] << 16 : 0);
        if ((dm & 1) && !pica_test((dm >> 4) & 7, nz, oz)) return;
        if ((dm & 1) && (dm & 0x1000) && (pica.r[0x115] & 2)) {
            p[0] = (u8)nz; p[1] = (u8)(nz >> 8);
            if (t->dbytes > 2) p[2] = (u8)(nz >> 16);
        }
    }
    pica.pixels++;
    u32 mask = (dm >> 8) & 15;
    if (!mask || !pica.r[0x113]) return;
    u8 *p = t->color + pos * (u32)gsp_bpp(t->cfmt), dst[4], res[4];
    u32 bf = pica.r[0x101];
    int blend = (pica.r[0x100] >> 8) & 1;
    /* mezcla por alfa (la que deja citro3d) con fragmento opaco: sale el propio fragmento */
    if (mask == 15 && (!blend || (src[3] == 255 && (bf & 0x0707u) == 0 && (bf >> 16) == 0x7676u))) { gx_encode(t->cfmt, src, p); return; }
    gx_decode(t->cfmt, p, dst);
    if (blend) pica_blend(src, dst, res);
    else memcpy(res, src, 4);
    for (int k = 0; k < 4; k++) if (!((mask >> k) & 1)) res[k] = dst[k];
    gx_encode(t->cfmt, res, p);
}

/* ---------------- triangulos ---------------- */
typedef struct { int x, y; float zw, iw, col[4], uv[3][2], uv3[2], quat[4], view[3]; } Scr;           /* x, y en 1/16 de pixel */

static int to_screen(const PVtx *v, Scr *s) {
    float iw = 1.0f / v->v[V_W];
    float x = (v->v[V_X] * iw + 1.0f) * f24(pica.r[0x41]) + (float)(pica.r[0x68] & 0x3FF);
    float y = (v->v[V_Y] * iw + 1.0f) * f24(pica.r[0x43]) + (float)((pica.r[0x68] >> 16) & 0x3FF);
    if (!(x > -2048.0f && x < 4096.0f && y > -2048.0f && y < 4096.0f)) return 0;
    s->x = (int)lrintf(x * 16.0f); s->y = (int)lrintf(y * 16.0f);
    s->zw = v->v[V_Z] * iw; s->iw = iw;
    for (int k = 0; k < 4; k++) s->col[k] = v->v[V_R + k] * iw;
    for (int k = 0; k < 4; k++) s->quat[k] = v->v[V_QUAT + k] * iw;
    for (int k = 0; k < 3; k++) s->view[k] = v->v[V_VIEW + k] * iw;
    static const u8 at[3] = { V_U0, V_U1, V_U2 };
    { u32 c3 = (pica.r[0x80] >> 8) & 3; for (int k = 0; k < 2; k++) s->uv3[k] = v->v[at[c3 < 3 ? c3 : 0] + k] * iw; }
    for (int u = 0; u < 3; u++) {
        int from = u == 2 && (pica.r[0x80] & 0x2000) ? 1 : u;              /* la unidad 2 puede usar las coordenadas 1 */
        for (int k = 0; k < 2; k++) s->uv[u][k] = v->v[at[from] + k] * iw;
    }
    return 1;
}
static long long edge(const Scr *a, const Scr *b, int px, int py) {
    return (long long)(b->x - a->x) * (py - a->y) - (long long)(b->y - a->y) * (px - a->x);
}
static int top_left(const Scr *a, const Scr *b) { return b->y < a->y || (b->y == a->y && b->x < a->x); }

static void pica_raster(const Target *t, const Scr *a, const Scr *b, const Scr *c) {
    long long area = edge(a, b, c->x, c->y);
    if (!area) return;
    u32 cull = pica.r[0x40] & 3;
    if (cull == 1 && area > 0) return;
    if (cull >= 2 && area < 0) return;
    if (area < 0) { const Scr *q = b; b = c; c = q; area = -area; }
    int x0 = a->x, x1 = a->x, y0 = a->y, y1 = a->y;
    if (b->x < x0) x0 = b->x;
    if (c->x < x0) x0 = c->x;
    if (b->x > x1) x1 = b->x;
    if (c->x > x1) x1 = c->x;
    if (b->y < y0) y0 = b->y;
    if (c->y < y0) y0 = c->y;
    if (b->y > y1) y1 = b->y;
    if (c->y > y1) y1 = c->y;
    x0 >>= 4; y0 >>= 4; x1 = (x1 + 15) >> 4; y1 = (y1 + 15) >> 4;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int)t->w - 1) x1 = (int)t->w - 1;
    if (y1 > (int)t->h - 1) y1 = (int)t->h - 1;
    int ba = top_left(b, c) ? 0 : -1, bb = top_left(c, a) ? 0 : -1, bc = top_left(a, b) ? 0 : -1;
    float scale = f24(pica.r[0x4D]), offs = f24(pica.r[0x4E]);
    /* las funciones de borde son lineales: se avanzan sumando en vez de multiplicar en cada pixel */
    int flat = 1;
    for (int k = 0; k < 4; k++) {
        float v = a->col[k] / a->iw;
        if (b->col[k] / b->iw != v || c->col[k] / c->iw != v) flat = 0;
    }
    u8 col[4];
    if (flat) for (int k = 0; k < 4; k++) { float v = a->col[k] / a->iw; col[k] = (u8)(v <= 0 ? 0 : v >= 1 ? 255 : (int)(v * 255.0f + 0.5f)); }
    int need_z = t->depth != NULL || (pica.r[0xE0] & 7) == 5;
    /* sin mipmaps no hace falta el nivel de detalle: se elige el filtro de reduccion o de ampliacion por triangulo */
    int linear[3] = { 0, 0, 0 }, textured = ptex[0].used || ptex[1].used || ptex[2].used;
    for (int u = 0; u < 3; u++) {
        if (!ptex[u].used) continue;
        float ax = a->uv[u][0] / a->iw, ay = a->uv[u][1] / a->iw;
        float texels = fabsf((b->uv[u][0] / b->iw - ax) * (c->uv[u][1] / c->iw - ay) - (b->uv[u][1] / b->iw - ay) * (c->uv[u][0] / c->iw - ax)) * (float)(ptex[u].w * ptex[u].h);
        linear[u] = texels > (float)area / 256.0f ? ptex[u].min_linear : ptex[u].mag_linear;
    }
    u8 tex[4][4];
    memset(tex, 0, sizeof tex);
    long long dax = -16LL * (c->y - b->y), day = 16LL * (c->x - b->x);
    long long dbx = -16LL * (a->y - c->y), dby = 16LL * (a->x - c->x);
    long long dcx = -16LL * (b->y - a->y), dcy = 16LL * (b->x - a->x);
    int sx = x0 * 16 + 8, sy = y0 * 16 + 8;                               /* centro del pixel */
    long long ra = edge(b, c, sx, sy), rb = edge(c, a, sx, sy), rc = edge(a, b, sx, sy);
    for (int y = y0; y <= y1; y++, ra += day, rb += dby, rc += dcy) {
        long long ea = ra, eb = rb, ec = rc;
        int seen = 0;
        for (int x = x0; x <= x1; x++, ea += dax, eb += dbx, ec += dcx) {
            if (ea + ba < 0 || eb + bb < 0 || ec + bc < 0) { if (seen) break; continue; }
            seen = 1;
            float z = 0;
            if (need_z || !flat || textured || lit.on || proc_used) {
                float la = (float)ea / (float)area, lb = (float)eb / (float)area, lc = (float)ec / (float)area;
                float iw = la * a->iw + lb * b->iw + lc * c->iw;
                z = (la * a->zw + lb * b->zw + lc * c->zw) * scale + offs;
                if (!(pica.r[0x6D] & 1)) z /= iw;                         /* bufer W */
                if (!flat)
                    for (int k = 0; k < 4; k++) {
                        float v = (la * a->col[k] + lb * b->col[k] + lc * c->col[k]) / iw;
                        col[k] = (u8)(v <= 0 ? 0 : v >= 1 ? 255 : (int)(v * 255.0f + 0.5f));
                    }
                for (int u = 0; u < 3 && textured; u++)
                    if (ptex[u].used)
                        tex_sample(&ptex[u], (la * a->uv[u][0] + lb * b->uv[u][0] + lc * c->uv[u][0]) / iw,
                                   (la * a->uv[u][1] + lb * b->uv[u][1] + lc * c->uv[u][1]) / iw, linear[u], tex[u]);
                if (proc_used)
                    proc_sample((la * a->uv3[0] + lb * b->uv3[0] + lc * c->uv3[0]) / iw, (la * a->uv3[1] + lb * b->uv3[1] + lc * c->uv3[1]) / iw, tex[3]);
                if (lit.on) {
                    float q[4], vw[3];
                    for (int k = 0; k < 4; k++) q[k] = (la * a->quat[k] + lb * b->quat[k] + lc * c->quat[k]) / iw;
                    for (int k = 0; k < 3; k++) vw[k] = (la * a->view[k] + lb * b->view[k] + lc * c->view[k]) / iw;
                    pica_lighting(q, vw, (const u8 (*)[4])tex);
                }
            }
            pica_fragment(t, x, y, z, col, (const u8 (*)[4])tex);
        }
    }
}
/* recorte Sutherland-Hodgman en coordenadas homogeneas: w > 0, -w <= x,y <= w, -w <= z <= 0 */
static float clip_dist(const PVtx *v, int plane) {
    const float *p = v->v;
    switch (plane) {
    case 0: return p[V_W] - 0.000001f;
    case 1: return p[V_W] - p[V_X];
    case 2: return p[V_W] + p[V_X];
    case 3: return p[V_W] - p[V_Y];
    case 4: return p[V_W] + p[V_Y];
    case 5: return p[V_W] + p[V_Z];
    default: return -p[V_Z];
    }
}
static void pica_triangle(const Target *t, const PVtx *v0, const PVtx *v1, const PVtx *v2) {
    PVtx poly[2][12];
    int n = 3, cur = 0;
    poly[0][0] = *v0; poly[0][1] = *v1; poly[0][2] = *v2;
    for (int i = 1; lit.on && i < 3; i++) {                       /* q y -q giran igual: se interpola por el camino corto */
        float d = 0;
        for (int k = 0; k < 4; k++) d += poly[0][0].v[V_QUAT + k] * poly[0][i].v[V_QUAT + k];
        if (d < 0) for (int k = 0; k < 4; k++) poly[0][i].v[V_QUAT + k] = -poly[0][i].v[V_QUAT + k];
    }
    pica.tris++;
    for (int pl = 0; pl < 7 && n >= 3; pl++) {
        int m = 0;
        for (int i = 0; i < n; i++) {
            const PVtx *a = &poly[cur][i], *b = &poly[cur][(i + 1) % n];
            float da = clip_dist(a, pl), db = clip_dist(b, pl);
            if (da >= 0 && m < 12) poly[cur ^ 1][m++] = *a;
            if ((da >= 0) != (db >= 0) && m < 12) {
                float k = da / (da - db);
                for (int j = 0; j < PV_N; j++) poly[cur ^ 1][m].v[j] = a->v[j] + (b->v[j] - a->v[j]) * k;
                m++;
            }
        }
        n = m; cur ^= 1;
    }
    Scr s[12];
    if (n < 3) return;
    for (int i = 0; i < n; i++) if (!to_screen(&poly[cur][i], &s[i])) return;
    for (int i = 1; i + 1 < n; i++) pica_raster(t, &s[0], &s[i], &s[i + 1]);
}

/* ---------------- dibujo ---------------- */
static int pica_unsupported(void) {
    ptex[0].used = ptex[1].used = ptex[2].used = 0;
    if ((pica.r[0x229] & 3) == 2) { pica_fail("geometry shader sin implementar", pica.r[0x229]); return 1; }
    lit.on = (int)(pica.r[0x8F] & 1); lit.c0 = pica.r[0x1C3]; lit.c1 = pica.r[0x1C4];
    memset(frag_light, 0, sizeof frag_light);
    if (lit.on) {
        if (lit.c0 & ((1u << 0) | (1u << 16) | (1u << 17) | (1u << 19))) { pica_fail("sombras sin implementar", lit.c0); return 1; }
        u32 bump = (lit.c0 >> 28) & 3, sel = (lit.c0 >> 22) & 3;
        if (bump && sel < 3 && ((pica.r[0x80] >> sel) & 1)) ptex[sel].used = 1;
    }
    u32 fog = pica.r[0xE0] & 7;
    if (fog == 7) { pica_fail("modo gas sin implementar", pica.r[0xE0]); return 1; }
    proc_used = 0;
    if (pica.r[0x105] & 1) { pica_fail("stencil sin implementar", pica.r[0x105]); return 1; }
    if (!((pica.r[0x100] >> 8) & 1) && (pica.r[0x102] & 15) != 3) { pica_fail("operacion logica sin implementar", pica.r[0x102]); return 1; }
    for (int i = 0; i < 6; i++) {
        u32 src = pica.r[tev_base[i]], fn = pica.r[tev_base[i] + 2];
        for (int j = 0; j < 6; j++) {
            u32 f = j < 3 ? fn & 15 : (fn >> 16) & 15;
            u32 used = f == 0 ? 1 : (f == 4 || f == 8 || f == 9) ? 3 : 2;       /* cuantas entradas lee la funcion */
            if ((u32)(j % 3) >= used) continue;
            u32 x = (src >> (j < 3 ? 4 * j : 16 + 4 * (j - 3))) & 15;
            if (x == 6 && ((pica.r[0x80] >> 10) & 1)) proc_used = 1;
            if (x >= 3 && x <= 5 && ((pica.r[0x80] >> (x - 3)) & 1)) ptex[x - 3].used = 1;
        }
    }
    return 0;
}
#ifdef PICA_GL
#include "pica_gl.h"
#endif
#define IMM_MAX 8192
static float imm_buf[IMM_MAX][16][4];
static void pica_draw(int indexed) {                       /* 0 = lineal, 1 = con indices, 2 = modo inmediato */
    if (pica_unsupported()) return;
    Target t;
    memset(&t, 0, sizeof t);
    u32 dim = pica.r[0x11E], dfmt = pica.r[0x116] & 3;
    t.w = dim & 0x7FF; t.h = ((dim >> 12) & 0x3FF) + 1;
    t.cfmt = (pica.r[0x117] >> 16) & 7;
    if (!t.w || (t.w & 7) || t.w > 1024 || t.cfmt > 4) { pica_fail("framebuffer no valido", dim); return; }
    t.color = pica_mem(pica.r[0x11D] << 3, t.w * t.h * (u32)gsp_bpp(t.cfmt), 1);
    if (!t.color) { pica_fail("framebuffer de color fuera de memoria", pica.r[0x11D] << 3); return; }
    if (pica.r[0x107] & 1) {
        t.dbytes = dfmt == 0 ? 2 : dfmt == 3 ? 4 : 3;
        t.dmax = dfmt == 0 ? 0xFFFFu : 0xFFFFFFu;
        t.depth = pica_mem(pica.r[0x11C] << 3, t.w * t.h * t.dbytes, 1);
        if (!t.depth) { pica_fail("framebuffer de profundidad fuera de memoria", pica.r[0x11C] << 3); return; }
    }
    t.smode = (int)(pica.r[0x65] & 3);
    t.sx0 = (int)(pica.r[0x66] & 0x3FF); t.sy0 = (int)((pica.r[0x66] >> 16) & 0x3FF);
    t.sx1 = (int)(pica.r[0x67] & 0x3FF); t.sy1 = (int)((pica.r[0x67] >> 16) & 0x3FF);

    u32 count = indexed == 2 ? pica.imm_n : pica.r[0x228], mode = (pica.r[0x25E] >> 8) & 3;
    if (count > 0x40000u) { pica_fail("demasiados vertices", count); return; }
    for (int u = 0; u < 3; u++) if (ptex[u].used && !tex_load(u)) return;
    pica_plan();
    u32 ib = ((pica.r[0x200] & 0x1FFFFFFEu) << 3) + (pica.r[0x227] & 0x0FFFFFFFu), wide = pica.r[0x227] >> 31;
    pica.draws++;
    PVtx v[3], cur;
    void (*tri)(const Target *, const PVtx *, const PVtx *, const PVtx *) = pica_triangle;
#ifdef PICA_GL
    int use_gl = gl_start();
    if (use_gl) { if (!gl_begin(&t)) return; tri = gl_triangle; }
#endif
    u32 have = 0, strip = 0;
#ifdef PICA_GL
    double t_start = use_gl ? gl_ms() : 0;
#endif
    for (u32 i = 0; i < count && !kexit; i++) {
        u32 idx = i + pica.r[0x22A];
        if (indexed == 1) {
            const u8 *p = pica_mem(ib + i * (wide ? 2 : 1), wide ? 2 : 1, 0);
            if (!p) { pica_fail("indices fuera de memoria", ib); return; }
            idx = wide ? p[0] | ((u32)p[1] << 8) : p[0];
        }
        if (indexed == 2) pica_shade(imm_buf[i], &cur);
        else pica_vertex(idx, &cur);
        if (kexit) return;
        if (have < 2) { v[have++] = cur; continue; }
        v[2] = cur;
        if (mode == 1) {                                                        /* tira: orientacion alterna */
            if (strip++ & 1) tri(&t, &v[1], &v[0], &v[2]);
            else tri(&t, &v[0], &v[1], &v[2]);
            v[0] = v[1]; v[1] = cur;
        } else if (mode == 2) {                                                 /* abanico */
            tri(&t, &v[0], &v[1], &v[2]);
            v[1] = cur;
        } else {                                                                /* lista */
            tri(&t, &v[0], &v[1], &v[2]);
            have = 0;
        }
    }
#ifdef PICA_GL
    if (use_gl) { gl_send(); gl.t_vert += gl_ms() - t_start; }
#endif
}

/* ---------------- registros y listas de ordenes ---------------- */
/* los vertices del modo inmediato se acumulan y se dibujan juntos cuando llega cualquier otra orden */
static void imm_flush(void) {
    if (!pica.imm_n) return;
    pica_draw(2);
    pica.imm_n = 0;
}
static void pica_write(u32 reg, u32 val, u32 bytes) {
    if (reg >= PICA_REGS) return;
    if (pica.imm_n && (reg < 0x233 || reg > 0x235)) imm_flush();
    u32 m = ((bytes & 1) ? 0x000000FFu : 0) | ((bytes & 2) ? 0x0000FF00u : 0) | ((bytes & 4) ? 0x00FF0000u : 0) | ((bytes & 8) ? 0xFF000000u : 0);
    pica.r[reg] = (pica.r[reg] & ~m) | (val & m);
    u32 v = pica.r[reg];
    if (reg == 0x10) pica.irq = 1;
    else if (reg == 0x22E) pica_draw(0);
    else if (reg == 0x22F) pica_draw(1);
    else if (reg == 0x232) { pica.fix_index = v & 15; pica.fix_n = 0; pica.imm_attr = 0; }
    else if (reg >= 0x1C8 && reg <= 0x1CF) {                                  /* tablas de iluminacion */
        u32 table = (pica.r[0x1C5] >> 8) & 31, at = pica.r[0x1C5] & 255;
        if (table < 24 && pica.lut[table][at] != val) { pica.lut[table][at] = val; pica.lut_gen++; }
        pica.r[0x1C5] = (pica.r[0x1C5] & ~255u) | ((at + 1) & 255);
    }
    else if ((reg >= 0xB0 && reg <= 0xB7) || (reg >= 0xE8 && reg <= 0xEF)) {   /* tablas procedurales y de niebla */
        int table = 5;
        u32 at, size = 128;
        if (reg <= 0xB7) {
            static const signed char map[8] = { 0, -1, 1, 2, 3, 4, -1, -1 };
            u32 ref = (pica.r[0xAF] >> 8) & 15;
            table = ref < 8 ? map[ref] : -1;
            at = pica.r[0xAF] & 255;
            if (table >= 3) size = 256;
            pica.r[0xAF] = (pica.r[0xAF] & ~255u) | ((at + 1) & 255);
        } else {
            at = pica.r[0xE6] & 0xFFFF;
            pica.r[0xE6] = (pica.r[0xE6] & ~0xFFFFu) | ((at + 1) & 0xFFFF);
        }
        if (table >= 0 && pica.tlut[table][at % size] != val) { pica.tlut[table][at % size] = val; pica.tlut_gen++; }
    }
    else if (reg >= 0x233 && reg <= 0x235) {
        pica.fix_buf[pica.fix_n++] = val;
        if (pica.fix_n == 3) {
            pica.fix_n = 0;
            if (pica.fix_index == 15) {
                u32 need = (pica.r[0x242] & 15) + 1;
                f24x4(pica.fix_buf, pica.imm[pica.imm_attr++ & 15]);
                if (pica.imm_attr >= need) {
                    pica.imm_attr = 0;
                    if (pica.imm_n >= IMM_MAX) { pica_fail("demasiados vertices en modo inmediato", pica.imm_n); return; }
                    memcpy(imm_buf[pica.imm_n++], pica.imm, sizeof pica.imm);
                }
            }
            else if (pica.fix_index < 12) f24x4(pica.fix_buf, pica.fixed[pica.fix_index++]);
        }
    }
    else if (reg == 0x2C0) { pica.fu_index = v; pica.fu_n = 0; }
    else if (reg >= 0x2C1 && reg <= 0x2C8) {
        int wide = (int)(pica.fu_index >> 31);
        pica.fu_buf[pica.fu_n++] = val;
        if (pica.fu_n == (wide ? 4u : 3u)) {
            u32 i = pica.fu_index & 0xFF;
            pica.fu_n = 0;
            if (i < 96) {
                if (wide) for (int k = 0; k < 4; k++) pica.fu[i][3 - k] = f_bits(pica.fu_buf[k]);
                else f24x4(pica.fu_buf, pica.fu[i]);
                pica.fu_index++;
            }
        }
    }
#ifdef __arm__
    else if (reg >= 0x2CC && reg <= 0x2D3) { if (pica.code_at < 512) pica.code[pica.code_at++] = val; vj.dirty = 1; }
    else if (reg >= 0x2D6 && reg <= 0x2DD) { if (pica.desc_at < 128) pica.desc[pica.desc_at++] = val; vj.dirty = 1; }
#endif
    else if (reg == 0x2CB) pica.code_at = v & 0xFFF;
    else if (reg >= 0x2CC && reg <= 0x2D3) { if (pica.code_at < 512) pica.code[pica.code_at++] = val; }
    else if (reg == 0x2D5) pica.desc_at = v & 0xFFF;
    else if (reg >= 0x2D6 && reg <= 0x2DD) { if (pica.desc_at < 128) pica.desc[pica.desc_at++] = val; }
}
/* procesa una lista; las escrituras en CMDBUF_JUMP (0x23C/0x23D) saltan a otra */
static void pica_list(u32 vaddr, u32 size) {
    const u8 *p = (size & 7) || size > 0x100000u ? NULL : k_xl(vaddr, size, 0);
    if (!p) { pica_fail("lista de ordenes no valida", vaddr); return; }
    u32 i = 0, n = size / 4, jumps = 0;
    while (i + 1 < n && !kexit) {
        u32 val = rdle32(p + 4 * i), h = rdle32(p + 4 * i + 4);
        u32 reg = h & 0xFFFF, mask = (h >> 16) & 15, extra = (h >> 20) & 0xFF, inc = h >> 31;
        i += 2;
        if (i + extra > n) { pica_fail("orden truncada", h); return; }
        int jump = -1;
        for (u32 k = 0; k <= extra && !kexit; k++) {
            u32 r = reg + (inc ? k : 0), x = k ? rdle32(p + 4 * (i + k - 1)) : val;
            if (r == 0x23C || r == 0x23D) jump = (int)(r - 0x23C);
            pica_write(r, x, mask);
        }
        i += extra; i += i & 1;
        if (jump >= 0) {
            u32 sz = (pica.r[0x238 + jump] & 0x1FFFFF) * 8, at = (pica.r[0x23A + jump] & 0x1FFFFFFF) * 8;
            if (++jumps > 1000) { pica_fail("demasiados saltos entre listas", at); return; }
            p = sz ? pica_mem(at, sz, 0) : NULL;
            if (!p) { pica_fail("salto de lista no valido", at); return; }
            i = 0; n = sz / 4;
        }
    }
    imm_flush();
    gl_flush_list();
}
