/* Fuente del sistema sustituta (APT GetSharedFont). La fuente de la 3DS es de Nintendo y no se distribuye: aqui se
 * construye en memoria lineal una CFNT con los mismos campos que leen libctru y citro2d, a partir de la fuente 8x8 de
 * libctru ampliada (x2 en horizontal, x3 en vertical; celda de 16x30, como la altura de linea de la del sistema). */
#include "sysfont_data.h"

#define KFONT_SZ   0x20000u                       /* se suma a la memoria lineal; ControlMemory no la reparte */
#define SF_CELL_W  16
#define SF_CELL_H  30
#define SF_DIM     256                            /* hoja de textura cuadrada, formato A4 */
#define SF_PER_ROW (SF_DIM / (SF_CELL_W + 1))
#define SF_ROWS    (SF_DIM / (SF_CELL_H + 1))
#define SF_PER_SH  (SF_PER_ROW * SF_ROWS)
#define SF_SHEETS  ((256 + SF_PER_SH - 1) / SF_PER_SH)
#define SF_SHSZ    (SF_DIM * SF_DIM / 2)
#define SF_SHEET0  0x2000u                        /* desplazamiento de las hojas dentro del bloque */

static void sf16(u8 *p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static void sf32(u8 *p, u32 v) { sf16(p, v); sf16(p + 2, v >> 16); }

/* indice de un texel en una textura de la PICA200: baldosas de 8x8 en orden Morton */
static u32 sf_texel(u32 x, u32 y) {
    u32 m = (x & 1) | ((y & 1) << 1) | ((x & 2) << 1) | ((y & 2) << 2) | ((x & 4) << 2) | ((y & 4) << 3);
    return (y / 8) * (SF_DIM / 8) * 64 + (x / 8) * 64 + m;
}

/* b: KFONT_SZ bytes del host; va: su direccion guest. La CFNT empieza en va + 0x80, con punteros ya resueltos. */
static void sysfont_build(u8 *b, u32 va) {
    memset(b, 0, KFONT_SZ);
    u8 *h = b + 0x80, *fi = h + 0x14;
    u32 tglp = va + 0x100, cwdh = va + 0x140, cmap = va + 0x400, cmap2 = va + 0x420;

    memcpy(h, "CFNU", 4); sf16(h + 4, 0xFEFF); sf16(h + 6, 0x14); sf32(h + 8, 0x03000000);
    sf32(h + 12, SF_SHEET0 + SF_SHEETS * SF_SHSZ - 0x80); sf32(h + 16, 4);
    memcpy(fi, "FINF", 4); sf32(fi + 4, 0x20); fi[8] = 1; fi[9] = SF_CELL_H; sf16(fi + 10, '?');
    fi[12] = 0; fi[13] = SF_CELL_W; fi[14] = SF_CELL_W - 1; fi[15] = 1;
    sf32(fi + 16, tglp); sf32(fi + 20, cwdh); sf32(fi + 24, cmap);
    fi[28] = SF_CELL_H; fi[29] = SF_CELL_W; fi[30] = 24;

    u8 *t = b + 0x100;
    t[0] = SF_CELL_W; t[1] = SF_CELL_H; t[2] = 24; t[3] = SF_CELL_W;
    sf32(t + 4, SF_SHSZ); sf16(t + 8, SF_SHEETS); sf16(t + 10, 11 /* GPU_A4 */);
    sf16(t + 12, SF_PER_ROW); sf16(t + 14, SF_ROWS); sf16(t + 16, SF_DIM); sf16(t + 18, SF_DIM);
    sf32(t + 20, va + SF_SHEET0);

    u8 *w = b + 0x140;                            /* anchuras: un solo bloque para los 256 indices */
    sf16(w, 0); sf16(w + 2, 255); sf32(w + 4, 0);
    for (int i = 0; i < 256; i++) { w[8 + 3 * i] = 0; w[9 + 3 * i] = SF_CELL_W; w[10 + 3 * i] = SF_CELL_W - 1; }

    u8 *m = b + 0x400;                            /* ASCII imprimible: indice = codigo */
    sf16(m, 0x20); sf16(m + 2, 0x7E); sf16(m + 4, 0); sf32(m + 8, cmap2); sf16(m + 12, 0x20);
    /* Latin-1 presente en CP437 (acentos, enie, apertura de interrogacion...): pares codigo, indice */
    static const u8 lat[][2] = {
        {0xA1,173},{0xA2,155},{0xA3,156},{0xA5,157},{0xAA,166},{0xAB,174},{0xAC,170},{0xB0,248},{0xB1,241},{0xB2,253},
        {0xB5,230},{0xB7,250},{0xBA,167},{0xBB,175},{0xBC,172},{0xBD,171},{0xBF,168},{0xC4,142},{0xC5,143},{0xC6,146},
        {0xC7,128},{0xC9,144},{0xD1,165},{0xD6,153},{0xDC,154},{0xDF,225},{0xE0,133},{0xE1,160},{0xE2,131},{0xE4,132},
        {0xE5,134},{0xE6,145},{0xE7,135},{0xE8,138},{0xE9,130},{0xEA,136},{0xEB,137},{0xEC,141},{0xED,161},{0xEE,140},
        {0xEF,139},{0xF1,164},{0xF2,149},{0xF3,162},{0xF4,147},{0xF6,148},{0xF7,246},{0xF9,151},{0xFA,163},{0xFB,150},
        {0xFC,129},{0xFF,152} };
    u32 nl = sizeof lat / sizeof lat[0];
    u8 *m2 = b + 0x420;
    sf16(m2, 0xA0); sf16(m2 + 2, 0xFF); sf16(m2 + 4, 2); sf32(m2 + 8, 0); sf16(m2 + 12, nl);
    for (u32 i = 0; i < nl; i++) { sf16(m2 + 14 + 4 * i, lat[i][0]); sf16(m2 + 16 + 4 * i, lat[i][1]); }

    for (int g = 0; g < 256; g++) {
        u8 *sheet = b + SF_SHEET0 + (u32)(g / SF_PER_SH) * SF_SHSZ;
        u32 gx = (u32)(g % SF_PER_SH % SF_PER_ROW) * (SF_CELL_W + 1) + 1, gy = (u32)(g % SF_PER_SH / SF_PER_ROW) * (SF_CELL_H + 1) + 1;
        for (int y = 0; y < 24; y++)
            for (int x = 0; x < SF_CELL_W; x++)
                if (sysfont_8x8[g * 8 + y / 3] & (0x80 >> (x / 2))) {
                    u32 n = sf_texel(gx + (u32)x, gy + 3 + (u32)y);
                    sheet[n / 2] |= (u8)(15 << ((n & 1) * 4));
                }
    }
}
