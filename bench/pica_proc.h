/* Textura procedural (unidad 3) y niebla de la PICA200, por software. Lo incluye pica.h.
 * El comportamiento sigue lo documentado por los emuladores libres (Citra/Azahar). Sin mipmaps.
 * Tablas en pica.tlut: 0 = ruido, 1 = mapa de color, 2 = mapa de alfa, 3 = colores, 4 = diferencias, 5 = niebla. */
static float proc_value(int table, float coord) {
    coord *= 128.0f;
    int i = coord < 0 ? 0 : coord > 127 ? 127 : (int)coord;
    u32 e = pica.tlut[table][i];
    return (float)(e & 0xFFF) / 4095.0f + (coord - (float)i) * (float)((int)(e << 8) >> 20) / 4095.0f;
}
static u32 noise1(u32 v) {
    static const u8 t[16] = { 0, 4, 10, 8, 4, 9, 7, 12, 5, 15, 13, 14, 11, 15, 2, 11 };
    return ((v % 9 + 2) * 3 & 0xF) ^ t[(v / 9) & 0xF];
}
static float noise2(u32 x, u32 y) {
    static const u8 t[16] = { 10, 2, 15, 8, 0, 7, 4, 5, 5, 13, 2, 6, 13, 9, 3, 14 };
    u32 u = noise1(x), v = noise1(y);
    v += (u & 3) == 1 ? 4 : 0;
    v ^= (u & 1) * 6;
    v = (v + 10 + u) & 0xF;
    v ^= t[u];
    return -1.0f + (float)v * 2.0f / 15.0f;
}
static float noise_coef(float u, float v) {
    u32 fq = pica.r[0xAB];
    float x = 9.0f * f16v(fq) * fabsf(u + f16v(pica.r[0xA9] >> 16)), y = 9.0f * f16v(fq >> 16) * fabsf(v + f16v(pica.r[0xAA] >> 16));
    if (!(x >= 0 && x < 1e9f && y >= 0 && y < 1e9f)) return 0;
    u32 xi = (u32)x, yi = (u32)y;
    float xf = x - (float)xi, yf = y - (float)yi;
    float g0 = noise2(xi, yi) * (xf + yf), g1 = noise2(xi + 1, yi) * (xf + yf - 1);
    float g2 = noise2(xi, yi + 1) * (xf + yf - 1), g3 = noise2(xi + 1, yi + 1) * (xf + yf - 2);
    float nx = proc_value(0, xf), ny = proc_value(0, yf);
    float a = g0 + (g1 - g0) * nx, b = g2 + (g3 - g2) * nx;
    return a + (b - a) * ny;
}
static float proc_shift(float other, u32 mode, u32 clamp) {
    float off = clamp == 3 ? 1.0f : 0.5f;
    if (mode == 1) return off * (float)(((int)other / 2) % 2);
    if (mode == 2) return off * (float)((((int)other + 1) / 2) % 2);
    return 0;
}
static float proc_clamp(float c, u32 mode) {
    switch (mode) {
    case 0: return c > 1.0f ? 0.0f : c;
    case 2: return c - floorf(c);
    case 3: { int i = (int)c; float f = c - (float)i; return (i & 1) ? 1.0f - f : f; }
    case 4: return c <= 0.5f ? 0.0f : 1.0f;
    default: return c < 1.0f ? c : 1.0f;
    }
}
static float proc_combine(float u, float v, u32 op, int table) {
    float f = 0;
    switch (op) {
    case 0: f = u; break;
    case 1: f = u * u; break;
    case 2: f = v; break;
    case 3: f = v * v; break;
    case 4: f = (u + v) * 0.5f; break;
    case 5: f = (u * u + v * v) * 0.5f; break;
    case 6: f = fminf(sqrtf(u * u + v * v), 1.0f); break;
    case 7: f = fminf(u, v); break;
    case 8: f = fmaxf(u, v); break;
    case 9: f = fminf(((u + v) * 0.5f + sqrtf(u * u + v * v)) * 0.5f, 1.0f); break;
    }
    return proc_value(table, f);
}
static void proc_sample(float u, float v, u8 out[4]) {
    u32 c = pica.r[0xA8], l = pica.r[0xAC], uc = c & 7, vc = (c >> 3) & 7;
    u = fabsf(u); v = fabsf(v);
    if (!(u < 1e6f && v < 1e6f)) u = v = 0;
    float us = proc_shift(v, (c >> 16) & 3, uc), vs = proc_shift(u, (c >> 18) & 3, vc);
    if ((c >> 15) & 1) {
        float n = noise_coef(u, v);
        u = fabsf(u + n * (float)(s16)pica.r[0xA9] / 4095.0f);
        v = fabsf(v + n * (float)(s16)pica.r[0xAA] / 4095.0f);
    }
    u = proc_clamp(u + us, uc); v = proc_clamp(v + vs, vc);
    float at = proc_combine(u, v, (c >> 6) & 15, 1);
    u32 width = (l >> 11) & 255, off = pica.r[0xAD] & 255, filter = l & 7;
    float idx = (float)off + at * (float)((int)width - 1);
    if (idx < 0) idx = 0;
    if (filter == 1 || filter == 3 || filter == 5) {
        int i = (int)idx;
        float fr = idx - (float)i;
        u32 val = pica.tlut[3][i & 255], d = pica.tlut[4][i & 255];
        for (int k = 0; k < 4; k++) {
            float x = (float)((val >> (8 * k)) & 255) + fr * (float)(2 * (s8)(d >> (8 * k)));
            out[k] = (u8)(x <= 0 ? 0 : x >= 255 ? 255 : (int)x);
        }
    } else {
        u32 val = pica.tlut[3][(int)(idx + 0.5f) & 255];
        for (int k = 0; k < 4; k++) out[k] = (u8)(val >> (8 * k));
    }
    if ((c >> 14) & 1) {                                                     /* alfa aparte */
        float a = proc_combine(u, v, (c >> 10) & 15, 2);
        out[3] = (u8)(a <= 0 ? 0 : a >= 1 ? 255 : (int)(a * 255.0f));
    }
}
/* niebla: mezcla el color con el de la niebla segun la profundidad */
static void fog_apply(float depth, u8 col[4]) {
    float x = (((pica.r[0xE0] >> 16) & 1) ? 1.0f - depth : depth) * 128.0f;
    float fi = floorf(x);
    fi = fi < 0 ? 0 : fi > 127 ? 127 : fi;
    u32 e = pica.tlut[5][(int)fi];
    float f = (float)((e >> 13) & 0x7FF) / 2047.0f + (x - fi) * (float)((int)(e << 19) >> 19) / 2047.0f;
    f = f < 0 ? 0 : f > 1 ? 1 : f;
    for (int k = 0; k < 3; k++) col[k] = (u8)(f * (float)col[k] + (1.0f - f) * (float)((pica.r[0xE1] >> (8 * k)) & 255));
}
