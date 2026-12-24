/* Iluminacion por fragmento de la PICA200 (referencia por software). Lo incluye pica.h.
 * Calcula los colores "primario" y "secundario" de fragmento que leen las etapas TEV (fuentes 1 y 2).
 * El comportamiento sigue lo documentado por los emuladores libres (Citra/Azahar).
 * No soporta sombras. */
static u8 frag_light[2][4];                     /* 0 = difuso (primario), 1 = especular (secundario) */
static struct { int on; u32 c0, c1; } lit;

static float f16v(u32 v) {                      /* 1.5.10 */
    u32 m = v & 0x3FF, e = (v >> 10) & 31, s = (v >> 15) & 1;
    u32 b = (e || m) ? (s << 31) | ((e + 112u) << 23) | (m << 13) : s << 31;
    return f_bits(b);
}
static float f20v(u32 v) {                      /* 1.7.12 */
    u32 m = v & 0xFFF, e = (v >> 12) & 127, s = (v >> 19) & 1;
    u32 b = (e || m) ? (s << 31) | ((e + 64u) << 23) | (m << 11) : s << 31;
    return f_bits(b);
}
static void light_color(u32 v, float o[3]) {
    o[0] = (float)((v >> 20) & 0x3FF) / 255.0f; o[1] = (float)((v >> 10) & 0x3FF) / 255.0f; o[2] = (float)(v & 0x3FF) / 255.0f;
}
/* que tablas existen en cada configuracion: bit 0=D0, 1=D1, 3=FR, 4=RB, 5=RG, 6=RR, 8=SP */
static int light_has(u32 cfg, int s) {
    static const u16 m[9] = { 0x141, 0x148, 0x043, 0x00B, 0x173, 0x179, 0x14B, 0, 0x17B };
    return cfg < 9 && ((m[cfg] >> s) & 1);
}
static float light_lut(int table, int index, float delta) {
    u32 e = pica.lut[table][index & 255];
    float d = (float)((e >> 12) & 0x7FF) / 2047.0f;
    return (float)(e & 0xFFF) / 4095.0f + ((e >> 23) & 1 ? -d : d) * delta;
}
static float dot3f(const float a[3], const float b[3]) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
static void norm3f(float a[3]) {
    float l = sqrtf(dot3f(a, a));
    if (l > 0) { a[0] /= l; a[1] /= l; a[2] /= l; }
}
static void quat_rot(const float q[4], const float v[3], float o[3]) {    /* v + 2 q x (q x v + w v) */
    float t[3] = { q[1] * v[2] - q[2] * v[1] + q[3] * v[0], q[2] * v[0] - q[0] * v[2] + q[3] * v[1], q[0] * v[1] - q[1] * v[0] + q[3] * v[2] };
    o[0] = v[0] + 2.0f * (q[1] * t[2] - q[2] * t[1]);
    o[1] = v[1] + 2.0f * (q[2] * t[0] - q[0] * t[2]);
    o[2] = v[2] + 2.0f * (q[0] * t[1] - q[1] * t[0]);
}
typedef struct { float n[3], t[3], l[3], v[3], h[3], hn[3]; u32 cfg, two_sided, num; } LightGeo;
/* valor de la tabla 'table' para el angulo que elige la seleccion 'sel' (0=D0 1=D1 3=SP..., campos de 4 bits) */
static float light_value(const LightGeo *g, int sel, int table) {
    u32 input = (pica.r[0x1D1] >> (4 * sel)) & 7, sc = (pica.r[0x1D2] >> (4 * sel)) & 7;
    int use_abs = !((pica.r[0x1D0] >> (4 * sel + 1)) & 1);
    float x = 0;
    switch (input) {
    case 0: x = dot3f(g->n, g->hn); break;
    case 1: x = dot3f(g->v, g->hn); break;
    case 2: x = dot3f(g->n, g->v); break;
    case 3: x = dot3f(g->l, g->n); break;
    case 4: {
        u32 a = pica.r[0x146 + 16 * g->num], b = pica.r[0x147 + 16 * g->num];
        float s[3] = { (float)((int)(a << 19) >> 19) / 2047.0f, (float)((int)(a << 3) >> 19) / 2047.0f, (float)((int)(b << 19) >> 19) / 2047.0f };
        x = dot3f(g->l, s);
        break;
    }
    case 5:
        if (g->cfg == 8) {
            float d = dot3f(g->n, g->hn), p[3] = { g->hn[0] - g->n[0] * d, g->hn[1] - g->n[1] * d, g->hn[2] - g->n[2] * d };
            x = dot3f(p, g->t);
        }
        break;
    default: pica_fail("entrada de tabla de luz desconocida", input);
    }
    int idx;
    float delta;
    if (use_abs) {
        x = g->two_sided ? fabsf(x) : x > 0 ? x : 0;
        float f = floorf(x * 256.0f);
        idx = (int)(f < 0 ? 0 : f > 255 ? 255 : f);
        delta = x * 256.0f - (float)idx;
    } else {
        float f = floorf(x * 128.0f);
        idx = (int)(f < -128 ? -128 : f > 127 ? 127 : f);
        delta = x * 128.0f - (float)idx;
    }
    static const float scale[8] = { 1, 2, 4, 8, 0, 0, 0.25f, 0.5f };
    return scale[sc] * light_lut(table, idx & 255, delta);
}
static void pica_lighting(const float quat[4], const float view[3], const u8 tex[3][4]) {
    u32 c0 = lit.c0, c1 = lit.c1, cfg = (c0 >> 4) & 15;
    float sn[3] = { 0, 0, 1 }, st[3] = { 1, 0, 0 }, q[4];
    u32 bump = (c0 >> 28) & 3;
    if (bump == 1 || bump == 2) {
        const u8 *t = tex[(c0 >> 22) & 3];
        float p[3] = { (float)t[0] / 127.5f - 1.0f, (float)t[1] / 127.5f - 1.0f, (float)t[2] / 127.5f - 1.0f };
        if (bump == 1) {
            if (!((c0 >> 30) & 1)) { float z = 1.0f - (p[0] * p[0] + p[1] * p[1]); p[2] = z > 0 ? sqrtf(z) : 0; }
            memcpy(sn, p, sizeof sn);
        } else memcpy(st, p, sizeof st);
    }
    float l = sqrtf(quat[0] * quat[0] + quat[1] * quat[1] + quat[2] * quat[2] + quat[3] * quat[3]);
    for (int k = 0; k < 4; k++) q[k] = l > 0 ? quat[k] / l : k == 3;
    LightGeo g;
    g.cfg = cfg;
    quat_rot(q, sn, g.n);
    quat_rot(q, st, g.t);
    memcpy(g.v, view, sizeof g.v);
    norm3f(g.v);
    float dif[4] = { 0, 0, 0, 1 }, spc[4] = { 0, 0, 0, 1 };
    u32 last = pica.r[0x1C2] & 7;
    for (u32 i = 0; i <= last; i++) {
        u32 num = (pica.r[0x1D9] >> (4 * i)) & 7;
        const u32 *r = &pica.r[0x140 + 16 * num];
        u32 conf = r[9];
        g.num = num;
        g.two_sided = (conf >> 1) & 1;
        float pos[3] = { f16v(r[4]), f16v(r[4] >> 16), f16v(r[5]) };
        for (int k = 0; k < 3; k++) g.l[k] = (conf & 1) ? pos[k] : pos[k] + view[k];
        float len = sqrtf(dot3f(g.l, g.l));
        if (len > 0) for (int k = 0; k < 3; k++) g.l[k] /= len;
        for (int k = 0; k < 3; k++) g.h[k] = g.v[k] + g.l[k];
        memcpy(g.hn, g.h, sizeof g.h);
        norm3f(g.hn);
        float atten = 1.0f, spot = 1.0f;
        if (!((c1 >> (24 + num)) & 1)) {
            float s = f20v(r[11]) * len + f20v(r[10]);
            s = s > 0 ? s < 1 ? s : 1 : 0;
            float f = floorf(s * 256.0f);
            int idx = (int)(f > 255 ? 255 : f);
            atten = light_lut(16 + (int)num, idx, s * 256.0f - (float)idx);
        }
        if (!((c1 >> (8 + num)) & 1) && light_has(cfg, 8)) spot = light_value(&g, 2, 8 + (int)num);
        float d0 = 1.0f, d1 = 1.0f, refl[3] = { 1, 1, 1 }, s0[3], s1[3], diff[3], amb[3];
        if (!((c1 >> 16) & 1) && light_has(cfg, 0)) d0 = light_value(&g, 0, 0);
        if (!((c1 >> 20) & 1) && light_has(cfg, 6)) refl[0] = light_value(&g, 6, 6);
        refl[1] = (!((c1 >> 21) & 1) && light_has(cfg, 5)) ? light_value(&g, 5, 5) : refl[0];
        refl[2] = (!((c1 >> 22) & 1) && light_has(cfg, 4)) ? light_value(&g, 4, 4) : refl[0];
        if (!((c1 >> 17) & 1) && light_has(cfg, 1)) d1 = light_value(&g, 1, 1);
        light_color(r[0], s0); light_color(r[1], s1); light_color(r[2], diff); light_color(r[3], amb);
        if (i == last && !((c1 >> 19) & 1) && light_has(cfg, 3)) {          /* Fresnel: solo la ultima luz */
            float fr = light_value(&g, 3, 3);
            if (c0 & 4) dif[3] = fr;
            if (c0 & 8) spc[3] = fr;
        }
        float nl = dot3f(g.l, g.n);
        nl = g.two_sided ? fabsf(nl) : nl > 0 ? nl : 0;
        float hi = ((c0 >> 27) & 1) && nl == 0 ? 0.0f : 1.0f;
        float g0 = 1.0f, g1 = 1.0f;
        if (conf & 12) {
            float gf = dot3f(g.h, g.h);
            gf = gf == 0 ? 0 : nl / gf < 1 ? nl / gf : 1;
            if (conf & 4) g0 = gf;
            if (conf & 8) g1 = gf;
        }
        for (int k = 0; k < 3; k++) {
            dif[k] += (diff[k] * nl + amb[k]) * atten * spot;
            spc[k] += (d0 * s0[k] * g0 + d1 * refl[k] * s1[k] * g1) * hi * atten * spot;
        }
    }
    float ga[3];
    light_color(pica.r[0x1C0], ga);
    for (int k = 0; k < 3; k++) dif[k] += ga[k];
    for (int k = 0; k < 4; k++) {
        frag_light[0][k] = (u8)(dif[k] <= 0 ? 0 : dif[k] >= 1 ? 255 : (int)(dif[k] * 255.0f));
        frag_light[1][k] = (u8)(spc[k] <= 0 ? 0 : spc[k] >= 1 ? 255 : (int)(spc[k] * 255.0f));
    }
}
