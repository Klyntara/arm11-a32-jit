typedef unsigned int u32;
volatile u32 out[8];
union FU { float f; u32 u; };
union DU { double d; u32 u[2]; };
struct V4 { float x, y, z, w; };
static float fa[16];
static double da[8];
static struct V4 va[3];

static float dot4(const struct V4 *a, const struct V4 *b) { return a->x * b->x + a->y * b->y + a->z * b->z + a->w * b->w; }

int main(void) {
    float s = 0.0f;
    for (int i = 0; i < 16; i++) { fa[i] = (float)(i + 1) * 0.5f; s += fa[i] * fa[i]; }
    double d = 1.0;
    for (int i = 1; i <= 10; i++) { d = d * 1.5 + (double)i / 3.0; da[i & 7] = d; }
    float r = __builtin_sqrtf(s);
    int cnt = 0;
    for (int i = 0; i < 16; i++) if (fa[i] > 3.0f) cnt++;
    int q = (int)(r * 7.0f) + (int)d;
    float mix = (float)q * 0.125f - (float)d;
    va[0].x = 1.5f; va[0].y = -2.0f; va[0].z = 0.25f; va[0].w = 8.0f;
    va[1] = va[0];
    va[1].x += mix;
    va[2] = va[1];
    float dp = dot4(&va[0], &va[2]);
    union FU a, b, e;
    union DU c;
    a.f = s; b.f = mix; e.f = dp; c.d = d;
    out[0] = a.u; out[1] = b.u; out[2] = c.u[0]; out[3] = c.u[1];
    out[4] = (u32)cnt; out[5] = (u32)q; out[6] = e.u;
    return 0;
}
