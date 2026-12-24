typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned short u16;
typedef short s16;
volatile u32 out[8];
struct S { u32 a, b, c, d; u16 e; u8 f, g; };
static struct S arr[4];

static u32 sw(u32 x) {
    switch (x) {
    case 0: return 11; case 1: return 23; case 2: return 37; case 3: return 41;
    case 4: return 59; case 5: return 61; case 6: return 71; case 7: return 83;
    default: return x * 3;
    }
}
static u32 f1(u32 x) { return x + 1; }
static u32 f2(u32 x) { return x * 5; }
static u32 f3(u32 x) { return x ^ 0xA5A5u; }
static u32 ack(u32 m, u32 n) { return m == 0 ? n + 1 : (n == 0 ? ack(m - 1, 1) : ack(m - 1, ack(m, n - 1))); }
static u32 gcd(u32 a, u32 b) { while (a != b) { if (a > b) a -= b; else b -= a; } return a; }

int main(void) {
    u32 acc = 0;
    for (u32 i = 0; i < 12; i++) acc = acc * 31u + sw(i);
    u32 (*tab[3])(u32) = { f1, f2, f3 };
    u32 k = 0;
    for (u32 i = 0; i < 30; i++) { acc ^= tab[k](i); if (++k == 3) k = 0; }
    arr[0].a = acc; arr[0].b = ~acc; arr[0].c = 7; arr[0].d = 9; arr[0].e = 0xBEEF; arr[0].f = 3; arr[0].g = 4;
    arr[1] = arr[0];
    arr[2] = arr[1];
    arr[2].a += 5;
    out[0] = acc;
    out[1] = arr[2].a + arr[2].b + arr[2].e + arr[2].f + arr[2].g;
    out[2] = __builtin_bswap32(acc);
    out[3] = (u32)__builtin_clz(acc | 1u);
    out[4] = (u32)(u8)(acc >> 3) + (u32)(s16)(acc >> 5);
    out[5] = ack(2, 3) + gcd(1071, 462);
    out[6] = acc / 7u + acc % 13u;
    return 0;
}
