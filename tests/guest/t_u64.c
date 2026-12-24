typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;
volatile u32 out[8];
int main(void) {
    u64 fact = 1;
    for (u32 i = 2; i <= 20; i++) fact *= i;
    u64 x = 0x0123456789ABCDEFull;
    for (u32 i = 0; i < 64; i++) {
        x = (x << 7) | (x >> 57);
        x += (u64)i * 0x9E3779B97F4A7C15ull;
        x ^= x >> 13;
    }
    s64 s = -1234567890123ll;
    for (int i = 0; i < 10; i++) s = s * 3 + i - (s >> 5);
    out[0] = (u32)fact; out[1] = (u32)(fact >> 32);
    out[2] = (u32)x;    out[3] = (u32)(x >> 32);
    out[4] = (u32)s;    out[5] = (u32)((u64)s >> 32);
    return 0;
}
