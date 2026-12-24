typedef unsigned int u32;
typedef int s32;
volatile u32 out[8];
static s32 v[64];
int main(void) {
    u32 x = 12345u;
    for (int i = 0; i < 64; i++) { x = x * 1664525u + 1013904223u; v[i] = (s32)(x >> 8) - 0x400000; }
    for (int i = 1; i < 64; i++) {                      /* insercion */
        s32 k = v[i];
        int j = i - 1;
        while (j >= 0 && v[j] > k) { v[j + 1] = v[j]; j--; }
        v[j + 1] = k;
    }
    u32 sorted = 1, sum = 0;
    for (int i = 0; i < 64; i++) { if (i && v[i - 1] > v[i]) sorted = 0; sum = sum * 33u + (u32)v[i]; }
    out[0] = sorted; out[1] = sum; out[2] = (u32)v[0]; out[3] = (u32)v[63];
    return 0;
}
