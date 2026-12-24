typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned short u16;
typedef signed char s8;
typedef short s16;
volatile u32 out[8];
static char a[64], b[64];
static u16 h[32];
static u32 my_strlen(const char *s) { u32 n = 0; while (s[n]) n++; return n; }
static int my_strcmp(const char *x, const char *y) { while (*x && *x == *y) { x++; y++; } return (u8)*x - (u8)*y; }
int main(void) {
    const char *src = "Hola, soy un programa de prueba para el traductor ARM!";
    u32 n = 0;
    while (src[n]) { a[n] = src[n]; n++; }
    a[n] = 0;
    for (u32 i = 0; i < n; i++) b[i] = a[n - 1 - i];
    b[n] = 0;
    u32 cnt = 0;
    for (u32 i = 0; i < n; i++) if (a[i] == 'o' || a[i] == 'a') cnt++;
    for (u32 i = 0; i < 32; i++) h[i] = (u16)(i * 4001u + 77u);
    u32 hs = 0;
    for (u32 i = 0; i < 32; i++) hs += h[i];
    int sgn = 0;
    for (u32 i = 0; i < n; i++) sgn += (s8)(b[i] - 100) + (s16)(h[i & 31] - 300);
    out[0] = my_strlen(a); out[1] = (u32)my_strcmp(a, b); out[2] = cnt; out[3] = hs; out[4] = (u32)sgn;
    out[5] = (u32)(b[0]) | ((u32)(b[1]) << 8);
    return 0;
}
