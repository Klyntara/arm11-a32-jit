/* Mini runtime sin libc para los programas de prueba del traductor (ARMv6K, freestanding). */
typedef unsigned int u32;
typedef unsigned char u8;

extern int main(void);
void _start(void) { main(); __asm__ volatile("svc 0"); for (;;) ; }

void *memcpy(void *d, const void *s, u32 n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, u32 n) {
    u8 *a = d; const u8 *b = s;
    if (a < b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; }
    return d;
}
void *memset(void *d, int c, u32 n) { u8 *a = d; while (n--) *a++ = (u8)c; return d; }
int memcmp(const void *x, const void *y, u32 n) {
    const u8 *a = x, *b = y;
    while (n--) { if (*a != *b) return *a - *b; a++; b++; }
    return 0;
}

/* divisiones por software (el ARM11 no tiene instruccion de division) */
typedef struct { u32 q, r; } uqr_t;
uqr_t __aeabi_uidivmod(u32 n, u32 d) {
    uqr_t o; u32 q = 0, r = 0;
    if (d == 0) { o.q = 0xFFFFFFFFu; o.r = n; return o; }
    for (int i = 31; i >= 0; i--) { r = (r << 1) | ((n >> i) & 1u); if (r >= d) { r -= d; q |= 1u << i; } }
    o.q = q; o.r = r;
    return o;
}
u32 __aeabi_uidiv(u32 n, u32 d) { return __aeabi_uidivmod(n, d).q; }
typedef struct { int q, r; } sqr_t;
sqr_t __aeabi_idivmod(int n, int d) {
    sqr_t o;
    u32 un = n < 0 ? 0u - (u32)n : (u32)n, ud = d < 0 ? 0u - (u32)d : (u32)d;
    uqr_t u = __aeabi_uidivmod(un, ud);
    o.q = ((n < 0) != (d < 0)) ? -(int)u.q : (int)u.q;
    o.r = n < 0 ? -(int)u.r : (int)u.r;
    return o;
}
int __aeabi_idiv(int n, int d) { return __aeabi_idivmod(n, d).q; }
