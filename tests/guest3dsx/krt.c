/* Arranque minimo (sin libc) para los programas de prueba en formato .3dsx */
#include "k3ds.h"
extern int main(void);
/* La llamada a main va por puntero: asi no hay veneers ARM->Thumb del enlazador (llevan una direccion absoluta sin reubicacion) */
static int (*const volatile main_ptr)(void) = main;
__attribute__((section(".text.start"), target("arm"))) void _start(void) { main_ptr(); svcExitProcess(); }

void *memcpy(void *d, const void *s, u32 n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, u32 n) { u8 *a = d; while (n--) *a++ = (u8)c; return d; }
int memcmp(const void *x, const void *y, u32 n) {
    const u8 *a = x, *b = y;
    while (n--) { if (*a != *b) return *a - *b; a++; b++; }
    return 0;
}
