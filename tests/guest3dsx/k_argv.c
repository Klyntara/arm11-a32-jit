/* Cabecera "_prm" de libctru: el cargador rellena la lista de servicios y argv[0], como el Homebrew Launcher. */
#include "k3ds.h"

extern u32 *volatile prm_services;
extern const char *volatile prm_args;
__asm__(".section .text.prm,\"ax\",%progbits\n.arm\n.global prm_services, prm_args\n"
        " b _start\n .ascii \"_prm\"\n"
        "prm_services: .word 0\n .word 0x300, 0, 0\n"
        "prm_args: .word 0\n .word 0\n .previous\n");

static int fails;
#define CHECK(c, m) do { if (!(c)) { fails++; dbg("FALLO " m); } } while (0)

int main(void) {
    CHECK(prm_services && *prm_services == 0, "lista de servicios vacia");
    CHECK(prm_args, "lista de argumentos");
    if (prm_args) {
        const char *a = prm_args + 4, *want = "sdmc:/3ds/";
        CHECK(*(const u32 *)prm_args == 1, "argc = 1");
        for (int i = 0; want[i]; i++) CHECK(a[i] == want[i], "argv[0] empieza por sdmc:/3ds/");
        dbg(a);
    }
    dbg(fails ? "FALLO k_argv" : "TEST OK k_argv");
    return fails;
}
