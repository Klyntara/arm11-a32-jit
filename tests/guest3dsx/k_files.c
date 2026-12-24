/* Prueba de fs:USER sin libctru: ordenes IPC a mano sobre la carpeta SD (SDDIR). */
#include "k3ds.h"

static u32 *cmd;
static int fails;
#define CHECK(c, m) do { if (!(c)) { fails++; dbg("FALLO " m); } } while (0)

static u32 send(Handle h) {
    register u32 r0 __asm__("r0") = h;
    __asm__ volatile("svc 0x32" : "+r"(r0) :: "r1", "r2", "r3", "memory");
    return r0 ? r0 : cmd[1];
}
static u32 slen(const char *s) { u32 n = 0; while (s[n]) n++; return n + 1; }

static Handle fs, f;
static u32 openf(const char *path, u32 flags) {                 /* OpenFileDirectly, ruta ASCII */
    cmd[0] = 0x08030204; cmd[1] = 0; cmd[2] = 9; cmd[3] = 1; cmd[4] = 1; cmd[5] = 3; cmd[6] = slen(path);
    cmd[7] = flags; cmd[8] = 0; cmd[9] = 0x4802; cmd[10] = (u32)""; cmd[11] = 0; cmd[12] = (u32)path;
    u32 r = send(fs);
    f = cmd[3];
    return r;
}
static u32 pathop(u32 hdr, const char *path) {                  /* Delete*, con transaccion y archivo */
    cmd[0] = hdr; cmd[1] = 0; cmd[2] = 1; cmd[3] = 0; cmd[4] = 3; cmd[5] = slen(path); cmd[6] = 0; cmd[7] = (u32)path;
    return send(fs);
}
static u32 mkdir_(const char *path) {
    cmd[0] = 0x08090182; cmd[1] = 0; cmd[2] = 1; cmd[3] = 0; cmd[4] = 3; cmd[5] = slen(path); cmd[6] = 0; cmd[7] = 0; cmd[8] = (u32)path;
    return send(fs);
}
static u32 rename_(u32 hdr, const char *a, const char *b) {
    cmd[0] = hdr; cmd[1] = 0; cmd[2] = 1; cmd[3] = 0; cmd[4] = 3; cmd[5] = slen(a); cmd[6] = 1; cmd[7] = 0; cmd[8] = 3; cmd[9] = slen(b);
    cmd[10] = 0; cmd[11] = (u32)a; cmd[12] = 0; cmd[13] = (u32)b;
    return send(fs);
}
static u32 rw(u32 hdr, u32 off, void *buf, u32 n, u32 *done) {
    cmd[0] = hdr; cmd[1] = off; cmd[2] = 0; cmd[3] = n;
    if (hdr == 0x080200C2) { cmd[4] = 0; cmd[5] = (u32)buf; } else { cmd[4] = 1; cmd[5] = 0; cmd[6] = (u32)buf; }
    u32 r = send(f);
    *done = cmd[2];
    return r;
}
static u32 size_(void) { cmd[0] = 0x08040000; return send(f) ? 0xFFFFFFFFu : cmd[2]; }
static void close_(void) { cmd[0] = 0x08080000; CHECK(send(f) == 0, "Close"); svcCloseHandle(f); }

static u8 entries[4][0x228];
static int list(const char *path) {                             /* numero de entradas, -1 si no se abre */
    cmd[0] = 0x080B0102; cmd[1] = 1; cmd[2] = 0; cmd[3] = 3; cmd[4] = slen(path); cmd[5] = 0; cmd[6] = (u32)path;
    if (send(fs)) return -1;
    Handle d = cmd[3];
    cmd[0] = 0x08010042; cmd[1] = 4; cmd[2] = 0; cmd[3] = (u32)entries;
    int n = send(d) ? -2 : (int)cmd[2];
    cmd[0] = 0x08020000; send(d); svcCloseHandle(d);
    return n;
}

static char buf[64];
int main(void) {
    u32 tls, n;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(tls));
    cmd = (u32 *)(tls + 0x80);
    Handle srv;
    {
        register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1") = (u32)"srv:";
        __asm__ volatile("svc 0x2D" : "=r"(r0), "+r"(r1) :: "r2", "r3", "memory");
        srv = r1;
    }
    cmd[0] = 0x00050100; cmd[1] = 0x553a7366; cmd[2] = 0x00524553; cmd[3] = 7; cmd[4] = 0;    /* "fs:USER" */
    CHECK(send(srv) == 0, "GetServiceHandle");
    fs = cmd[3];

    CHECK(mkdir_("/k_files") == 0, "crear directorio");
    CHECK(mkdir_("/k_files") == 0xC82044BEu, "crear directorio repetido");
    CHECK(list("/k_files") == 0, "directorio vacio");
    CHECK(openf("/k_files/a.txt", 1) == 0xC8804478u, "abrir lo que no existe");
    CHECK(openf("/k_files/a.txt", 7) == 0, "crear archivo");
    CHECK(rw(0x08030102, 0, "hola mundo", 10, &n) == 0 && n == 10, "escribir");
    CHECK(size_() == 10, "tamano");
    CHECK(rw(0x080200C2, 5, buf, 64, &n) == 0 && n == 5 && buf[0] == 'm' && buf[4] == 'o', "leer con desplazamiento");
    close_();
    CHECK(openf("/k_files/a.txt", 1) == 0 && size_() == 10, "reabrir");
    CHECK(rw(0x080200C2, 0, buf, 64, &n) == 0 && n == 10 && buf[0] == 'h', "releer");
    close_();
    CHECK(list("/k_files") == 1 && entries[0][0] == 'a' && entries[0][2] == '.' && entries[0][0x220] == 10, "listar");
    CHECK(mkdir_("/k_files/sub") == 0 && list("/k_files") == 2, "subdirectorio");
    CHECK(rename_(0x08050244, "/k_files/a.txt", "/k_files/sub/b.txt") == 0, "mover archivo");
    CHECK(list("/k_files") == 1 && list("/k_files/sub") == 1, "tras mover");
    CHECK(rename_(0x080A0244, "/k_files/sub", "/k_files/otro") == 0, "mover directorio");
    CHECK(openf("/k_files/otro/b.txt", 1) == 0 && size_() == 10, "leer tras mover");
    close_();
    CHECK(pathop(0x08060142, "/k_files/otro") == 0xC92044F0u, "borrar directorio no vacio");
    CHECK(pathop(0x08070142, "/k_files") == 0 && list("/k_files") == -1, "borrar recursivo");
    CHECK(mkdir_("/k_files") == 0 && list("/k_files") == 0, "el directorio recreado esta vacio");
    CHECK(pathop(0x08060142, "/k_files") == 0, "borrar directorio vacio");

    CHECK(openf("/3ds/k_files.3dsx", 1) == 0, "abrir el propio .3dsx");
    CHECK(rw(0x080200C2, 0, buf, 4, &n) == 0 && n == 4 && buf[0] == '3' && buf[1] == 'D', "cabecera 3DSX");
    CHECK(rw(0x08030102, 0, "x", 1, &n) != 0, "el .3dsx es de solo lectura");
    close_();
    CHECK(openf("/../../etc/passwd", 1) == 0xC8804478u, "no se sale de la SD");

    dbg(fails ? "FALLO k_files" : "TEST OK k_files");
    return fails;
}
