/* Envoltorios minimos de las llamadas al sistema de la 3DS para los programas de prueba (sin libctru).
 * Convenio del nucleo: los argumentos van en r0-r4 y el resultado vuelve en r0 (y r1/r2 como salidas). */
#ifndef K3DS_H
#define K3DS_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned long long u64;
typedef long long s64;
typedef unsigned char u8;
typedef u32 Handle;

#define RES_TIMEOUT 0x09401BFEu
#define CUR_THREAD  0xFFFF8000u

static inline void svcExitProcess(void) { __asm__ volatile("svc 0x03" ::: "memory"); for (;;) ; }
static inline void svcExitThread(void) { __asm__ volatile("svc 0x09" ::: "memory"); for (;;) ; }
static inline void svcOutputDebugString(const char *s, int n) {
    register u32 r0 __asm__("r0") = (u32)s; register u32 r1 __asm__("r1") = (u32)n;
    __asm__ volatile("svc 0x3D" : "+r"(r0), "+r"(r1) :: "r2", "r3", "memory");
}
static inline void svcSleepThread(s64 ns) {
    register u32 r0 __asm__("r0") = (u32)ns; register u32 r1 __asm__("r1") = (u32)((u64)ns >> 32);
    __asm__ volatile("svc 0x0A" : "+r"(r0), "+r"(r1) :: "r2", "r3", "memory");
}
static inline u64 svcGetSystemTick(void) {
    register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1");
    __asm__ volatile("svc 0x28" : "=r"(r0), "=r"(r1) :: "r2", "r3", "memory");
    return ((u64)r1 << 32) | r0;
}
static inline u32 svcControlMemory(u32 *out, u32 a0, u32 a1, u32 size, u32 op, u32 perm) {
    register u32 r0 __asm__("r0") = op; register u32 r1 __asm__("r1") = a0; register u32 r2 __asm__("r2") = a1;
    register u32 r3 __asm__("r3") = size; register u32 r4 __asm__("r4") = perm;
    __asm__ volatile("svc 0x01" : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3) : "r"(r4) : "memory");
    *out = r1;
    return r0;
}
static inline u32 svcCreateThread(Handle *h, void (*entry)(u32), u32 arg, u32 stack_top, s32 prio, s32 cpu) {
    register u32 r0 __asm__("r0") = (u32)prio; register u32 r1 __asm__("r1") = (u32)entry; register u32 r2 __asm__("r2") = arg;
    register u32 r3 __asm__("r3") = stack_top; register u32 r4 __asm__("r4") = (u32)cpu;
    __asm__ volatile("svc 0x08" : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3) : "r"(r4) : "memory");
    *h = r1;
    return r0;
}
static inline u32 svcCreateMutex(Handle *h, int locked) {
    register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1") = (u32)locked;
    __asm__ volatile("svc 0x13" : "=r"(r0), "+r"(r1) :: "r2", "r3", "memory");
    *h = r1;
    return r0;
}
static inline u32 svcReleaseMutex(Handle h) {
    register u32 r0 __asm__("r0") = h;
    __asm__ volatile("svc 0x14" : "+r"(r0) :: "r1", "r2", "r3", "memory");
    return r0;
}
static inline u32 svcCreateSemaphore(Handle *h, s32 init, s32 max) {
    register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1") = (u32)init; register u32 r2 __asm__("r2") = (u32)max;
    __asm__ volatile("svc 0x15" : "=r"(r0), "+r"(r1), "+r"(r2) :: "r3", "memory");
    *h = r1;
    return r0;
}
static inline u32 svcReleaseSemaphore(s32 *count, Handle h, s32 n) {
    register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1") = h; register u32 r2 __asm__("r2") = (u32)n;
    __asm__ volatile("svc 0x16" : "=r"(r0), "+r"(r1), "+r"(r2) :: "r3", "memory");
    *count = (s32)r1;
    return r0;
}
static inline u32 svcCreateEvent(Handle *h, u32 reset_type) {
    register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1") = reset_type;
    __asm__ volatile("svc 0x17" : "=r"(r0), "+r"(r1) :: "r2", "r3", "memory");
    *h = r1;
    return r0;
}
static inline u32 svcSignalEvent(Handle h) {
    register u32 r0 __asm__("r0") = h;
    __asm__ volatile("svc 0x18" : "+r"(r0) :: "r1", "r2", "r3", "memory");
    return r0;
}
static inline u32 svcClearEvent(Handle h) {
    register u32 r0 __asm__("r0") = h;
    __asm__ volatile("svc 0x19" : "+r"(r0) :: "r1", "r2", "r3", "memory");
    return r0;
}
static inline u32 svcCloseHandle(Handle h) {
    register u32 r0 __asm__("r0") = h;
    __asm__ volatile("svc 0x23" : "+r"(r0) :: "r1", "r2", "r3", "memory");
    return r0;
}
static inline u32 svcWaitSynchronization(Handle h, s64 ns) {
    register u32 r0 __asm__("r0") = h; register u32 r2 __asm__("r2") = (u32)ns; register u32 r3 __asm__("r3") = (u32)((u64)ns >> 32);
    __asm__ volatile("svc 0x24" : "+r"(r0), "+r"(r2), "+r"(r3) :: "r1", "memory");
    return r0;
}
static inline u32 svcGetThreadId(u32 *id, Handle h) {
    register u32 r0 __asm__("r0"); register u32 r1 __asm__("r1") = h;
    __asm__ volatile("svc 0x37" : "=r"(r0), "+r"(r1) :: "r2", "r3", "memory");
    *id = r1;
    return r0;
}

/* texto de depuracion sin libc */
static inline void dbg(const char *s) { int n = 0; while (s[n]) n++; svcOutputDebugString(s, n); }
static inline void dbg_hex(const char *tag, u32 v) {
    char b[64]; int n = 0;
    while (tag[n] && n < 40) { b[n] = tag[n]; n++; }
    b[n++] = '0'; b[n++] = 'x';
    for (int i = 28; i >= 0; i -= 4) b[n++] = "0123456789abcdef"[(v >> i) & 15];
    svcOutputDebugString(b, n);
}
#endif
