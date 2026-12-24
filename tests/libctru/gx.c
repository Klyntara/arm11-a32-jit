/* Prueba de GX (unos 10 s): cada fotograma la GPU rellena un bufer en VRAM (MemoryFill), la CPU dibuja un cuadrado
 * en mosaico y DisplayTransfer lo convierte al framebuffer inferior. Al final informa de una suma. */
#include <3ds.h>
#include <stdio.h>
#include <string.h>

#define W 240          /* la pantalla esta girada: ancho del bufer = alto visible */
#define H 320

static u32 tiled(u32 x, u32 y) {
    u32 m = (x & 1) | (y & 1) << 1 | (x & 2) << 1 | (y & 2) << 2 | (x & 4) << 2 | (y & 4) << 3;
    return (y & ~7u) * W + (x & ~7u) * 8u + m;
}
static u32 bounce(u32 t, u32 max) { t %= 2 * max; return t < max ? t : 2 * max - t; }

int main(void) {
    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);
    u32 *vram = (u32 *)vramAlloc(W * H * 4);
    if (!vram) { svcOutputDebugString("FALLO vramAlloc", 15); return 1; }
    printf("prueba GX\n");
    u8 *fb = NULL;
    for (u32 frame = 0; frame < 600 && aptMainLoop(); frame++) {
        GX_MemoryFill(vram, 0x203060FF, vram + W * H, GX_FILL_TRIGGER | GX_FILL_32BIT_DEPTH, NULL, 0, NULL, 0);
        gspWaitForPSC0();
        u32 u = bounce(frame * 3, W - 40), v = bounce(frame * 5, H - 40);
        for (u32 y = v; y < v + 40; y++)
            for (u32 x = u; x < u + 40; x++) vram[tiled(x, y)] = 0xFFC020FF;
        fb = gfxGetFramebuffer(GFX_BOTTOM, GFX_LEFT, NULL, NULL);
        GSPGPU_FlushDataCache(vram, W * H * 4);
        GX_DisplayTransfer(vram, GX_BUFFER_DIM(W, H), (u32 *)fb, GX_BUFFER_DIM(W, H), GX_TRANSFER_OUT_FORMAT(GX_TRANSFER_FMT_RGB8));
        gspWaitForPPF();
        printf("\x1b[3;1Hfotograma %lu", (unsigned long)frame + 1);
        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();
    }
    u32 sum = 2166136261u;
    for (u32 i = 0; i < 3u * W * H; i++) sum = (sum ^ fb[i]) * 16777619u;
    char msg[64];
    int n = snprintf(msg, sizeof msg, "suma GX: %08lx", (unsigned long)sum);
    svcOutputDebugString(msg, n);
    vramFree(vram);
    gfxExit();
    svcOutputDebugString("gx OK", 5);
    return 0;
}
