/* Primera prueba grafica (hito 10): consola de texto arriba y pixeles puestos por CPU abajo. Sin entrada: sale sola
 * tras 30 fotogramas, para que la ejecucion sea determinista. Al final informa de una suma del framebuffer inferior. */
#include <3ds.h>
#include <stdio.h>
#include <string.h>

static void dbg(const char *m) { svcOutputDebugString(m, (s32)strlen(m)); }

int main(void) {
    gfxInitDefault();                                   /* BGR8, doble bufer, via gsp::Gpu */
    consoleInit(GFX_TOP, NULL);
    gfxSetDoubleBuffering(GFX_BOTTOM, false);
    printf("hola desde la pantalla superior\n");
    dbg("gfx iniciado");

    u16 w = 0, h = 0;
    u8 *fb = gfxGetFramebuffer(GFX_BOTTOM, GFX_LEFT, &w, &h);    /* girado: w = 240 (alto), h = 320 (ancho) */
    for (int frame = 0; frame < 30 && aptMainLoop(); frame++) {
        hidScanInput();
        for (u32 x = 0; x < h; x++)
            for (u32 y = 0; y < w; y++) {
                u8 *p = fb + 3 * (x * w + y);
                p[0] = (u8)x; p[1] = (u8)y; p[2] = (u8)(frame * 8);
            }
        printf("\x1b[3;1Hfotograma %d", frame + 1);
        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();
    }

    u32 sum = 2166136261u;                              /* FNV-1a */
    for (u32 i = 0; i < 3u * w * h; i++) sum = (sum ^ fb[i]) * 16777619u;
    char msg[64];
    snprintf(msg, sizeof msg, "suma abajo: %08lx (%ux%u)", (unsigned long)sum, w, h);
    dbg(msg);
    gfxExit();
    dbg("gfx OK");
    return 0;
}
