/* Demo animada (unos 10 s): un cuadrado que rebota en la pantalla inferior y un contador arriba. */
#include <3ds.h>
#include <stdio.h>
#include <string.h>

static void box(u8 *fb, int x, int y, u8 b, u8 g, u8 r) {
    for (int i = x; i < x + 32; i++)
        for (int j = y; j < y + 32; j++) {
            u8 *p = fb + 3 * (i * 240 + (239 - j));
            p[0] = b; p[1] = g; p[2] = r;
        }
}

int main(void) {
    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);
    gfxSetDoubleBuffering(GFX_BOTTOM, false);
    printf("demo: pantalla superior\n");
    u8 *fb = gfxGetFramebuffer(GFX_BOTTOM, GFX_LEFT, NULL, NULL);
    memset(fb, 0, 320 * 240 * 3);
    int x = 10, y = 20, dx = 3, dy = 2;
    for (int frame = 1; frame <= 600 && aptMainLoop(); frame++) {
        box(fb, x, y, 0, 0, 0);
        x += dx; y += dy;
        if (x <= 0 || x >= 320 - 32) { dx = -dx; x += dx; }
        if (y <= 0 || y >= 240 - 32) { dy = -dy; y += dy; }
        box(fb, x, y, (u8)frame, 180, (u8)(255 - frame));
        printf("\x1b[3;1Hfotograma %d", frame);
        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();
    }
    svcOutputDebugString("demo OK", 7);
    gfxExit();
    return 0;
}
