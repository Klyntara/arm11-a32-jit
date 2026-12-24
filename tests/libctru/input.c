/* Entrada: mueve el cuadrado con la cruceta o el circle pad, o toca la pantalla inferior. A cambia el color.
 * START sale (o a los 5 minutos). Arriba muestra lo que llega. */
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
static int clamp(int v, int hi) { return v < 0 ? 0 : v > hi ? hi : v; }

int main(void) {
    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);
    gfxSetDoubleBuffering(GFX_BOTTOM, false);
    printf("mueve el cuadrado, A cambia color, START sale\n");
    u8 *fb = gfxGetFramebuffer(GFX_BOTTOM, GFX_LEFT, NULL, NULL);
    memset(fb, 0, 320 * 240 * 3);
    int x = 144, y = 104, color = 0;
    for (int frame = 0; frame < 18000 && aptMainLoop(); frame++) {
        hidScanInput();
        u32 held = hidKeysHeld(), down = hidKeysDown();
        if (down & KEY_START) break;
        circlePosition c;
        hidCircleRead(&c);
        box(fb, x, y, 0, 0, 0);
        if (down & KEY_A) color++;
        x += (held & KEY_DRIGHT ? 3 : 0) - (held & KEY_DLEFT ? 3 : 0) + c.dx / 48;
        y += (held & KEY_DDOWN ? 3 : 0) - (held & KEY_DUP ? 3 : 0) - c.dy / 48;
        touchPosition t = { 0, 0 };
        if (held & KEY_TOUCH) { hidTouchRead(&t); x = t.px - 16; y = t.py - 16; }
        x = clamp(x, 320 - 32); y = clamp(y, 240 - 32);
        box(fb, x, y, color & 1 ? 255 : 40, color & 2 ? 255 : 120, 230);
        printf("\x1b[3;1Hbotones %08lx  tactil %3u,%3u  ", (unsigned long)held, t.px, t.py);
        printf("\x1b[4;1Hcuadrado %3d,%3d ", x, y);
        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();
    }
    svcOutputDebugString("input OK", 8);
    gfxExit();
    return 0;
}
