/* Visor de las pantallas del emulador para webOS. Lee el archivo que escribe arm11jit7 con VIDEO=... y lo muestra con
 * SDL2 (OpenGL ES). Atras / Escape para salir. Uso: viewer [archivo]  (por defecto, screen.fb junto al ejecutable) */
#include <SDL2/SDL.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define W 400
#define H 480
#define FRAME (W * H * 3)
#define SIZE (16 + 2 * FRAME)
#define WEBOS_SCANCODE_BACK 482

static const unsigned char *open_fb(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    void *m = MAP_FAILED;
    if (fstat(fd, &st) == 0 && st.st_size >= SIZE) m = mmap(NULL, SIZE, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return NULL;
    if (memcmp(m, "3DS2", 4) != 0) { munmap(m, SIZE); return NULL; }
    return m;
}

/* ---- entrada: teclado y control remoto -> botones de la 3DS; puntero sobre la pantalla inferior -> tactil ---- */
enum { K_A = 1, K_B = 2, K_SELECT = 4, K_START = 8, K_RIGHT = 16, K_LEFT = 32, K_UP = 64, K_DOWN = 128, K_R = 256, K_L = 512, K_X = 1024, K_Y = 2048 };
#define S_RIGHT (1u << 28)
#define S_LEFT  (1u << 29)
#define S_UP    (1u << 30)
#define S_DOWN  (1u << 31)

static unsigned key_bit(int sc) {
    switch (sc) {
    case SDL_SCANCODE_RIGHT: return K_RIGHT;
    case SDL_SCANCODE_LEFT:  return K_LEFT;
    case SDL_SCANCODE_UP:    return K_UP;
    case SDL_SCANCODE_DOWN:  return K_DOWN;
    case SDL_SCANCODE_D: return S_RIGHT;
    case SDL_SCANCODE_A: return S_LEFT;
    case SDL_SCANCODE_W: return S_UP;
    case SDL_SCANCODE_S: return S_DOWN;
    case SDL_SCANCODE_L: case SDL_SCANCODE_RETURN: case SDL_SCANCODE_KP_ENTER: return K_A;   /* OK del control */
    case SDL_SCANCODE_K: case 398: case 486 /* rojo */:     return K_B;
    case SDL_SCANCODE_I: case 400: case 488 /* amarillo */: return K_X;
    case SDL_SCANCODE_J: case 401: case 489 /* azul */:     return K_Y;
    case SDL_SCANCODE_SPACE: case 399: case 487 /* verde */: return K_START;
    case SDL_SCANCODE_BACKSPACE: return K_SELECT;
    case SDL_SCANCODE_Q: return K_L;
    case SDL_SCANCODE_E: return K_R;
    default: return 0;
    }
}
/* los colores tambien pueden llegar como codigo de tecla */
static unsigned key_bit_code(int code) {
    switch (code) {
    case 398: return K_B;
    case 399: return K_START;
    case 400: return K_X;
    case 401: return K_Y;
    default: return 0;
    }
}
static void put32(unsigned char *p, unsigned v) { p[0] = v & 255; p[1] = (v >> 8) & 255; p[2] = (v >> 16) & 255; p[3] = v >> 24; }
static void send_input(int fd, unsigned keys, int touching, int tx, int ty, int quit, unsigned unknown) {
    unsigned char m[24] = "3DSI";
    int cx = keys & S_RIGHT ? 156 : keys & S_LEFT ? -156 : 0, cy = keys & S_UP ? 156 : keys & S_DOWN ? -156 : 0;
    put32(m + 4, keys);
    put32(m + 8, (unsigned)(cx & 0xFFFF) | ((unsigned)(cy & 0xFFFF) << 16));
    put32(m + 12, (unsigned)tx | ((unsigned)ty << 16));
    put32(m + 16, (touching ? 1u : 0u) | (quit ? 2u : 0u));
    put32(m + 20, unknown);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(38530); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sendto(fd, m, sizeof m, 0, (struct sockaddr *)&a, sizeof a);
}
/* coordenadas logicas (400x480) -> pantalla tactil de 320x240, recortadas a sus bordes */
static void touch_at(int x, int y, int *tx, int *ty) {
    x -= 40; y -= 240;
    *tx = x < 0 ? 0 : x > 319 ? 319 : x;
    *ty = y < 0 ? 0 : y > 239 ? 239 : y;
}

/* sonido: el emulador envia bloques PCM16 estereo a 32728 Hz por UDP (bench/dsp.h) */
#define AUDIO_PORT 38531
#define AUDIO_RATE 32728
static SDL_AudioDeviceID au_dev;
static int au_sock = -1;

static void audio_open(void) {
    if (SDL_InitSubSystem(SDL_INIT_AUDIO) != 0) { fprintf(stderr, "audio: %s\n", SDL_GetError()); return; }
    SDL_AudioSpec want;
    memset(&want, 0, sizeof want);
    want.freq = AUDIO_RATE; want.format = AUDIO_S16LSB; want.channels = 2; want.samples = 1024;
    au_dev = SDL_OpenAudioDevice(NULL, 0, &want, NULL, 0);
    if (!au_dev) { fprintf(stderr, "audio: %s\n", SDL_GetError()); return; }
    au_sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(AUDIO_PORT); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (au_sock < 0 || bind(au_sock, (struct sockaddr *)&a, sizeof a) != 0) { fprintf(stderr, "audio: no puedo abrir el puerto\n"); return; }
    SDL_PauseAudioDevice(au_dev, 0);
}
static void audio_pump(void) {
    static unsigned char buf[8192];
    if (au_sock < 0) return;
    for (;;) {
        ssize_t n = recv(au_sock, buf, sizeof buf, MSG_DONTWAIT);
        if (n <= 0) break;
        if (SDL_GetQueuedAudioSize(au_dev) < AUDIO_RATE * 4 / 8)          /* como mucho 125 ms de retraso */
            SDL_QueueAudio(au_dev, buf, (Uint32)n);
    }
}

int main(int argc, char **argv) {
    static char def[1024];
    static unsigned char frame[FRAME];
    SDL_SetHint("SDL_WEBOS_ACCESS_POLICY_KEYS_BACK", "true");
    if (SDL_Init(SDL_INIT_VIDEO) != 0) { fprintf(stderr, "SDL_Init: %s\n", SDL_GetError()); return 1; }
    const char *path = argc > 1 && argv[1][0] == '/' ? argv[1] : NULL;
    if (!path) {
        char *base = SDL_GetBasePath();
        snprintf(def, sizeof def, "%sscreen.fb", base ? base : "./");
        path = def;
    }
    SDL_Window *win = SDL_CreateWindow("3DS", 0, 0, 1920, 1080, SDL_WINDOW_FULLSCREEN);
    SDL_Renderer *ren = win ? SDL_CreateRenderer(win, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC) : NULL;
    if (win && !ren) ren = SDL_CreateRenderer(win, -1, 0);
    if (!ren) { fprintf(stderr, "ventana: %s\n", SDL_GetError()); return 1; }
    SDL_RenderSetLogicalSize(ren, W, H);
    SDL_RendererInfo info;
    int vsync = SDL_GetRendererInfo(ren, &info) == 0 && (info.flags & SDL_RENDERER_PRESENTVSYNC);
    SDL_Texture *tex = SDL_CreateTexture(ren, SDL_PIXELFORMAT_BGR24, SDL_TEXTUREACCESS_STREAMING, W, H);
    const unsigned char *fb = NULL;
    unsigned last = 0, shown = 0;
    int run = 1;
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    unsigned keys = 0, tapped = 0, unknown = 0;
    int touching = 0, touch_tap = 0, tx = 0, ty = 0;
    audio_open();
    printf("visor: esperando %s\n", path);
    fflush(stdout);
    while (run) {
        SDL_Event e;
        while (SDL_PollEvent(&e)) {
            if (e.type == SDL_QUIT) run = 0;
            if (e.type == SDL_KEYDOWN || e.type == SDL_KEYUP) {
                int sc = (int)e.key.keysym.scancode;
                if (sc == SDL_SCANCODE_ESCAPE || sc == SDL_SCANCODE_AC_BACK || sc == WEBOS_SCANCODE_BACK) { run = 0; continue; }
                unsigned bit = key_bit(sc);
                int sym = (int)(e.key.keysym.sym & 0x3FFFFFFF);         /* algunas teclas del control solo traen codigo de tecla */
                if (!bit) bit = key_bit_code(sym);
                if (e.type == SDL_KEYDOWN) { keys |= bit; tapped |= bit; if (!bit) unknown = (unsigned)(sc ? sc : sym); }
                else keys &= ~bit;
            }
            if (e.type == SDL_MOUSEBUTTONDOWN && e.button.button == SDL_BUTTON_LEFT && e.button.x >= 40 && e.button.x < 360 && e.button.y >= 240 && e.button.y < 480) {
                touching = touch_tap = 1; touch_at(e.button.x, e.button.y, &tx, &ty);
            }
            if (e.type == SDL_MOUSEMOTION && touching) touch_at(e.motion.x, e.motion.y, &tx, &ty);
            if (e.type == SDL_MOUSEBUTTONUP && e.button.button == SDL_BUTTON_LEFT) touching = 0;
        }
        audio_pump();
        send_input(sock, keys | tapped, touching || touch_tap, tx, ty, !run, unknown);
        tapped = 0; touch_tap = 0;
        if (!fb) fb = open_fb(path);
        if (fb) {
            const volatile unsigned *count = (const volatile unsigned *)(const void *)(fb + 4);
            for (int i = 0; i < 2; i++) {                      /* reintenta si el emulador adelanta durante la copia */
                unsigned a = *count;
                if (a == last) break;
                __sync_synchronize();
                memcpy(frame, fb + 16 + (a & 1) * FRAME, FRAME);
                __sync_synchronize();
                if (*count == a) { last = a; shown++; SDL_UpdateTexture(tex, NULL, frame, W * 3); break; }
            }
        }
        SDL_SetRenderDrawColor(ren, 24, 24, 24, 255);
        SDL_RenderClear(ren);
        if (shown) SDL_RenderCopy(ren, tex, NULL, NULL);
        SDL_RenderPresent(ren);
        if (!vsync) SDL_Delay(8);                         /* con vsync, Present ya marca el ritmo */
    }
    printf("visor: %u fotogramas mostrados\n", shown);
    SDL_Quit();
    return 0;
}
