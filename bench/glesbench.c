/*
 * glesbench.c - mide si conviene dibujar la PICA200 con la GPU del TV.
 *
 * Dibuja fuera de pantalla en un FBO de 240x400 (color RGBA8 + profundidad, como el destino de la 3DS) y trae el
 * resultado a memoria de la CPU reordenado en mosaicos 8x8, que es como lo esperaria el guest. Cada fotograma se
 * sincroniza a 16,7 ms, como en uso real (la GPU puede bajar de frecuencia entre fotogramas).
 *
 * Sin cabeceras de EGL/GLES ni ventana (dlopen + pbuffer), igual que glesprobe.c. Enlazado dinamico con el
 * compilador del SDK de webOS. Variables opcionales: EGL_LIB y GLES_LIB.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <dlfcn.h>

#define W 240
#define H 400

/* funciones de GL que se usan: tipo de retorno, nombre, argumentos */
#define GL_FUNCS(X) \
    X(void, glGenFramebuffers, (int, unsigned *)) X(void, glBindFramebuffer, (unsigned, unsigned)) \
    X(void, glGenRenderbuffers, (int, unsigned *)) X(void, glBindRenderbuffer, (unsigned, unsigned)) \
    X(void, glRenderbufferStorage, (unsigned, unsigned, int, int)) X(void, glFramebufferRenderbuffer, (unsigned, unsigned, unsigned, unsigned)) \
    X(unsigned, glCheckFramebufferStatus, (unsigned)) X(void, glViewport, (int, int, int, int)) \
    X(unsigned, glCreateShader, (unsigned)) X(void, glShaderSource, (unsigned, int, const char *const *, const int *)) \
    X(void, glCompileShader, (unsigned)) X(void, glGetShaderiv, (unsigned, unsigned, int *)) \
    X(void, glGetShaderInfoLog, (unsigned, int, int *, char *)) X(unsigned, glCreateProgram, (void)) \
    X(void, glAttachShader, (unsigned, unsigned)) X(void, glLinkProgram, (unsigned)) X(void, glGetProgramiv, (unsigned, unsigned, int *)) \
    X(void, glUseProgram, (unsigned)) X(int, glGetUniformLocation, (unsigned, const char *)) \
    X(void, glUniform4f, (int, float, float, float, float)) \
    X(void, glGenTextures, (int, unsigned *)) X(void, glBindTexture, (unsigned, unsigned)) \
    X(void, glTexImage2D, (unsigned, int, int, int, int, int, unsigned, unsigned, const void *)) \
    X(void, glTexParameteri, (unsigned, unsigned, int)) \
    X(void, glGenBuffers, (int, unsigned *)) X(void, glBindBuffer, (unsigned, unsigned)) \
    X(void, glBufferData, (unsigned, intptr_t, const void *, unsigned)) \
    X(void, glVertexAttribPointer, (unsigned, int, unsigned, unsigned char, int, const void *)) \
    X(void, glEnableVertexAttribArray, (unsigned)) \
    X(void, glEnable, (unsigned)) X(void, glDepthFunc, (unsigned)) X(void, glBlendFunc, (unsigned, unsigned)) \
    X(void, glClearColor, (float, float, float, float)) X(void, glClear, (unsigned)) \
    X(void, glDrawArrays, (unsigned, int, int)) X(void, glFinish, (void)) X(void, glFlush, (void)) \
    X(void, glReadPixels, (int, int, int, int, unsigned, unsigned, void *)) \
    X(void *, glMapBufferRange, (unsigned, intptr_t, intptr_t, unsigned)) X(unsigned char, glUnmapBuffer, (unsigned)) \
    X(const unsigned char *, glGetString, (unsigned)) X(unsigned, glGetError, (void))

#define DECL(r, n, a) static r (*n) a;
GL_FUNCS(DECL)

static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

static void *lib(const char *env, const char *name) {
    const char *e = getenv(env);
    void *h = dlopen(e && *e ? e : name, RTLD_NOW | RTLD_GLOBAL);
    if (!h) { printf("no puedo cargar %s: %s\n", name, dlerror()); exit(1); }
    return h;
}

static void egl_start(void *egl) {
    void *(*getDisplay)(void *) = (void *(*)(void *))dlsym(egl, "eglGetDisplay");
    unsigned (*init)(void *, int *, int *) = (unsigned (*)(void *, int *, int *))dlsym(egl, "eglInitialize");
    unsigned (*bind)(unsigned) = (unsigned (*)(unsigned))dlsym(egl, "eglBindAPI");
    unsigned (*choose)(void *, const int *, void **, int, int *) = (unsigned (*)(void *, const int *, void **, int, int *))dlsym(egl, "eglChooseConfig");
    void *(*context)(void *, void *, void *, const int *) = (void *(*)(void *, void *, void *, const int *))dlsym(egl, "eglCreateContext");
    void *(*pbuffer)(void *, void *, const int *) = (void *(*)(void *, void *, const int *))dlsym(egl, "eglCreatePbufferSurface");
    unsigned (*current)(void *, void *, void *, void *) = (unsigned (*)(void *, void *, void *, void *))dlsym(egl, "eglMakeCurrent");
    void *dpy = getDisplay(NULL), *cfg = NULL;
    int major, minor, n = 0;
    if (!dpy || !init(dpy, &major, &minor)) { printf("sin display EGL\n"); exit(1); }
    bind(0x30A0);
    int attr[] = { 0x3033, 0x0001, 0x3040, 0x0040, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3038 };
    if (!choose(dpy, attr, &cfg, 1, &n) || n < 1) { printf("sin configuracion EGL para ES3\n"); exit(1); }
    int ca[] = { 0x3098, 3, 0x3038 }, pa[] = { 0x3057, 16, 0x3056, 16, 0x3038 };
    void *ctx = context(dpy, cfg, NULL, ca), *surf = pbuffer(dpy, cfg, pa);
    if (!ctx || !surf || !current(dpy, surf, surf, ctx)) { printf("no puedo crear el contexto ES 3\n"); exit(1); }
}

static unsigned shader(unsigned type, const char *src) {
    unsigned s = glCreateShader(type);
    int ok = 0;
    glShaderSource(s, 1, &src, NULL);
    glCompileShader(s);
    glGetShaderiv(s, 0x8B81, &ok);
    if (!ok) { char log[512]; glGetShaderInfoLog(s, sizeof log, NULL, log); printf("shader: %s\n", log); exit(1); }
    return s;
}

static const char *vs =
    "#version 300 es\n"
    "layout(location=0) in vec3 pos; layout(location=1) in vec2 uv; uniform vec4 off; out vec2 t;\n"
    "void main() { t = uv; gl_Position = vec4(pos.xy * off.zw + off.xy, pos.z, 1.0); }\n";
/* una combinacion parecida a las etapas de la PICA: textura por color, con alfa 0,75 para forzar la mezcla */
static const char *fs =
    "#version 300 es\n"
    "precision mediump float; uniform sampler2D tex; uniform vec4 col; in vec2 t; out vec4 o;\n"
    "void main() { vec4 c = texture(tex, t) * col; if (c.a < 0.1) discard; o = c; }\n";

static uint32_t guest[W * H];
/* lo que costaria dejar la imagen como la espera el guest: mosaicos 8x8 en orden Morton */
static void retile(const uint32_t *src) {
    static const uint8_t mx[8] = { 0, 1, 4, 5, 16, 17, 20, 21 };
    for (int y = 0; y < H; y++) {
        uint32_t *row = guest + (size_t)((H - 1 - y) & ~7) * W + (mx[(H - 1 - y) & 7] << 1);
        for (int x = 0; x < W; x++) row[(x & ~7) * 8 + mx[x & 7]] = src[y * W + x];
    }
}

typedef struct { const char *name; int draws; float sx, sy; } Scene;
enum { M_FINISH, M_READ, M_PBO, M_N };
static const char *mode_name[M_N] = { "solo dibujar", "dibujar + leer", "dibujar + leer con 1 de retraso" };

int main(void) {
    void *egl = lib("EGL_LIB", "libEGL.so.1"), *gles = lib("GLES_LIB", "libGLESv2.so.2");
    egl_start(egl);
#define LOAD(r, n, a) n = (r (*) a)dlsym(gles, #n); if (!n) { printf("falta %s\n", #n); return 1; }
    GL_FUNCS(LOAD)
    printf("GPU: %s | %s\n", glGetString(0x1F01), glGetString(0x1F02));

    unsigned fbo, rb[2], tex, vbo, pbo[2];
    glGenFramebuffers(1, &fbo); glBindFramebuffer(0x8D40, fbo);
    glGenRenderbuffers(2, rb);
    glBindRenderbuffer(0x8D41, rb[0]); glRenderbufferStorage(0x8D41, 0x8058, W, H); glFramebufferRenderbuffer(0x8D40, 0x8CE0, 0x8D41, rb[0]);
    glBindRenderbuffer(0x8D41, rb[1]); glRenderbufferStorage(0x8D41, 0x88F0, W, H); glFramebufferRenderbuffer(0x8D40, 0x821A, 0x8D41, rb[1]);
    if (glCheckFramebufferStatus(0x8D40) != 0x8CD5) { printf("FBO incompleto\n"); return 1; }
    glViewport(0, 0, W, H);

    unsigned prog = glCreateProgram();
    glAttachShader(prog, shader(0x8B31, vs)); glAttachShader(prog, shader(0x8B30, fs));
    glLinkProgram(prog);
    int ok = 0;
    glGetProgramiv(prog, 0x8B82, &ok);
    if (!ok) { printf("el programa no enlaza\n"); return 1; }
    glUseProgram(prog);
    int uoff = glGetUniformLocation(prog, "off"), ucol = glGetUniformLocation(prog, "col");

    static uint32_t texels[64 * 64];
    for (int y = 0; y < 64; y++) for (int x = 0; x < 64; x++) texels[y * 64 + x] = 0xFF000000u | (uint32_t)(x * 4) | (uint32_t)(y * 4) << 8 | ((x ^ y) & 8 ? 0x800000u : 0);
    glGenTextures(1, &tex); glBindTexture(0x0DE1, tex);
    glTexImage2D(0x0DE1, 0, 0x8058, 64, 64, 0, 0x1908, 0x1401, texels);
    glTexParameteri(0x0DE1, 0x2800, 0x2601); glTexParameteri(0x0DE1, 0x2801, 0x2601);

    static const float quad[] = { -1,-1,0, 0,0,  1,-1,0, 1,0,  1,1,0, 1,1,   -1,-1,0, 0,0,  1,1,0, 1,1,  -1,1,0, 0,1 };
    glGenBuffers(1, &vbo); glBindBuffer(0x8892, vbo); glBufferData(0x8892, sizeof quad, quad, 0x88E4);
    glVertexAttribPointer(0, 3, 0x1406, 0, 20, (void *)0); glEnableVertexAttribArray(0);
    glVertexAttribPointer(1, 2, 0x1406, 0, 20, (void *)12); glEnableVertexAttribArray(1);
    glGenBuffers(2, pbo);
    for (int i = 0; i < 2; i++) { glBindBuffer(0x88EB, pbo[i]); glBufferData(0x88EB, W * H * 4, NULL, 0x88E1); }
    glBindBuffer(0x88EB, 0);
    glEnable(0x0B71); glDepthFunc(0x0203); glEnable(0x0BE2); glBlendFunc(0x0302, 0x0303);
    glClearColor(0.4f, 0.7f, 0.85f, 1.0f);

    /* sx, sy: fraccion del destino que cubre cada rectangulo */
    static const Scene scenes[] = {
        { "como el cubo (10% de pantalla)", 1, 0.33f, 0.31f },
        { "pantalla llena 4 veces",         4, 1.0f, 1.0f },
        { "200 dibujos pequenos",         200, 0.15f, 0.15f },
    };
    static uint32_t pixels[W * H];
    for (unsigned sc = 0; sc < sizeof scenes / sizeof *scenes; sc++) {
        printf("\n== %s\n", scenes[sc].name);
        for (int mode = 0; mode < M_N; mode++) {
            double sum = 0, worst = 0;
            int frames = 0;
            double next = now_ms();
            for (int f = 0; f < 150; f++) {
                double t0 = now_ms();
                glClear(0x4100);
                for (int d = 0; d < scenes[sc].draws; d++) {
                    float ox = scenes[sc].draws > 4 ? (float)((d % 14) - 7) / 9.0f : 0, oy = scenes[sc].draws > 4 ? (float)((d / 14) - 7) / 9.0f : 0;
                    glUniform4f(uoff, ox, oy, scenes[sc].sx, scenes[sc].sy);
                    glUniform4f(ucol, 1.0f, 1.0f, (float)(f & 63) / 63.0f, 0.75f);
                    glDrawArrays(0x0004, 0, 6);
                }
                if (mode == M_FINISH) glFinish();
                else if (mode == M_READ) { glReadPixels(0, 0, W, H, 0x1908, 0x1401, pixels); retile(pixels); }
                else {                                        /* se pide este fotograma y se recoge el anterior */
                    glBindBuffer(0x88EB, pbo[f & 1]);
                    glReadPixels(0, 0, W, H, 0x1908, 0x1401, NULL);
                    glFlush();
                    if (f) {
                        glBindBuffer(0x88EB, pbo[(f - 1) & 1]);
                        const void *p = glMapBufferRange(0x88EB, 0, W * H * 4, 0x0001);
                        if (p) { memcpy(pixels, p, sizeof pixels); glUnmapBuffer(0x88EB); retile(pixels); }
                    }
                    glBindBuffer(0x88EB, 0);
                }
                double t = now_ms() - t0;
                if (f >= 30) { sum += t; frames++; if (t > worst) worst = t; }
                next += 16.715;
                double wait = next - now_ms();
                if (wait > 0) { struct timespec ts = { 0, (long)(wait * 1e6) }; nanosleep(&ts, NULL); }
                else next = now_ms();
            }
            printf("  %-34s media %6.2f ms, peor %6.2f ms\n", mode_name[mode], sum / frames, worst);
        }
        /* comprobacion: la esquina conserva el color de borrado y el centro se ha dibujado */
        glReadPixels(0, 0, W, H, 0x1908, 0x1401, pixels);
        printf("  comprobacion: esquina 0x%08x, centro 0x%08x\n", pixels[0], pixels[(H / 2) * W + W / 2]);
    }
    unsigned err = glGetError();
    printf("\nerrores de GL: 0x%x\n", err);
    uint32_t h = 0;
    for (int i = 0; i < W * H; i++) h = h * 31 + guest[i];
    printf("Listo (suma %08x).\n", h);
    return 0;
}
