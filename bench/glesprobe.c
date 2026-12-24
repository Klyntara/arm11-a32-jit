/*
 * glesprobe.c - averigua la version real de OpenGL ES (y EGL) de la GPU del TV.
 *
 * No necesita cabeceras de EGL/GLES ni ventana: carga las librerias con dlopen, crea un
 * contexto sobre una superficie "pbuffer" (fuera de pantalla) e imprime lo que informa el driver.
 * Prueba ES 3.2, 3.1, 3.0 y 2.0, asi sabemos cual es el maximo que concede el driver.
 *
 * Variables de entorno opcionales: EGL_LIB y GLES_LIB (ruta completa de las librerias).
 * Compilar con el compilador del SDK de webOS (enlazado dinamico):  gcc -O2 -o glesprobe glesprobe.c -ldl
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

typedef void *(*F_eglGetDisplay)(void *);
typedef unsigned (*F_eglInitialize)(void *, int *, int *);
typedef unsigned (*F_eglBindAPI)(unsigned);
typedef unsigned (*F_eglChooseConfig)(void *, const int *, void **, int, int *);
typedef void *(*F_eglCreateContext)(void *, void *, void *, const int *);
typedef void *(*F_eglCreatePbufferSurface)(void *, void *, const int *);
typedef unsigned (*F_eglMakeCurrent)(void *, void *, void *, void *);
typedef unsigned (*F_eglDestroyContext)(void *, void *);
typedef int (*F_eglGetError)(void);
typedef const char *(*F_eglQueryString)(void *, int);
typedef void *(*F_eglGetProcAddress)(const char *);
typedef const unsigned char *(*F_glGetString)(unsigned);
typedef void (*F_glGetIntegerv)(unsigned, int *);
typedef unsigned (*F_glGetError)(void);

static void *open_lib(const char *envname, const char *const *names) {
    const char *e = getenv(envname);
    void *h = NULL;
    if (e && *e) {
        h = dlopen(e, RTLD_NOW | RTLD_GLOBAL);
        printf("  %s=%s -> %s\n", envname, e, h ? "cargada" : dlerror());
        if (h) return h;
    }
    for (int i = 0; names[i]; i++) {
        h = dlopen(names[i], RTLD_NOW | RTLD_GLOBAL);
        printf("  dlopen(%s) -> %s\n", names[i], h ? "cargada" : dlerror());
        if (h) return h;
    }
    return NULL;
}

#define SYM(lib, type, name) type name = (type)dlsym(lib, #name); \
    if (!name) { printf("FALTA el simbolo %s\n", #name); return 1; }

int main(void) {
    static const char *const egl_names[] = { "libEGL.so.1", "libEGL.so", "libEGL.so.1.0.0", NULL };
    static const char *const gles_names[] = { "libGLESv2.so.2", "libGLESv2.so", "libGLESv3.so", NULL };
    printf("== Cargando librerias\n");
    void *egl = open_lib("EGL_LIB", egl_names);
    void *gles = open_lib("GLES_LIB", gles_names);
    if (!egl || !gles) { printf("No se pudieron cargar las librerias; pasame esta salida.\n"); return 1; }

    SYM(egl, F_eglGetDisplay, eglGetDisplay)
    SYM(egl, F_eglInitialize, eglInitialize)
    SYM(egl, F_eglBindAPI, eglBindAPI)
    SYM(egl, F_eglChooseConfig, eglChooseConfig)
    SYM(egl, F_eglCreateContext, eglCreateContext)
    SYM(egl, F_eglCreatePbufferSurface, eglCreatePbufferSurface)
    SYM(egl, F_eglMakeCurrent, eglMakeCurrent)
    SYM(egl, F_eglDestroyContext, eglDestroyContext)
    SYM(egl, F_eglGetError, eglGetError)
    SYM(egl, F_eglQueryString, eglQueryString)
    SYM(egl, F_eglGetProcAddress, eglGetProcAddress)
    SYM(gles, F_glGetString, glGetString)
    SYM(gles, F_glGetIntegerv, glGetIntegerv)
    SYM(gles, F_glGetError, glGetError)

    printf("\n== EGL\n");
    void *dpy = eglGetDisplay(NULL);
    printf("eglGetDisplay(DEFAULT) = %p (error EGL 0x%x)\n", dpy, eglGetError());
    if (!dpy) { printf("Sin display EGL. Si hay un compositor Wayland, exporta XDG_RUNTIME_DIR y WAYLAND_DISPLAY.\n"); return 1; }
    int maj = 0, min = 0;
    if (!eglInitialize(dpy, &maj, &min)) { printf("eglInitialize fallo (EGL 0x%x)\n", eglGetError()); return 1; }
    printf("EGL %d.%d | vendor: %s | version: %s\n", maj, min, eglQueryString(dpy, 0x3053), eglQueryString(dpy, 0x3054));
    printf("APIs cliente: %s\n", eglQueryString(dpy, 0x308D));
    const char *ee = eglQueryString(dpy, 0x3055);
    printf("extensiones EGL: %s\n", ee ? ee : "(ninguna)");
    eglBindAPI(0x30A0); /* EGL_OPENGL_ES_API */

    void *cfg = NULL;
    int ncfg = 0;
    int attr_es3[] = { 0x3033, 0x0001, 0x3040, 0x0040, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3038 };
    int attr_es2[] = { 0x3033, 0x0001, 0x3040, 0x0004, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3038 };
    eglChooseConfig(dpy, attr_es3, &cfg, 1, &ncfg);
    printf("configuraciones con bit ES3: %d\n", ncfg);
    if (ncfg < 1) {
        eglChooseConfig(dpy, attr_es2, &cfg, 1, &ncfg);
        printf("configuraciones con bit ES2: %d\n", ncfg);
    }
    if (ncfg < 1) { printf("No hay configuracion EGL con pbuffer. Habra que probar con una ventana real.\n"); return 1; }
    int pb_attr[] = { 0x3057, 16, 0x3056, 16, 0x3038 };
    void *surf = eglCreatePbufferSurface(dpy, cfg, pb_attr);
    printf("pbuffer = %p (EGL 0x%x)\n", surf, eglGetError());
    if (!surf) return 1;

    printf("\n== Pruebas de contexto (el driver puede conceder menos de lo pedido)\n");
    static const int want[4][2] = { { 3, 2 }, { 3, 1 }, { 3, 0 }, { 2, 0 } };
    int dumped = 0;
    for (int i = 0; i < 4; i++) {
        int ca[] = { 0x3098, want[i][0], 0x30FB, want[i][1], 0x3038 };
        void *ctx = eglCreateContext(dpy, cfg, NULL, ca);
        int err = eglGetError();
        printf("pido ES %d.%d -> %s (EGL 0x%x)", want[i][0], want[i][1], ctx ? "contexto creado" : "NO", err);
        if (!ctx) { printf("\n"); continue; }
        if (!eglMakeCurrent(dpy, surf, surf, ctx)) { printf(" pero eglMakeCurrent fallo (EGL 0x%x)\n", eglGetError()); eglDestroyContext(dpy, ctx); continue; }
        printf(" | GL_VERSION real: %s\n", glGetString(0x1F02));
        if (!dumped) {
            dumped = 1;
            printf("\n== Detalle del contexto mas alto concedido\n");
            printf("GL_VENDOR    : %s\n", glGetString(0x1F00));
            printf("GL_RENDERER  : %s\n", glGetString(0x1F01));
            printf("GL_VERSION   : %s\n", glGetString(0x1F02));
            printf("GLSL         : %s\n", glGetString(0x8B8C));
            const char *ext = (const char *)glGetString(0x1F03);
            int n = 0;
            if (ext) { for (const char *p = ext; *p; p++) if (*p == ' ') n++; n++; }
            printf("extensiones GL (%d). Las que nos interesan:\n", n);
            static const char *const want_ext[] = {
                "GL_EXT_texture_buffer", "GL_OES_texture_buffer", "GL_EXT_shader_framebuffer_fetch",
                "GL_ARM_shader_framebuffer_fetch", "GL_EXT_blend_func_extended", "GL_EXT_clip_cull_distance",
                "GL_EXT_geometry_shader", "GL_OES_geometry_shader", "GL_EXT_copy_image", "GL_OES_copy_image",
                "GL_KHR_debug", "GL_EXT_buffer_storage", "GL_EXT_shader_io_blocks", "GL_EXT_depth_clamp",
                "GL_KHR_blend_equation_advanced", "GL_EXT_texture_cube_map_array", NULL };
            for (int k = 0; want_ext[k]; k++)
                printf("  %-34s %s\n", want_ext[k], (ext && strstr(ext, want_ext[k])) ? "SI" : "no");
            FILE *f = fopen("/tmp/glesprobe_ext.txt", "w");
            if (f) { fprintf(f, "%s\n", ext ? ext : ""); fclose(f); printf("(lista completa en /tmp/glesprobe_ext.txt del TV)\n"); }

            printf("funciones de GLES 3.1/3.2 (dlsym en la libreria | eglGetProcAddress):\n");
            static const char *const fn[] = { "glDispatchCompute", "glBindImageTexture", "glMemoryBarrier",
                "glBlendBarrier", "glCopyImageSubData", "glTexStorage2DMultisample", "glDebugMessageCallback",
                "glTexBuffer", "glFramebufferTexture", "glPatchParameteri", NULL };
            for (int k = 0; fn[k]; k++)
                printf("  %-28s %-3s | %-3s\n", fn[k], dlsym(gles, fn[k]) ? "SI" : "no", eglGetProcAddress(fn[k]) ? "SI" : "no");

            printf("limites:\n");
            static const struct { const char *n; unsigned e; } lim[] = {
                { "MAX_TEXTURE_SIZE", 0x0D33 }, { "MAX_VERTEX_ATTRIBS", 0x8869 }, { "MAX_VERTEX_UNIFORM_VECTORS", 0x8DFB },
                { "MAX_FRAGMENT_UNIFORM_VECTORS", 0x8DFD }, { "MAX_TEXTURE_IMAGE_UNITS", 0x8872 },
                { "MAX_COLOR_ATTACHMENTS", 0x8CDF }, { "MAX_DRAW_BUFFERS", 0x8824 }, { "MAX_UNIFORM_BLOCK_SIZE", 0x8A30 },
                { "MAX_SHADER_STORAGE_BLOCK_SIZE (3.1+)", 0x90DE }, { "MAX_COMPUTE_WORK_GROUP_INVOCATIONS (3.1+)", 0x90EB },
                { NULL, 0 } };
            for (int k = 0; lim[k].n; k++) {
                int v = -1;
                glGetError();
                glGetIntegerv(lim[k].e, &v);
                printf("  %-42s %s%d\n", lim[k].n, glGetError() ? "(no disponible) " : "", v);
            }
        }
        eglMakeCurrent(dpy, NULL, NULL, NULL);
        eglDestroyContext(dpy, ctx);
    }
    printf("\nListo.\n");
    return 0;
}
