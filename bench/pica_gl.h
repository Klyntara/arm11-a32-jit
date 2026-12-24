/* PICA200 con la GPU del equipo (OpenGL ES 3.2). Se incluye desde pica.h cuando se compila con -DPICA_GL.
 *
 * El vertex shader de la PICA se sigue ejecutando en la CPU (pica_vertex); la GPU recibe los vertices en coordenadas
 * de recorte y hace recorte, rasterizado, texturas, combinacion, test alfa, profundidad y mezcla.
 * La imagen vive en la GPU mientras dura una lista de ordenes y al terminar se copia a la memoria del guest. Si el
 * guest (o un MemoryFill) cambia el color entre listas, se vuelve a subir. La profundidad solo vive en la GPU: se
 * borra cuando un MemoryFill la toca y nunca se devuelve a la memoria del guest.
 * PICA_GL=0 en el entorno vuelve al renderizador por software. Sin cabeceras de EGL/GLES: dlopen y pbuffer. */
#include <dlfcn.h>

#define GL_FUNCS(X) \
    X(void, glGenFramebuffers, (int, unsigned *)) X(void, glBindFramebuffer, (unsigned, unsigned)) \
    X(void, glDeleteFramebuffers, (int, const unsigned *)) X(void, glDeleteTextures, (int, const unsigned *)) \
    X(void, glFramebufferTexture2D, (unsigned, unsigned, unsigned, unsigned, int)) \
    X(void, glGenRenderbuffers, (int, unsigned *)) X(void, glBindRenderbuffer, (unsigned, unsigned)) \
    X(void, glDeleteRenderbuffers, (int, const unsigned *)) \
    X(void, glRenderbufferStorage, (unsigned, unsigned, int, int)) X(void, glFramebufferRenderbuffer, (unsigned, unsigned, unsigned, unsigned)) \
    X(unsigned, glCheckFramebufferStatus, (unsigned)) X(void, glViewport, (int, int, int, int)) X(void, glScissor, (int, int, int, int)) \
    X(unsigned, glCreateShader, (unsigned)) X(void, glShaderSource, (unsigned, int, const char *const *, const int *)) \
    X(void, glCompileShader, (unsigned)) X(void, glGetShaderiv, (unsigned, unsigned, int *)) X(void, glDeleteShader, (unsigned)) \
    X(void, glGetShaderInfoLog, (unsigned, int, int *, char *)) X(unsigned, glCreateProgram, (void)) X(void, glDeleteProgram, (unsigned)) \
    X(void, glAttachShader, (unsigned, unsigned)) X(void, glLinkProgram, (unsigned)) X(void, glGetProgramiv, (unsigned, unsigned, int *)) \
    X(void, glUseProgram, (unsigned)) X(int, glGetUniformLocation, (unsigned, const char *)) \
    X(void, glUniform1i, (int, int)) X(void, glUniform4iv, (int, int, const int *)) X(void, glUniform4fv, (int, int, const float *)) X(void, glUniform3fv, (int, int, const float *)) \
    X(void, glGenTextures, (int, unsigned *)) X(void, glActiveTexture, (unsigned)) X(void, glBindTexture, (unsigned, unsigned)) \
    X(void, glTexImage2D, (unsigned, int, int, int, int, int, unsigned, unsigned, const void *)) \
    X(void, glTexSubImage2D, (unsigned, int, int, int, int, int, unsigned, unsigned, const void *)) \
    X(void, glTexParameteri, (unsigned, unsigned, int)) X(void, glTexParameterfv, (unsigned, unsigned, const float *)) \
    X(void, glGenBuffers, (int, unsigned *)) X(void, glBindBuffer, (unsigned, unsigned)) \
    X(void, glBufferData, (unsigned, intptr_t, const void *, unsigned)) \
    X(void, glVertexAttribPointer, (unsigned, int, unsigned, unsigned char, int, const void *)) \
    X(void, glEnableVertexAttribArray, (unsigned)) \
    X(void, glEnable, (unsigned)) X(void, glDisable, (unsigned)) X(void, glDepthFunc, (unsigned)) X(void, glDepthMask, (unsigned char)) \
    X(void, glColorMask, (unsigned char, unsigned char, unsigned char, unsigned char)) X(void, glCullFace, (unsigned)) \
    X(void, glBlendFuncSeparate, (unsigned, unsigned, unsigned, unsigned)) X(void, glBlendEquationSeparate, (unsigned, unsigned)) \
    X(void, glBlendColor, (float, float, float, float)) X(void, glClearDepthf, (float)) X(void, glClear, (unsigned)) \
    X(void, glDrawArrays, (unsigned, int, int)) X(void, glPixelStorei, (unsigned, int)) \
    X(void, glReadPixels, (int, int, int, int, unsigned, unsigned, void *)) \
    X(const unsigned char *, glGetString, (unsigned)) X(unsigned, glGetError, (void))

#define GL_DECL(r, n, a) static r (*n) a;
GL_FUNCS(GL_DECL)

typedef struct {
    u32 caddr, daddr, w, h, cfmt, dfmt;           /* direcciones fisicas; caddr 0 = hueco libre */
    unsigned fbo, color, depth;
    u8 *guest, *shadow;                           /* memoria de color del guest y lo ultimo que se dejo en ella */
    int dirty, synced, clear_depth;
    float depth_value;
} GlTarget;
#define GL_KEY 60
#define GL_VF 21                                  /* floats por vertice */
typedef struct { u32 key[GL_KEY]; unsigned prog; int u_const, u_buf, u_ref, u_light, u_amb, u_noise, u_fog; } GlProg;
#define GL_MAX_VERTS 6144

static struct {
    int state;                                    /* 0 sin probar, 1 en marcha, -1 desactivado */
    void *dpy, *ctx, *surf;
    unsigned (*terminate)(void *);
    GlTarget tg[4];
    int cur, next_slot;
    GlProg prog[64];
    int nprog;
    unsigned tex[3], vbo, lut, tlut;
    u32 tex_gen[3], lut_gen, tlut_gen;
    float v[GL_MAX_VERTS][GL_VF];
    int n;
    u32 linear[1024 * 1024];
    int plain;                                    /* PICA_GL=2: shader minimo, para medir cuanto cuesta el de verdad */
    int exact;                                    /* PICA_GL=3: combinacion con enteros, igual que por software (lenta) */
    double t_vert, t_gpu, t_tile;                 /* desglose acumulado, en ms */
    u32 lists;
} gl;
static double gl_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec * 1000.0 + (double)t.tv_nsec / 1e6; }

static void gl_stop(void) { if (gl.dpy && gl.terminate) gl.terminate(gl.dpy); }

static int gl_start(void) {
    if (gl.state) return gl.state > 0;
    gl.state = -1;
    const char *want = getenv("PICA_GL");
    if (want && want[0] == '0') return 0;
    gl.plain = want && want[0] == '2';
    gl.exact = want && want[0] == '3';
    void *egl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_GLOBAL), *es = dlopen("libGLESv2.so.2", RTLD_NOW | RTLD_GLOBAL);
    if (!egl || !es) { printf("GPU GL: no puedo cargar EGL/GLES; sigo por software\n"); return 0; }
    void *(*getDisplay)(void *) = (void *(*)(void *))dlsym(egl, "eglGetDisplay");
    unsigned (*init)(void *, int *, int *) = (unsigned (*)(void *, int *, int *))dlsym(egl, "eglInitialize");
    unsigned (*bind)(unsigned) = (unsigned (*)(unsigned))dlsym(egl, "eglBindAPI");
    unsigned (*choose)(void *, const int *, void **, int, int *) = (unsigned (*)(void *, const int *, void **, int, int *))dlsym(egl, "eglChooseConfig");
    void *(*context)(void *, void *, void *, const int *) = (void *(*)(void *, void *, void *, const int *))dlsym(egl, "eglCreateContext");
    void *(*pbuffer)(void *, void *, const int *) = (void *(*)(void *, void *, const int *))dlsym(egl, "eglCreatePbufferSurface");
    unsigned (*current)(void *, void *, void *, void *) = (unsigned (*)(void *, void *, void *, void *))dlsym(egl, "eglMakeCurrent");
    gl.terminate = (unsigned (*)(void *))dlsym(egl, "eglTerminate");
    void *cfg = NULL;
    int major, minor, n = 0;
    gl.dpy = getDisplay(NULL);
    if (!gl.dpy || !init(gl.dpy, &major, &minor)) { printf("GPU GL: sin display EGL; sigo por software\n"); return 0; }
    atexit(gl_stop);
    bind(0x30A0);
    int attr[] = { 0x3033, 0x0001, 0x3040, 0x0040, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3038 };
    int ca[] = { 0x3098, 3, 0x30FB, 2, 0x3038 }, pa[] = { 0x3057, 16, 0x3056, 16, 0x3038 };
    if (!choose(gl.dpy, attr, &cfg, 1, &n) || n < 1 || !(gl.ctx = context(gl.dpy, cfg, NULL, ca)) ||
        !(gl.surf = pbuffer(gl.dpy, cfg, pa)) || !current(gl.dpy, gl.surf, gl.surf, gl.ctx)) {
        printf("GPU GL: no hay contexto ES 3.2; sigo por software\n"); return 0;
    }
#define GL_LOAD(r, fn, a) fn = (r (*) a)dlsym(es, #fn); if (!fn) { printf("GPU GL: falta %s; sigo por software\n", #fn); return 0; }
    GL_FUNCS(GL_LOAD)
    printf("GPU GL: %s | %s\n", glGetString(0x1F01), glGetString(0x1F02));
    glGenTextures(3, gl.tex);
    glGenBuffers(1, &gl.vbo);
    glBindBuffer(0x8892, gl.vbo);
    static const int size[7] = { 4, 4, 2, 2, 2, 4, 3 };
    for (int i = 0, at = 0; i < 7; at += size[i++]) {
        glVertexAttribPointer((unsigned)i, size[i], 0x1406, 0, GL_VF * 4, (void *)(intptr_t)(at * 4));
        glEnableVertexAttribArray((unsigned)i);
    }
    glGenTextures(1, &gl.lut);                              /* tablas de iluminacion: 256 x 24 enteros */
    glActiveTexture(0x84C4); glBindTexture(0x0DE1, gl.lut);
    glTexParameteri(0x0DE1, 0x2800, 0x2600); glTexParameteri(0x0DE1, 0x2801, 0x2600);
    glTexImage2D(0x0DE1, 0, 0x8236, 256, 24, 0, 0x8D94, 0x1405, NULL);
    gl.lut_gen = ~0u;
    glGenTextures(1, &gl.tlut);                             /* tablas procedurales y de niebla */
    glActiveTexture(0x84C5); glBindTexture(0x0DE1, gl.tlut);
    glTexParameteri(0x0DE1, 0x2800, 0x2600); glTexParameteri(0x0DE1, 0x2801, 0x2600);
    glTexImage2D(0x0DE1, 0, 0x8236, 256, 6, 0, 0x8D94, 0x1405, NULL);
    gl.tlut_gen = ~0u;
    glPixelStorei(0x0D05, 1); glPixelStorei(0x0CF5, 1);
    gl.cur = -1;
    gl.state = 1;
    return 1;
}
/* otro programa del guest (o la pasada del traductor tras la de referencia): se olvida todo lo que habia en la GPU */
static void gl_reset(void) {
    if (gl.state <= 0) return;
    for (int i = 0; i < 4; i++) {
        GlTarget *t = &gl.tg[i];
        if (!t->caddr) continue;
        glDeleteFramebuffers(1, &t->fbo); glDeleteTextures(1, &t->color);
        if (t->depth) glDeleteRenderbuffers(1, &t->depth);
        free(t->shadow);
        memset(t, 0, sizeof *t);
    }
    gl.cur = -1; gl.n = 0;
    memset(gl.tex_gen, 0, sizeof gl.tex_gen);
    gl.lut_gen = ~0u; gl.tlut_gen = ~0u;
}

/* memoria del guest (mosaicos, fila 0 arriba) <-> imagen lineal de GL (fila 0 abajo) */
static void gl_retile(GlTarget *t, int to_guest) {
    static const u8 mx[8] = { 0, 1, 4, 5, 16, 17, 20, 21 };
    u32 bpp = (u32)gsp_bpp(t->cfmt);
    for (u32 y = 0; y < t->h; y++) {
        u32 ty = t->h - 1 - y, row = (ty & ~7u) * t->w + (mx[ty & 7] << 1);
        u32 *lin = gl.linear + y * t->w;
        for (u32 x = 0; x < t->w; x++) {
            u8 *p = t->guest + (row + (x & ~7u) * 8u + mx[x & 7]) * bpp;
            if (t->cfmt == 0) {                                   /* RGBA8: en memoria va A,B,G,R */
                u32 v;
                if (to_guest) { v = __builtin_bswap32(lin[x]); memcpy(p, &v, 4); }
                else { memcpy(&v, p, 4); lin[x] = __builtin_bswap32(v); }
            } else {
                if (to_guest) gx_encode(t->cfmt, (const u8 *)&lin[x], p);
                else gx_decode(t->cfmt, p, (u8 *)&lin[x]);
            }
        }
    }
}
static void gl_readback(GlTarget *t) {
    if (!t->dirty) return;
    glBindFramebuffer(0x8D40, t->fbo);
    double t0 = gl_ms();
    glReadPixels(0, 0, (int)t->w, (int)t->h, 0x1908, 0x1401, gl.linear);          /* espera a que la GPU termine */
    double t1 = gl_ms();
    gl_retile(t, 1);
    memcpy(t->shadow, t->guest, (size_t)t->w * t->h * (u32)gsp_bpp(t->cfmt));
    t->dirty = 0;
    gl.t_gpu += t1 - t0; gl.t_tile += gl_ms() - t1;
}
/* fin de una lista de ordenes: todo lo dibujado pasa a la memoria del guest */
static void gl_flush_list(void) {
    if (gl.state <= 0) return;
    for (int i = 0; i < 4; i++) if (gl.tg[i].caddr) { gl_readback(&gl.tg[i]); gl.tg[i].synced = 0; }
    gl.cur = -1;
    unsigned e = glGetError();
    if (e) pica_fail("error de OpenGL", e);
    if (++gl.lists == 300) {
        printf("GPU GL tiempos por lista: vertices %.2f ms, espera GPU %.2f ms, copia a memoria %.2f ms%s\n",
               gl.t_vert / 300, gl.t_gpu / 300, gl.t_tile / 300, gl.plain ? " (shader minimo)" : "");
        fflush(stdout);
        gl.lists = 0; gl.t_vert = gl.t_gpu = gl.t_tile = 0;
    }
}
/* MemoryFill: si toca un bufer de profundidad conocido, se borrara en la GPU */
static void gl_fill(u32 start, u32 end, u32 val) {
    if (gl.state <= 0) return;
    for (int i = 0; i < 4; i++) {
        GlTarget *t = &gl.tg[i];
        if (!t->caddr || !t->depth) continue;
        u32 at = t->daddr >= 0x20000000u ? LIN_BASE + (t->daddr - 0x20000000u) : VRAM_BASE + (t->daddr - 0x18000000u);
        if (at >= start && at < end) {
            t->clear_depth = 1;
            t->depth_value = t->dfmt == 0 ? (float)(val & 0xFFFFu) / 65535.0f : (float)(val & 0xFFFFFFu) / 16777215.0f;
        }
    }
}

/* elige (o crea) el FBO del destino actual y deja su contenido al dia */
static GlTarget *gl_target(const Target *t, u32 caddr, u32 daddr, u32 dfmt) {
    int i = 0;
    for (; i < 4; i++) {
        GlTarget *g = &gl.tg[i];
        if (g->caddr == caddr && g->w == t->w && g->h == t->h && g->cfmt == t->cfmt) break;
    }
    if (i == 4) {
        i = gl.next_slot++ & 3;
        GlTarget *g = &gl.tg[i];
        if (g->caddr) {
            gl_readback(g);
            glDeleteFramebuffers(1, &g->fbo); glDeleteTextures(1, &g->color);
            if (g->depth) glDeleteRenderbuffers(1, &g->depth);
            free(g->shadow);
        }
        memset(g, 0, sizeof *g);
        g->caddr = caddr; g->w = t->w; g->h = t->h; g->cfmt = t->cfmt;
        g->shadow = malloc((size_t)t->w * t->h * 4);
        if (!g->shadow) { pica_fail("sin memoria para el destino", caddr); return NULL; }
        glGenFramebuffers(1, &g->fbo); glBindFramebuffer(0x8D40, g->fbo);
        glGenTextures(1, &g->color); glActiveTexture(0x84C3); glBindTexture(0x0DE1, g->color);
        glTexImage2D(0x0DE1, 0, 0x8058, (int)t->w, (int)t->h, 0, 0x1908, 0x1401, NULL);
        glFramebufferTexture2D(0x8D40, 0x8CE0, 0x0DE1, g->color, 0);
        gl.cur = -1;
    }
    GlTarget *g = &gl.tg[i];
    if (gl.cur >= 0 && gl.cur != i) gl_readback(&gl.tg[gl.cur]);
    gl.cur = i;
    glBindFramebuffer(0x8D40, g->fbo);
    if (t->depth && (!g->depth || g->daddr != daddr)) {
        if (!g->depth) glGenRenderbuffers(1, &g->depth);
        glBindRenderbuffer(0x8D41, g->depth);
        glRenderbufferStorage(0x8D41, 0x81A6, (int)t->w, (int)t->h);          /* DEPTH_COMPONENT24 */
        glFramebufferRenderbuffer(0x8D40, 0x8D00, 0x8D41, g->depth);
        g->daddr = daddr; g->dfmt = dfmt;
        u32 first = t->depth[0] | (u32)t->depth[1] << 8 | (dfmt ? (u32)t->depth[2] << 16 : 0);
        g->clear_depth = 1;
        g->depth_value = (float)first / (float)t->dmax;
    }
    if (glCheckFramebufferStatus(0x8D40) != 0x8CD5) { pica_fail("FBO incompleto", caddr); return NULL; }
    if (g->clear_depth) {
        glDisable(0x0C11); glDepthMask(1); glClearDepthf(g->depth_value); glClear(0x0100);
        g->clear_depth = 0;
    }
    if (!g->synced) {
        size_t bytes = (size_t)g->w * g->h * (u32)gsp_bpp(g->cfmt);
        int changed = !g->guest || memcmp(t->color, g->shadow, bytes);
        g->guest = t->color;
        if (changed) {
            gl_retile(g, 0);
            glActiveTexture(0x84C3); glBindTexture(0x0DE1, g->color);
            glTexSubImage2D(0x0DE1, 0, 0, 0, (int)g->w, (int)g->h, 0x1908, 0x1401, gl.linear);
            memcpy(g->shadow, t->color, bytes);
        }
        g->synced = 1;
    }
    return g;
}

/* ---------------- programa de fragmentos: un shader por configuracion de combinacion ---------------- */
static const char *gl_vs =
    "#version 320 es\n"
    "layout(location=0) in vec4 p; layout(location=1) in vec4 c; layout(location=2) in vec2 a0;\n"
    "layout(location=3) in vec2 a1; layout(location=4) in vec2 a2; layout(location=5) in vec4 aq; layout(location=6) in vec3 aw;\n"
    "out vec4 vc; out highp vec2 t0; out highp vec2 t1; out highp vec2 t2; out highp vec4 vq; out highp vec3 vw;\n"
    "void main() { gl_Position = p; vc = c; t0 = a0; t1 = a1; t2 = a2; vq = aq; vw = aw; }\n";

typedef struct { char s[20000]; int n; } GlSrc;
static void gl_add(GlSrc *o, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (o->n < (int)sizeof o->s) o->n += vsnprintf(o->s + o->n, sizeof o->s - (size_t)o->n, fmt, ap);
    va_end(ap);
}
static const char *gl_source(u32 src, int stage, char *tmp) {
    if (src == 0) return "prim";
    if (src == 1) return "lf0";
    if (src == 2) return "lf1";
    if (src >= 3 && src <= 6) { sprintf(tmp, "x%u", src - 3); return tmp; }
    if (src == 13) return "bufv";
    if (src == 14) { sprintf(tmp, "k[%d]", stage); return tmp; }
    return "prev";
}
/* la misma cuenta que pica_light.h; la configuracion va escrita en el shader y los colores y posiciones, en uniformes */
static void gl_light_term(GlSrc *o, const char *to, int sel, int table, int num, int all) {
    u32 input = (pica.r[0x1D1] >> (4 * sel)) & 7, sc = (pica.r[0x1D2] >> (4 * sel)) & 7;
    int use_abs = !((pica.r[0x1D0] >> (4 * sel + 1)) & 1), two = (pica.r[0x149 + 16 * num] >> 1) & 1;
    static const float scale[8] = { 1, 2, 4, 8, 0, 0, 0.25f, 0.5f };
    static const char *in[4] = { "dot(n, hn)", "dot(v, hn)", "dot(n, v)", "dot(l, n)" };
    char x[96];
    if (input < 4) snprintf(x, sizeof x, "%s", in[input]);
    else if (input == 4) {
        u32 a = pica.r[0x146 + 16 * num], b = pica.r[0x147 + 16 * num];
        snprintf(x, sizeof x, "dot(l, vec3(%d.0, %d.0, %d.0) / 2047.0)", (int)(a << 19) >> 19, (int)(a << 3) >> 19, (int)(b << 19) >> 19);
    } else if (input == 5 && ((pica.r[0x1C3] >> 4) & 15) == 8) snprintf(x, sizeof x, "dot(hn - n * dot(n, hn), tg)");
    else snprintf(x, sizeof x, "0.0");
    gl_add(o, "%s = %s", to, all ? "vec3(" : "");
    if (use_abs) gl_add(o, "%.2f * lutu(%d, %s(%s%s))", scale[sc], table, two ? "abs" : "max", x, two ? "" : ", 0.0");
    else gl_add(o, "%.2f * luts(%d, %s)", scale[sc], table, x);
    gl_add(o, "%s;\n", all ? ")" : "");
}
static void gl_lighting(GlSrc *o) {
    u32 c0 = pica.r[0x1C3], c1 = pica.r[0x1C4], cfg = (c0 >> 4) & 15, bump = (c0 >> 28) & 3, sel = (c0 >> 22) & 3, last = pica.r[0x1C2] & 7;
    gl_add(o, "vec3 sn = vec3(0,0,1), st = vec3(1,0,0);\n");
    if ((bump == 1 || bump == 2) && sel < 3) {
        gl_add(o, "vec3 pb = vec3(x%u.rgb) / 127.5 - 1.0;\n", sel);
        if (bump == 1) {
            if (!((c0 >> 30) & 1)) gl_add(o, "pb.z = sqrt(max(0.0, 1.0 - dot(pb.xy, pb.xy)));\n");
            gl_add(o, "sn = pb;\n");
        } else gl_add(o, "st = pb;\n");
    }
    gl_add(o, "vec4 q = normalize(vq);\n"
              "vec3 n = sn + 2.0 * cross(q.xyz, cross(q.xyz, sn) + q.w * sn);\n"
              "vec3 tg = st + 2.0 * cross(q.xyz, cross(q.xyz, st) + q.w * st);\n"
              "vec3 v = dot(vw, vw) > 0.0 ? normalize(vw) : vw;\n"
              "vec4 dif = vec4(0,0,0,1), spc = vec4(0,0,0,1);\n");
    for (u32 i = 0; i <= last; i++) {
        u32 num = (pica.r[0x1D9] >> (4 * i)) & 7, conf = pica.r[0x149 + 16 * num], u = 6 * num;
        gl_add(o, "{ vec3 l = L[%u].xyz%s;\n", u + 4, (conf & 1) ? "" : " + vw");
        gl_add(o, "float len = length(l); if (len > 0.0) l /= len;\n"
                  "vec3 h = v + l; vec3 hn = dot(h, h) > 0.0 ? normalize(h) : h;\n"
                  "float att = 1.0, spot = 1.0, d0 = 1.0, d1 = 1.0; vec3 rf = vec3(1.0);\n");
        if (!((c1 >> (24 + num)) & 1)) gl_add(o, "att = lutu(%u, clamp(L[%u].w * len + L[%u].w, 0.0, 1.0));\n", 16 + num, u + 5, u + 4);
        struct { int on, sel, table; const char *to; } e[7] = {
            { !((c1 >> (8 + num)) & 1) && light_has(cfg, 8), 2, 8 + (int)num, "spot" },
            { !((c1 >> 16) & 1) && light_has(cfg, 0), 0, 0, "d0" },
            { !((c1 >> 20) & 1) && light_has(cfg, 6), 6, 6, "rf" },
            { !((c1 >> 21) & 1) && light_has(cfg, 5), 5, 5, "rf.g" },
            { !((c1 >> 22) & 1) && light_has(cfg, 4), 4, 4, "rf.b" },
            { !((c1 >> 17) & 1) && light_has(cfg, 1), 1, 1, "d1" },
            { i == last && !((c1 >> 19) & 1) && light_has(cfg, 3), 3, 3, "fr" } };
        for (int j = 0; j < 7; j++) {
            if (!e[j].on) continue;
            if (j == 6) gl_add(o, "float fr;\n");
            gl_light_term(o, e[j].to, e[j].sel, e[j].table, (int)num, j == 2);
        }
        if (e[6].on && (c0 & 4)) gl_add(o, "dif.a = fr;\n");
        if (e[6].on && (c0 & 8)) gl_add(o, "spc.a = fr;\n");
        gl_add(o, "float nl = %s(dot(l, n)%s);\n", (conf & 2) ? "abs" : "max", (conf & 2) ? "" : ", 0.0");
        gl_add(o, "float hi = %s;\n", (c0 >> 27) & 1 ? "nl == 0.0 ? 0.0 : 1.0" : "1.0");
        if (conf & 12) gl_add(o, "float gf = dot(h, h); gf = gf == 0.0 ? 0.0 : min(nl / gf, 1.0);\n");
        gl_add(o, "dif.rgb += (L[%u].rgb * nl + L[%u].rgb) * att * spot;\n", u + 2, u + 3);
        gl_add(o, "spc.rgb += (d0 * L[%u].rgb%s + d1 * rf * L[%u].rgb%s) * hi * att * spot; }\n", u, (conf & 4) ? " * gf" : "", u + 1, (conf & 8) ? " * gf" : "");
    }
    gl_add(o, "dif.rgb += ga.rgb;\nlf0 = ivec4(clamp(dif, 0.0, 1.0) * 255.0); lf1 = ivec4(clamp(spc, 0.0, 1.0) * 255.0);\n");
}
/* la misma cuenta que proc_sample (pica_proc.h): configuracion escrita en el shader; ruido y fase en uniformes */
/* alguna etapa activa lee el color (no solo el alfa) de la textura procedural? */
static int gl_proc_rgb(void) {
    for (int n = 0; n < pica.nstage; n++) {
        const u32 *r = &pica.r[tev_base[pica.stage[n]]];
        for (int j = 0; j < 3; j++) {
            u32 cop = (r[1] >> (4 * j)) & 15, aop = (r[1] >> (12 + 4 * j)) & 7;
            if (((r[0] >> (4 * j)) & 15) == 6 && cop != 2 && cop != 3) return 1;
            if (((r[0] >> (16 + 4 * j)) & 15) == 6 && aop >= 2) return 1;
        }
    }
    return 0;
}
static void gl_proc(GlSrc *o) {
    u32 c = pica.r[0xA8], l = pica.r[0xAC], uc = c & 7, vc = (c >> 3) & 7, filter = l & 7;
    u32 width = (l >> 11) & 255, off = pica.r[0xAD] & 255, coord = (pica.r[0x80] >> 8) & 3;
    static const char *cl[5] = { "%s > 1.0 ? 0.0 : %s", "min(%s, 1.0)", "fract(%s)", "mod(trunc(%s), 2.0) == 0.0 ? fract(%s) : 1.0 - fract(%s)", "%s <= 0.5 ? 0.0 : 1.0" };
    static const char *cm[10] = { "u", "u*u", "v", "v*v", "(u+v)*0.5", "(u*u+v*v)*0.5", "min(sqrt(u*u+v*v), 1.0)", "min(u,v)", "max(u,v)", "min(((u+v)*0.5 + sqrt(u*u+v*v))*0.5, 1.0)" };
    gl_add(o, "{ float u = abs(t%u.x), v = abs(t%u.y);\n", coord < 3 ? coord : 0, coord < 3 ? coord : 0);
    for (int k = 0; k < 2; k++) {
        u32 mode = (c >> (16 + 2 * k)) & 3;
        const char *other = k ? "u" : "v", *name = k ? "vs" : "us";
        float amount = (k ? vc : uc) == 3 ? 1.0f : 0.5f;
        if (mode == 1) gl_add(o, "float %s = %.1f * float((int(%s) / 2) %% 2);\n", name, amount, other);
        else if (mode == 2) gl_add(o, "float %s = %.1f * float(((int(%s) + 1) / 2) %% 2);\n", name, amount, other);
        else gl_add(o, "float %s = 0.0;\n", name);
    }
    if ((c >> 15) & 1) gl_add(o, "float nc = ncoef(u, v); u = abs(u + nc * nz.x); v = abs(v + nc * nz.y);\n");
    gl_add(o, "u += us; v += vs;\n");
    for (int k = 0; k < 2; k++) {
        const char *n = k ? "v" : "u";
        u32 m = k ? vc : uc;
        char e[96];
        snprintf(e, sizeof e, cl[m < 5 ? m : 1], n, n, n);
        gl_add(o, "%s = %s;\n", n, e);
    }
    u32 op = (c >> 6) & 15;
    int rgb = gl_proc_rgb() || !((c >> 14) & 1);                 /* sin alfa aparte, el alfa sale del color */
    if (rgb) gl_add(o, "float idx = max(0.0, %u.0 + pval(1, %s) * %d.0);\n", off, op < 10 ? cm[op] : "0.0", (int)width - 1);
    if (!rgb) ;
    else if (filter == 1 || filter == 3 || filter == 5)
        gl_add(o, "int i = int(idx); float fr = idx - float(i);\nivec4 cv = bytes(texelFetch(tl, ivec2(i & 255, 3), 0).r), cd = bytes(texelFetch(tl, ivec2(i & 255, 4), 0).r);\n"
                  "cd -= ivec4(greaterThan(cd, ivec4(127))) * 256;\nx3 = ivec4(clamp(vec4(cv) + fr * vec4(2 * cd), 0.0, 255.0));\n");
    else gl_add(o, "x3 = bytes(texelFetch(tl, ivec2(int(idx + 0.5) & 255, 3), 0).r);\n");
    u32 aop = (c >> 10) & 15;
    if ((c >> 14) & 1) gl_add(o, "x3.a = int(clamp(pval(2, %s), 0.0, 1.0) * 255.0);\n", aop < 10 ? cm[aop] : "0.0");
    gl_add(o, "}\n");
}
static const char *gl_proc_lib =
    "uniform highp usampler2D tl; uniform vec4 nz; uniform vec4 nf; uniform vec3 fogc;\n"
    "ivec4 bytes(uint e) { return ivec4(int(e & 255u), int((e >> 8) & 255u), int((e >> 16) & 255u), int(e >> 24)); }\n"
    "float pval(int t, float x) { x *= 128.0; int i = int(clamp(x, 0.0, 127.0)); uint e = texelFetch(tl, ivec2(i, t), 0).r;\n"
    "  return float(e & 4095u) / 4095.0 + (x - float(i)) * float(bitfieldExtract(int(e), 12, 12)) / 4095.0; }\n"
    "uint n1(uint v) { const uint t[16] = uint[16](0u,4u,10u,8u,4u,9u,7u,12u,5u,15u,13u,14u,11u,15u,2u,11u); return (((v % 9u + 2u) * 3u) & 15u) ^ t[(v / 9u) & 15u]; }\n"
    "float n2(uint x, uint y) { const uint t[16] = uint[16](10u,2u,15u,8u,0u,7u,4u,5u,5u,13u,2u,6u,13u,9u,3u,14u);\n"
    "  uint u = n1(x), v = n1(y); v += (u & 3u) == 1u ? 4u : 0u; v ^= (u & 1u) * 6u; v = (v + 10u + u) & 15u; v ^= t[u]; return -1.0 + float(v) * 2.0 / 15.0; }\n"
    "float ncoef(float u, float v) { float x = 9.0 * nf.x * abs(u + nf.z), y = 9.0 * nf.y * abs(v + nf.w);\n"
    "  uint xi = uint(x), yi = uint(y); float xf = fract(x), yf = fract(y);\n"
    "  float g0 = n2(xi, yi) * (xf + yf), g1 = n2(xi + 1u, yi) * (xf + yf - 1.0), g2 = n2(xi, yi + 1u) * (xf + yf - 1.0), g3 = n2(xi + 1u, yi + 1u) * (xf + yf - 2.0);\n"
    "  float a = pval(0, xf), b = pval(0, yf); return mix(mix(g0, g1, a), mix(g2, g3, a), b); }\n";
/* la misma combinacion en coma flotante de 16 bits: puede diferir en una o dos unidades de la version entera */
static const char *gl_fsrc(u32 src, int stage, char *tmp) {
    if (src == 0) return "pr";
    if (src == 1 || src == 2) { sprintf(tmp, "g%u", src - 1); return tmp; }
    if (src >= 3 && src <= 6) { sprintf(tmp, "y%u", src - 3); return tmp; }
    if (src == 13) return "fb";
    if (src == 14) { sprintf(tmp, "kk%d", stage); return tmp; }
    return "fp";
}
static void gl_tev_fast(GlSrc *o) {
    static const char *rgb_op[16] = { "%s.rgb", "1.0-%s.rgb", "%s.aaa", "1.0-%s.aaa", "%s.rrr", "1.0-%s.rrr", "%s.rgb", "%s.rgb",
                                      "%s.ggg", "1.0-%s.ggg", "%s.rgb", "%s.rgb", "%s.bbb", "1.0-%s.bbb", "%s.rgb", "%s.rgb" };
    static const char *a_op[8] = { "%s.a", "1.0-%s.a", "%s.r", "1.0-%s.r", "%s.g", "1.0-%s.g", "%s.b", "1.0-%s.b" };
    static const char *fn[10] = { "A0", "A0*A1", "A0+A1", "A0+A1-0.50196", "mix(A1,A0,A2)", "A0-A1", "A0", "A0", "A0*A1+A2", "min(A0+A1,1.0)*A2" };
    gl_add(o, "mediump vec4 pr = clamp(vc, 0.0, 1.0), fp = vec4(0.0), fb = vec4(0.0), fx = vec4(ib) / 255.0;\n");
    gl_add(o, "mediump vec4 g0 = vec4(lf0) / 255.0, g1 = vec4(lf1) / 255.0, y3 = vec4(x3) / 255.0;\n");
    for (int u = 0; u < 3; u++)
        if (ptex[u].used) gl_add(o, "mediump vec4 y%d = texture(s%d, t%d);\n", u, u, u == 2 && (pica.r[0x80] & 0x2000) ? 1 : u);
        else gl_add(o, "mediump vec4 y%d = vec4(0.0);\n", u);
    if (!pica.nstage) gl_add(o, "fp = pr;\n");
    u32 upd = pica.r[0xE0];
    for (int n = 0; n < pica.nstage; n++) {
        int i = pica.stage[n];
        const u32 *r = &pica.r[tev_base[i]];
        u32 frgb = r[2] & 15, fa = (r[2] >> 16) & 15;
        u32 need = frgb == 0 ? 1 : (frgb == 4 || frgb == 8 || frgb == 9) ? 3 : 2, aneed = fa == 0 ? 1 : (fa == 4 || fa == 8 || fa == 9) ? 3 : 2;
        char t[8], e[48];
        gl_add(o, "mediump vec4 kk%d = vec4(k[%d]) / 255.0;\n{ mediump vec3 A0, A1, A2, c; mediump float B0, B1, B2, d;\n", i, i);
        for (u32 j = 0; j < 3; j++) {
            if (j < need) { snprintf(e, sizeof e, rgb_op[(r[1] >> (4 * j)) & 15], gl_fsrc((r[0] >> (4 * j)) & 15, i, t)); gl_add(o, "A%u = %s;\n", j, e); }
            if (j < aneed) { snprintf(e, sizeof e, a_op[(r[1] >> (12 + 4 * j)) & 7], gl_fsrc((r[0] >> (16 + 4 * j)) & 15, i, t)); gl_add(o, "B%u = %s;\n", j, e); }
        }
        gl_add(o, "c = %s;\n", frgb < 10 ? fn[frgb] : "A0");
        {
            const char *f = fa < 10 ? fn[fa] : "A0";
            char af[64];
            int m = 0;
            for (; *f && m < 62; f++) af[m++] = *f == 'A' ? 'B' : *f;
            af[m] = 0;
            gl_add(o, "d = %s;\n", af);
        }
        if (frgb == 6 || frgb == 7) {
            gl_add(o, "c = vec3(4.0 * dot(A0 - 0.5, A1 - 0.5));\n");
            if (frgb == 7) gl_add(o, "d = c.r;\n");
        }
        u32 sc = r[4] & 3, sa = (r[4] >> 16) & 3;
        gl_add(o, "fp = clamp(vec4(clamp(c, 0.0, 1.0) * %u.0, clamp(d, 0.0, 1.0) * %u.0), 0.0, 1.0); }\nfb = fx;\n", 1u << (sc < 3 ? sc : 0), 1u << (sa < 3 ? sa : 0));
        if (i < 4 && ((upd >> (8 + i)) & 1)) gl_add(o, "fx.rgb = fp.rgb;\n");
        if (i < 4 && ((upd >> (12 + i)) & 1)) gl_add(o, "fx.a = fp.a;\n");
    }
    u32 at = pica.r[0x104];
    if (at & 1) {
        static const char *cmp[8] = { "false", "true", "pa == ref", "pa != ref", "pa < ref", "pa <= ref", "pa > ref", "pa >= ref" };
        gl_add(o, "int pa = int(fp.a * 255.0 + 0.5);\nif (!(%s)) discard;\n", cmp[(at >> 4) & 7]);
    }
    if ((pica.r[0xE0] & 7) == 5)
        gl_add(o, "{ float x = (%s) * 128.0, fi = clamp(floor(x), 0.0, 127.0); uint e = texelFetch(tl, ivec2(int(fi), 5), 0).r;\n"
                  "float f = clamp(float((e >> 13) & 2047u) / 2047.0 + (x - fi) * float(bitfieldExtract(int(e), 0, 13)) / 2047.0, 0.0, 1.0);\n"
                  "fp.rgb = mix(fogc / 255.0, fp.rgb, f); }\n", ((pica.r[0xE0] >> 16) & 1) ? "1.0 - gl_FragCoord.z" : "gl_FragCoord.z");
    gl_add(o, "frag = fp;\n}\n");
}
static void gl_fragment(GlSrc *o) {
    if (gl.plain) {
        gl_add(o, "#version 320 es\nprecision mediump float;\nin vec4 vc; in highp vec2 t0; uniform sampler2D s0;\nout vec4 frag;\nvoid main() { frag = %s; }\n",
               ptex[0].used ? "texture(s0, t0)" : "vc");
        return;
    }
    static const char *rgb_op[16] = { "%s.rgb", "255-%s.rgb", "%s.aaa", "255-%s.aaa", "%s.rrr", "255-%s.rrr", "%s.rgb", "%s.rgb",
                                      "%s.ggg", "255-%s.ggg", "%s.rgb", "%s.rgb", "%s.bbb", "255-%s.bbb", "%s.rgb", "%s.rgb" };
    static const char *a_op[8] = { "%s.a", "255-%s.a", "%s.r", "255-%s.r", "%s.g", "255-%s.g", "%s.b", "255-%s.b" };
    static const char *fn[10] = { "a0", "a0*a1/255", "a0+a1", "a0+a1-128", "(a0*a2+a1*(255-a2))/255", "a0-a1", "a0", "a0", "(a0*a1+255*a2)/255", "min(a0+a1,255)*a2/255" };
    gl_add(o, "#version 320 es\nprecision highp float; precision highp int;\nin vec4 vc; in highp vec2 t0; in highp vec2 t1; in highp vec2 t2;\n"
              "uniform sampler2D s0; uniform sampler2D s1; uniform sampler2D s2; uniform ivec4 k[6]; uniform ivec4 ib; uniform int ref;\n"
              "in highp vec4 vq; in highp vec3 vw; uniform highp usampler2D lut; uniform vec4 L[48]; uniform vec4 ga;\n"
              "out vec4 frag;\nivec4 b8(vec4 v) { return ivec4(clamp(v, 0.0, 1.0) * 255.0 + 0.5); }\n"
              "float lutf(int t, int i, float d) { uint e = texelFetch(lut, ivec2(i & 255, t), 0).r;\n"
              "  float df = float((e >> 12) & 2047u) / 2047.0; return float(e & 4095u) / 4095.0 + ((e & 8388608u) != 0u ? -df : df) * d; }\n"
              "float lutu(int t, float x) { float i = clamp(floor(x * 256.0), 0.0, 255.0); return lutf(t, int(i), x * 256.0 - i); }\n"
              "float luts(int t, float x) { float i = clamp(floor(x * 128.0), -128.0, 127.0); return lutf(t, int(i), x * 128.0 - i); }\n"
              "%s"
              "void main() {\nivec4 x3 = ivec4(0);\nivec4 prim = b8(vc), prev = ivec4(0), bufv = ivec4(0), nxt = ib, lf0 = ivec4(0), lf1 = ivec4(0);\n", gl_proc_lib);
    for (int u = 0; u < 3 && (gl.exact || lit.on); u++)            /* la version rapida solo los usa para el relieve */
        if (ptex[u].used) gl_add(o, "ivec4 x%d = b8(texture(s%d, t%d));\n", u, u, u == 2 && (pica.r[0x80] & 0x2000) ? 1 : u);
        else gl_add(o, "ivec4 x%d = ivec4(0);\n", u);
    if (proc_used) gl_proc(o);
    if (lit.on) gl_lighting(o);
    if (!gl.exact) { gl_tev_fast(o); return; }
    if (!pica.nstage) gl_add(o, "prev = prim;\n");
    u32 upd = pica.r[0xE0];
    for (int n = 0; n < pica.nstage; n++) {
        int i = pica.stage[n];
        const u32 *r = &pica.r[tev_base[i]];
        u32 frgb = r[2] & 15, fa = (r[2] >> 16) & 15;
        char t[8], e[48];
        gl_add(o, "{ ivec3 a0, a1, a2; int b0, b1, b2;\n");
        for (int j = 0; j < 3; j++) {
            snprintf(e, sizeof e, rgb_op[(r[1] >> (4 * j)) & 15], gl_source((r[0] >> (4 * j)) & 15, i, t));
            gl_add(o, "a%d = %s;\n", j, e);
            snprintf(e, sizeof e, a_op[(r[1] >> (12 + 4 * j)) & 7], gl_source((r[0] >> (16 + 4 * j)) & 15, i, t));
            gl_add(o, "b%d = %s;\n", j, e);
        }
        gl_add(o, "ivec3 c = clamp(%s, 0, 255);\n", frgb < 10 ? fn[frgb] : "a0");
        {
            const char *f = fa < 10 ? fn[fa] : "a0";
            char af[64];
            int m = 0;
            for (; *f && m < 62; f++) af[m++] = *f == 'a' && f[1] >= '0' && f[1] <= '2' ? 'b' : *f;
            af[m] = 0;
            gl_add(o, "int d = clamp(%s, 0, 255);\n", af);
        }
        if (frgb == 6 || frgb == 7) {
            gl_add(o, "ivec3 q = ((2*a0-255)*(2*a1-255)+128)/256; c = ivec3(clamp(q.r+q.g+q.b, 0, 255));\n");
            if (frgb == 7) gl_add(o, "d = c.r;\n");
        }
        u32 sc = r[4] & 3, sa = (r[4] >> 16) & 3;
        gl_add(o, "prev = clamp(ivec4(c << %u, d << %u), 0, 255); }\n", sc < 3 ? sc : 0, sa < 3 ? sa : 0);
        gl_add(o, "bufv = nxt;\n");
        if (i < 4 && ((upd >> (8 + i)) & 1)) gl_add(o, "nxt.rgb = prev.rgb;\n");
        if (i < 4 && ((upd >> (12 + i)) & 1)) gl_add(o, "nxt.a = prev.a;\n");
    }
    u32 at = pica.r[0x104];
    if (at & 1) {
        static const char *cmp[8] = { "false", "true", "prev.a == ref", "prev.a != ref", "prev.a < ref", "prev.a <= ref", "prev.a > ref", "prev.a >= ref" };
        gl_add(o, "if (!(%s)) discard;\n", cmp[(at >> 4) & 7]);
    }
    if ((pica.r[0xE0] & 7) == 5)                            /* niebla: despues del test alfa, sobre el color */
        gl_add(o, "{ float x = (%s) * 128.0, fi = clamp(floor(x), 0.0, 127.0); uint e = texelFetch(tl, ivec2(int(fi), 5), 0).r;\n"
                  "float f = clamp(float((e >> 13) & 2047u) / 2047.0 + (x - fi) * float(bitfieldExtract(int(e), 0, 13)) / 2047.0, 0.0, 1.0);\n"
                  "prev.rgb = ivec3(f * vec3(prev.rgb) + (1.0 - f) * fogc); }\n", ((pica.r[0xE0] >> 16) & 1) ? "1.0 - gl_FragCoord.z" : "gl_FragCoord.z");
    gl_add(o, "frag = vec4(prev) / 255.0;\n}\n");
}
static unsigned gl_shader(unsigned type, const char *src) {
    unsigned s = glCreateShader(type);
    int ok = 0;
    glShaderSource(s, 1, &src, NULL);
    glCompileShader(s);
    glGetShaderiv(s, 0x8B81, &ok);
    if (!ok) { char log[512]; glGetShaderInfoLog(s, sizeof log, NULL, log); printf("GPU GL: %s\n", log); pica_fail("el shader generado no compila", type); }
    return s;
}
static GlProg *gl_program(void) {
    u32 key[GL_KEY] = { 0 };
    int k = 0;
    for (int i = 0; i < 6; i++) { const u32 *r = &pica.r[tev_base[i]]; key[k++] = r[0]; key[k++] = r[1]; key[k++] = r[2]; key[k++] = r[4]; }
    key[24] = pica.r[0xE0] & 0xFF00; key[25] = pica.r[0x104] & 0x71;
    key[26] = (u32)(ptex[0].used | ptex[1].used << 1 | ptex[2].used << 2) | (pica.r[0x80] & 0x2000);
    if (lit.on) {
        k = 27;
        key[k++] = 1; key[k++] = lit.c0; key[k++] = lit.c1; key[k++] = pica.r[0x1C2] & 7; key[k++] = pica.r[0x1D9];
        key[k++] = pica.r[0x1D0]; key[k++] = pica.r[0x1D1]; key[k++] = pica.r[0x1D2];
        for (int i = 0; i < 8; i++) {                             /* por luz: tipo y direccion del foco */
            const u32 *r = &pica.r[0x140 + 16 * i];
            key[k++] = r[9]; key[k++] = (r[6] & 0x1FFF1FFFu) ^ ((r[7] & 0x1FFF) << 3);
        }
    }
    k = 52;
    if (proc_used) { key[k++] = pica.r[0xA8] | 0x80000000u; key[k++] = pica.r[0xAC]; key[k++] = (pica.r[0xAD] & 255) | (pica.r[0x80] & 0x300); }
    else k += 3;
    if ((pica.r[0xE0] & 7) == 5) key[k++] = 1 | (pica.r[0xE0] & 0x10000);
    for (int i = 0; i < gl.nprog; i++) if (!memcmp(gl.prog[i].key, key, sizeof key)) return &gl.prog[i];
    if (gl.nprog == 64) { for (int i = 0; i < 64; i++) glDeleteProgram(gl.prog[i].prog); gl.nprog = 0; }
    static GlSrc src;
    src.n = 0;
    gl_fragment(&src);
    GlProg *p = &gl.prog[gl.nprog];
    memcpy(p->key, key, sizeof key);
    unsigned v = gl_shader(0x8B31, gl_vs), f = gl_shader(0x8B30, src.s);
    p->prog = glCreateProgram();
    glAttachShader(p->prog, v); glAttachShader(p->prog, f);
    glLinkProgram(p->prog);
    glDeleteShader(v); glDeleteShader(f);
    int ok = 0;
    glGetProgramiv(p->prog, 0x8B82, &ok);
    if (!ok) { pica_fail("el programa generado no enlaza", 0); return NULL; }
    glUseProgram(p->prog);
    static const char *samp[3] = { "s0", "s1", "s2" };
    for (int u = 0; u < 3; u++) glUniform1i(glGetUniformLocation(p->prog, samp[u]), u);
    p->u_const = glGetUniformLocation(p->prog, "k");
    p->u_buf = glGetUniformLocation(p->prog, "ib");
    p->u_ref = glGetUniformLocation(p->prog, "ref");
    p->u_light = glGetUniformLocation(p->prog, "L");
    p->u_amb = glGetUniformLocation(p->prog, "ga");
    glUniform1i(glGetUniformLocation(p->prog, "lut"), 4);
    glUniform1i(glGetUniformLocation(p->prog, "tl"), 5);
    p->u_noise = glGetUniformLocation(p->prog, "nf");
    p->u_fog = glGetUniformLocation(p->prog, "fogc");
    gl.nprog++;
    return p;
}

/* ---------------- un dibujo ---------------- */
static void gl_send(void) {
    if (!gl.n) return;
    glBufferData(0x8892, (intptr_t)gl.n * GL_VF * 4, gl.v, 0x88E0);
    glDrawArrays(0x0004, 0, gl.n);
    gl.n = 0;
}
static void gl_vertex(const PVtx *v) {
    float *o = gl.v[gl.n++], w = v->v[V_W];
    float scale = f24(pica.r[0x4D]), offs = f24(pica.r[0x4E]);
    o[0] = v->v[V_X]; o[1] = v->v[V_Y];
    o[2] = 2.0f * (v->v[V_Z] * scale + offs * w) - w;               /* para que la profundidad de GL sea la de la PICA */
    o[3] = w;
    memcpy(o + 4, v->v + V_R, 16);
    memcpy(o + 8, v->v + V_U0, 8); memcpy(o + 10, v->v + V_U1, 8); memcpy(o + 12, v->v + V_U2, 8);
    memcpy(o + 14, v->v + V_QUAT, 16); memcpy(o + 18, v->v + V_VIEW, 12);
}
static void gl_triangle(const Target *t, const PVtx *a, const PVtx *b, const PVtx *c) {
    (void)t;
    pica.tris++;
    if (gl.n + 3 > GL_MAX_VERTS) gl_send();
    gl_vertex(a); gl_vertex(b); gl_vertex(c);
    for (int i = gl.n - 2; lit.on && i < gl.n; i++) {          /* cuaterniones por el camino corto, como en software */
        float *q0 = gl.v[gl.n - 3] + 14, *q = gl.v[i] + 14;
        if (q0[0] * q[0] + q0[1] * q[1] + q0[2] * q[2] + q0[3] * q[3] < 0) for (int k = 0; k < 4; k++) q[k] = -q[k];
    }
}
static const u16 gl_factor[16] = { 0, 1, 0x300, 0x301, 0x306, 0x307, 0x302, 0x303, 0x304, 0x305, 0x8001, 0x8002, 0x8003, 0x8004, 0x308, 1 };
static const u16 gl_equation[8] = { 0x8006, 0x800A, 0x800B, 0x8007, 0x8008, 0x8006, 0x8006, 0x8006 };
static const u16 gl_func[8] = { 0x200, 0x207, 0x202, 0x205, 0x201, 0x203, 0x204, 0x206 };
static const u16 gl_wrap[4] = { 0x812F, 0x812D, 0x2901, 0x8370 };

static void gl_enable(unsigned cap, int on) { if (on) glEnable(cap); else glDisable(cap); }
/* prepara el estado de GL para el dibujo en curso; devuelve 0 si no se puede */
static int gl_begin(const Target *t) {
    if (!(pica.r[0x6D] & 1)) { pica_fail("bufer W sin implementar en GL (PICA_GL=0 lo dibuja por software)", pica.r[0x6D]); return 0; }
    if (t->smode == 1 || t->smode == 2) { pica_fail("tijera invertida sin implementar en GL (PICA_GL=0)", (u32)t->smode); return 0; }
    GlTarget *g = gl_target(t, pica.r[0x11D] << 3, pica.r[0x11C] << 3, pica.r[0x116] & 3);
    if (!g) return 0;
    for (int u = 0; u < 3; u++) {
        if (!ptex[u].used) continue;
        const Tex *x = &ptex[u];
        glActiveTexture(0x84C0 + (unsigned)u);
        glBindTexture(0x0DE1, gl.tex[u]);
        if (gl.tex_gen[u] != x->gen) {                                   /* GL quiere primero la fila v = 0 */
            for (u32 y = 0; y < x->h; y++) memcpy(gl.linear + y * x->w, x->px + (size_t)(x->h - 1 - y) * x->w * 4, (size_t)x->w * 4);
            glTexImage2D(0x0DE1, 0, 0x8058, (int)x->w, (int)x->h, 0, 0x1908, 0x1401, gl.linear);
            gl.tex_gen[u] = x->gen;
        }
        glTexParameteri(0x0DE1, 0x2800, x->mag_linear ? 0x2601 : 0x2600);
        glTexParameteri(0x0DE1, 0x2801, x->min_linear ? 0x2601 : 0x2600);
        glTexParameteri(0x0DE1, 0x2802, gl_wrap[x->wrap_s & 3]);
        glTexParameteri(0x0DE1, 0x2803, gl_wrap[x->wrap_t & 3]);
        float border[4];
        for (int k = 0; k < 4; k++) border[k] = (float)((x->border >> (8 * k)) & 255) / 255.0f;
        glTexParameterfv(0x0DE1, 0x1004, border);
    }
    GlProg *p = gl_program();
    if (!p) return 0;
    glUseProgram(p->prog);
    int cst[6][4], buf[4];
    for (int i = 0; i < 6; i++) for (int k = 0; k < 4; k++) cst[i][k] = (int)((pica.r[tev_base[i] + 3] >> (8 * k)) & 255);
    for (int k = 0; k < 4; k++) buf[k] = (int)((pica.r[0xFD] >> (8 * k)) & 255);
    glUniform4iv(p->u_const, 6, &cst[0][0]);
    glUniform4iv(p->u_buf, 1, buf);
    glUniform1i(p->u_ref, (int)((pica.r[0x104] >> 8) & 255));
    if (proc_used || (pica.r[0xE0] & 7) == 5) {
        float nf[4] = { f16v(pica.r[0xAB]), f16v(pica.r[0xAB] >> 16), f16v(pica.r[0xA9] >> 16), f16v(pica.r[0xAA] >> 16) };
        float nz[4] = { (float)(s16)pica.r[0xA9] / 4095.0f, (float)(s16)pica.r[0xAA] / 4095.0f, 0, 0 };
        float fc[4] = { (float)(pica.r[0xE1] & 255), (float)((pica.r[0xE1] >> 8) & 255), (float)((pica.r[0xE1] >> 16) & 255), 0 };
        glUniform4fv(p->u_noise, 1, nf);
        glUniform4fv(glGetUniformLocation(p->prog, "nz"), 1, nz);
        glUniform3fv(p->u_fog, 1, fc);
        if (gl.tlut_gen != pica.tlut_gen) {
            glActiveTexture(0x84C5); glBindTexture(0x0DE1, gl.tlut);
            glTexSubImage2D(0x0DE1, 0, 0, 0, 256, 6, 0x8D94, 0x1405, pica.tlut);
            gl.tlut_gen = pica.tlut_gen;
        }
    }
    if (lit.on) {
        float L[48][4], ga[4] = { 0, 0, 0, 0 };
        memset(L, 0, sizeof L);
        for (int i = 0; i < 8; i++) {
            const u32 *r = &pica.r[0x140 + 16 * i];
            for (int c = 0; c < 4; c++) light_color(r[c], L[6 * i + c]);
            L[6 * i + 4][0] = f16v(r[4]); L[6 * i + 4][1] = f16v(r[4] >> 16); L[6 * i + 4][2] = f16v(r[5]);
            L[6 * i + 4][3] = f20v(r[10]); L[6 * i + 5][3] = f20v(r[11]);
        }
        light_color(pica.r[0x1C0], ga);
        glUniform4fv(p->u_light, 48, &L[0][0]);
        glUniform4fv(p->u_amb, 1, ga);
        if (gl.lut_gen != pica.lut_gen) {
            glActiveTexture(0x84C4); glBindTexture(0x0DE1, gl.lut);
            glTexSubImage2D(0x0DE1, 0, 0, 0, 256, 24, 0x8D94, 0x1405, pica.lut);
            gl.lut_gen = pica.lut_gen;
        }
    }

    float hw = f24(pica.r[0x41]), hh = f24(pica.r[0x43]);
    glViewport((int)(pica.r[0x68] & 0x3FF), (int)((pica.r[0x68] >> 16) & 0x3FF), (int)(2 * hw + 0.5f), (int)(2 * hh + 0.5f));
    gl_enable(0x0C11, t->smode == 3);
    if (t->smode == 3) glScissor(t->sx0, t->sy0, t->sx1 >= t->sx0 ? t->sx1 - t->sx0 + 1 : 0, t->sy1 >= t->sy0 ? t->sy1 - t->sy0 + 1 : 0);
    u32 cull = pica.r[0x40] & 3;
    gl_enable(0x0B44, cull != 0);
    if (cull) glCullFace(cull == 1 ? 0x0404 : 0x0405);                  /* el frente es el antihorario */
    u32 dm = pica.r[0x107];
    int dtest = t->depth && (dm & 1);
    gl_enable(0x0B71, dtest);
    if (dtest) { glDepthFunc(gl_func[(dm >> 4) & 7]); glDepthMask((dm & 0x1000) && (pica.r[0x115] & 2)); }
    u32 mask = pica.r[0x113] ? (dm >> 8) & 15 : 0;
    glColorMask(mask & 1, (mask >> 1) & 1, (mask >> 2) & 1, (mask >> 3) & 1);
    int blend = (pica.r[0x100] >> 8) & 1;
    gl_enable(0x0BE2, blend);
    if (blend) {
        u32 f = pica.r[0x101], c = pica.r[0x103];
        glBlendEquationSeparate(gl_equation[f & 7], gl_equation[(f >> 8) & 7]);
        glBlendFuncSeparate(gl_factor[(f >> 16) & 15], gl_factor[(f >> 20) & 15], gl_factor[(f >> 24) & 15], gl_factor[(f >> 28) & 15]);
        glBlendColor((c & 255) / 255.0f, ((c >> 8) & 255) / 255.0f, ((c >> 16) & 255) / 255.0f, (c >> 24) / 255.0f);
    }
    if (mask) g->dirty = 1;
    return 1;
}
