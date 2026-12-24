/* =====================================================================
 *  fs:USER (HLE): la tarjeta SD es una carpeta del host (variable SDDIR, por defecto ./sdmc).
 *  Se incluye desde arm11jit7.c (usa k_xl, kobj, knew, kerr). Ordenes IPC segun libctru.
 *
 *  Cuando se comparan las dos ejecuciones (referencia y traductor) las dos tienen que ver el mismo disco:
 *  la referencia escribe en una capa en memoria (fs_overlay) y solo el traductor toca la carpeta real.
 *
 *  El propio .3dsx aparece como sdmc:/3ds/<nombre> (argv[0]) aunque no este dentro de SDDIR: asi lee
 *  libctru el RomFS de un .3dsx.
 * ===================================================================== */
#include <dirent.h>
#include <errno.h>

#define FSR_OK        0u
#define FSR_NOTFOUND  0xC8804478u
#define FSR_EXISTS    0xC82044BEu
#define FSR_NOTEMPTY  0xC92044F0u
#define FSR_INVALID   0xE0E046BEu
#define FSR_WRONGTYPE 0xE0C04702u
#define FSR_NOSPACE   0x086044D2u
#define FSR_DENIED    0xE0C046F8u

#define FS_PATH_MAX   512
#define FS_HMAX       48
#define FS_OV_MAX     256
#define FS_OV_BYTES   (64u << 20)
#define FS_MAX_FILE   (512u << 20)          /* tope de un archivo creado por el guest */
#define FS_DIRENT_SZ  0x228u
#define FS_LIST_MAX   2048

enum { FN_NONE, FN_FILE, FN_DIR };
typedef char FsName[256];

static int fs_overlay;                      /* 1 en la referencia: no tocar el disco */
static char fs_root[FS_PATH_MAX] = "sdmc";
static char fs_self_v[FS_PATH_MAX];         /* ruta virtual del .3dsx */
static char fs_self_h[FS_PATH_MAX];         /* ruta real del .3dsx */

static struct { int used, kind; char path[FS_PATH_MAX]; u8 *data; size_t size; int opaque; } fsov[FS_OV_MAX];   /* kind FN_NONE = borrado */
static size_t fsov_bytes;
static struct { int used, fd, wr; char path[FS_PATH_MAX]; FsName *list; int nlist, pos; } fsh[FS_HMAX];

/* ---- rutas ---- */
static void fs_setup(const char *prog) {
    const char *d = getenv("SDDIR"), *nm = getenv("SELFNAME"), *sl = strrchr(prog, '/');
    snprintf(fs_root, sizeof fs_root, "%s", d && *d ? d : "sdmc");
    snprintf(fs_self_h, sizeof fs_self_h, "%s", prog);
    snprintf(fs_self_v, sizeof fs_self_v, "/3ds/%s", nm && *nm ? nm : sl ? sl + 1 : prog);
}
static void fs_host(const char *p, char *out, size_t n) { snprintf(out, n, "%s%s", fs_root, p); }
static int fs_is_self(const char *p) { return !strcmp(p, fs_self_v); }
/* ndspInit exige el firmware del DSP en la SD; como no se ejecuta, si falta se da uno de mentira (ceros) */
static int fs_is_dspfirm(const char *p) {
    struct stat st;
    char h[FS_PATH_MAX * 2];
    if (strcmp(p, "/3ds/dspfirm.cdc")) return 0;
    snprintf(h, sizeof h, "%s%s", fs_root, p);
    return stat(h, &st) != 0;
}

/* normaliza a "/a/b" (la raiz es ""): resuelve . y .. sin salir nunca de la raiz */
static int fs_norm(const char *in, char *out) {
    size_t n = 0;
    out[0] = 0;
    while (*in) {
        while (*in == '/') in++;
        const char *e = in;
        while (*e && *e != '/') e++;
        size_t len = (size_t)(e - in);
        if (len == 2 && in[0] == '.' && in[1] == '.') { while (n && out[n - 1] != '/') n--; if (n) n--; }
        else if (len && !(len == 1 && in[0] == '.')) {
            if (len > 255 || n + len + 2 > FS_PATH_MAX) return 0;
            out[n++] = '/';
            memcpy(out + n, in, len);
            n += len;
        }
        out[n] = 0;
        in = e;
    }
    return 1;
}

/* lee una ruta del guest (tipo: 1 vacia, 3 ASCII, 4 UTF-16) */
static int fs_guest_path(u32 type, u32 size, u32 ptr, char *out) {
    char raw[FS_PATH_MAX * 3];
    size_t n = 0;
    if (type == 1) { out[0] = 0; return 1; }
    if ((type != 3 && type != 4) || !size || size > FS_PATH_MAX * 2) return 0;
    const u8 *p = k_xl(ptr, size, 0);
    if (!p) return 0;
    if (type == 3) {
        while (n < size && n < sizeof raw - 1 && p[n]) { raw[n] = (char)p[n]; n++; }
    } else {
        for (u32 i = 0; i + 1 < size; i += 2) {
            u32 c = (u32)p[i] | ((u32)p[i + 1] << 8);
            if (!c) break;
            if (c >= 0xD800u && c < 0xDC00u && i + 3 < size) {
                u32 d = (u32)p[i + 2] | ((u32)p[i + 3] << 8);
                if (d >= 0xDC00u && d < 0xE000u) { c = 0x10000u + ((c - 0xD800u) << 10) + (d - 0xDC00u); i += 2; }
            }
            if (n + 5 > sizeof raw) return 0;
            if (c < 0x80u) raw[n++] = (char)c;
            else if (c < 0x800u) { raw[n++] = (char)(0xC0u | (c >> 6)); raw[n++] = (char)(0x80u | (c & 63u)); }
            else if (c < 0x10000u) { raw[n++] = (char)(0xE0u | (c >> 12)); raw[n++] = (char)(0x80u | ((c >> 6) & 63u)); raw[n++] = (char)(0x80u | (c & 63u)); }
            else { raw[n++] = (char)(0xF0u | (c >> 18)); raw[n++] = (char)(0x80u | ((c >> 12) & 63u)); raw[n++] = (char)(0x80u | ((c >> 6) & 63u)); raw[n++] = (char)(0x80u | (c & 63u)); }
        }
    }
    raw[n] = 0;
    return fs_norm(raw, out);
}

/* ---- capa en memoria ---- */
static int ov_find(const char *p) {
    for (int i = 0; i < FS_OV_MAX; i++) if (fsov[i].used && !strcmp(fsov[i].path, p)) return i;
    return -1;
}
/* 1 si el disco no se ve en p (un directorio padre borrado o creado en la capa) */
static int ov_hidden(const char *p) {
    for (int i = 0; i < FS_OV_MAX; i++) {
        if (!fsov[i].used || (fsov[i].kind != FN_NONE && !fsov[i].opaque)) continue;
        size_t l = strlen(fsov[i].path);
        if (!strncmp(p, fsov[i].path, l) && p[l] == '/') return 1;
    }
    return 0;
}
static int ov_set(const char *p, int kind) {
    int i = ov_find(p);
    if (i < 0) {
        for (i = 0; i < FS_OV_MAX && fsov[i].used; i++) ;
        if (i == FS_OV_MAX) { kerr("fs: demasiados cambios en la capa de la referencia"); return -1; }
        memset(&fsov[i], 0, sizeof fsov[i]);
        fsov[i].used = 1;
        snprintf(fsov[i].path, sizeof fsov[i].path, "%s", p);
    } else {
        fsov_bytes -= fsov[i].size;
        free(fsov[i].data);
        fsov[i].data = NULL;
        fsov[i].size = 0;
    }
    if (kind == FN_NONE) fsov[i].opaque = 1;       /* se conserva aunque despues se vuelva a crear */
    fsov[i].kind = kind;
    return i;
}
static int ov_resize(int i, size_t n) {
    if (n > FS_OV_BYTES || fsov_bytes - fsov[i].size + n > FS_OV_BYTES) return 0;
    u8 *d = realloc(fsov[i].data, n ? n : 1);
    if (!d) return 0;
    if (n > fsov[i].size) memset(d + fsov[i].size, 0, n - fsov[i].size);
    fsov_bytes = fsov_bytes - fsov[i].size + n;
    fsov[i].data = d;
    fsov[i].size = n;
    return 1;
}

/* ---- operaciones ---- */
static int fs_stat_path(const char *p, u64 *size) {
    struct stat st;
    char h[FS_PATH_MAX * 2];
    if (size) *size = 0;
    if (fs_is_self(p)) {
        if (stat(fs_self_h, &st)) return FN_NONE;
        if (size) *size = (u64)st.st_size;
        return FN_FILE;
    }
    if (!*p) return FN_DIR;
    if (fs_is_dspfirm(p)) { if (size) *size = 256; return FN_FILE; }
    int i = fs_overlay ? ov_find(p) : -1;
    if (i >= 0) { if (size) *size = fsov[i].size; return fsov[i].kind; }
    if (!fs_overlay || !ov_hidden(p)) {
        fs_host(p, h, sizeof h);
        if (!stat(h, &st)) {
            if (S_ISDIR(st.st_mode)) return FN_DIR;
            if (size) *size = (u64)st.st_size;
            return FN_FILE;
        }
    }
    return !strcmp(p, "/3ds") ? FN_DIR : FN_NONE;
}
static int fs_parent_ok(const char *p) {
    char d[FS_PATH_MAX];
    snprintf(d, sizeof d, "%s", p);
    char *s = strrchr(d, '/');
    if (!s) return 0;
    *s = 0;
    return fs_stat_path(d, NULL) == FN_DIR;
}
static void fs_mkroot(const char *p) {                /* crea SDDIR (y /3ds) la primera vez que hace falta */
    mkdir(fs_root, 0755);
    if (!strncmp(p, "/3ds/", 5)) { char h[FS_PATH_MAX * 2]; fs_host("/3ds", h, sizeof h); mkdir(h, 0755); }
}
/* archivo de la capa con el contenido actual, para poder modificarlo */
static int ov_materialize(const char *p) {
    int i = ov_find(p);
    if (i >= 0 && fsov[i].kind == FN_FILE) return i;
    u64 sz;
    if (fs_stat_path(p, &sz) != FN_FILE || sz > FS_OV_BYTES) return -1;
    char h[FS_PATH_MAX * 2];
    fs_host(p, h, sizeof h);
    int fd = open(h, O_RDONLY);
    if (fd < 0) return -1;
    i = ov_set(p, FN_FILE);
    if (i >= 0 && (!ov_resize(i, (size_t)sz) || pread(fd, fsov[i].data, (size_t)sz, 0) != (ssize_t)sz)) i = -1;
    close(fd);
    return i;
}
static u32 fs_create_file(const char *p, u64 size) {
    if (fs_stat_path(p, NULL) != FN_NONE) return FSR_EXISTS;
    if (!fs_parent_ok(p)) return FSR_NOTFOUND;
    if (size > FS_MAX_FILE) return FSR_NOSPACE;
    if (fs_overlay) { int i = ov_set(p, FN_FILE); return i >= 0 && ov_resize(i, (size_t)size) ? FSR_OK : FSR_NOSPACE; }
    char h[FS_PATH_MAX * 2];
    fs_mkroot(p);
    fs_host(p, h, sizeof h);
    int fd = open(h, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return errno == EEXIST ? FSR_EXISTS : FSR_DENIED;
    u32 r = ftruncate(fd, (off_t)size) ? FSR_NOSPACE : FSR_OK;
    close(fd);
    return r;
}
static u32 fs_mkdir(const char *p) {
    if (fs_stat_path(p, NULL) != FN_NONE) {
        char h[FS_PATH_MAX * 2];                        /* /3ds existe aunque aun no este en el disco */
        struct stat st;
        fs_host(p, h, sizeof h);
        if (strcmp(p, "/3ds") || fs_overlay || !stat(h, &st)) return FSR_EXISTS;
    }
    if (!fs_parent_ok(p)) return FSR_NOTFOUND;
    if (fs_overlay) { int i = ov_set(p, FN_DIR); if (i < 0) return FSR_NOSPACE; fsov[i].opaque = 1; return FSR_OK; }
    char h[FS_PATH_MAX * 2];
    fs_mkroot(p);
    fs_host(p, h, sizeof h);
    return mkdir(h, 0755) ? FSR_DENIED : FSR_OK;
}

static int fs_name_cmp(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }
static int fs_list_add(FsName *l, int n, const char *name) {
    for (int i = 0; i < n; i++) if (!strcmp(l[i], name)) return n;
    if (n < FS_LIST_MAX && strlen(name) < sizeof(FsName)) strcpy(l[n++], name);
    return n;
}
/* nombres de un directorio, ordenados (mismo orden en las dos ejecuciones) */
static int fs_list(const char *p, FsName **out) {
    FsName *l = malloc(sizeof(FsName) * FS_LIST_MAX);
    if (!l) return 0;
    int n = 0;
    char h[FS_PATH_MAX * 2], c[FS_PATH_MAX];
    int i = fs_overlay ? ov_find(p) : -1;
    if (!fs_overlay || (!ov_hidden(p) && !(i >= 0 && fsov[i].opaque))) {
        fs_host(p, h, sizeof h);
        DIR *d = opendir(h);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                if ((size_t)snprintf(c, sizeof c, "%s/%s", p, e->d_name) >= sizeof c) continue;
                if (fs_stat_path(c, NULL) != FN_NONE) n = fs_list_add(l, n, e->d_name);
            }
            closedir(d);
        }
    }
    if (fs_overlay) {
        size_t pl = strlen(p);
        for (int k = 0; k < FS_OV_MAX; k++)
            if (fsov[k].used && fsov[k].kind != FN_NONE && !strncmp(fsov[k].path, p, pl) && fsov[k].path[pl] == '/' && !strchr(fsov[k].path + pl + 1, '/'))
                n = fs_list_add(l, n, fsov[k].path + pl + 1);
    }
    qsort(l, (size_t)n, sizeof(FsName), fs_name_cmp);
    *out = l;
    return n;
}

static u32 fs_delete_file(const char *p) {
    if (fs_is_self(p)) return FSR_DENIED;
    if (fs_stat_path(p, NULL) != FN_FILE) return FSR_NOTFOUND;
    if (fs_overlay) return ov_set(p, FN_NONE) < 0 ? FSR_DENIED : FSR_OK;
    char h[FS_PATH_MAX * 2];
    fs_host(p, h, sizeof h);
    return unlink(h) ? FSR_DENIED : FSR_OK;
}
static u32 fs_delete_dir(const char *p, int recursive, int depth) {
    if (!*p || depth > 32) return FSR_DENIED;
    if (fs_stat_path(p, NULL) != FN_DIR) return FSR_NOTFOUND;
    FsName *l = NULL;
    int n = fs_list(p, &l);
    u32 r = FSR_OK;
    if (n && !recursive) r = FSR_NOTEMPTY;
    for (int i = 0; i < n && r == FSR_OK; i++) {
        char c[FS_PATH_MAX];
        if ((size_t)snprintf(c, sizeof c, "%s/%s", p, l[i]) >= sizeof c) { r = FSR_INVALID; break; }
        struct stat st;
        char h[FS_PATH_MAX * 2];
        fs_host(c, h, sizeof h);
        if (!fs_overlay && !lstat(h, &st) && S_ISLNK(st.st_mode)) r = unlink(h) ? FSR_DENIED : FSR_OK;   /* no seguir enlaces */
        else r = fs_stat_path(c, NULL) == FN_DIR ? fs_delete_dir(c, 1, depth + 1) : fs_delete_file(c);
    }
    free(l);
    if (r != FSR_OK) return r;
    if (fs_overlay) return ov_set(p, FN_NONE) < 0 ? FSR_DENIED : FSR_OK;
    char h[FS_PATH_MAX * 2];
    fs_host(p, h, sizeof h);
    return rmdir(h) ? FSR_DENIED : FSR_OK;
}
static u32 fs_rename(const char *a, const char *b, int kind, int depth) {
    if (!*a || !*b || depth > 32 || fs_is_self(a) || fs_is_self(b)) return FSR_DENIED;
    if (fs_stat_path(a, NULL) != kind) return FSR_NOTFOUND;
    if (fs_stat_path(b, NULL) != FN_NONE) return FSR_EXISTS;
    if (!fs_parent_ok(b)) return FSR_NOTFOUND;
    size_t al = strlen(a);
    if (kind == FN_DIR && !strncmp(a, b, al) && b[al] == '/') return FSR_INVALID;
    if (!fs_overlay) {
        char ha[FS_PATH_MAX * 2], hb[FS_PATH_MAX * 2];
        fs_host(a, ha, sizeof ha);
        fs_host(b, hb, sizeof hb);
        return rename(ha, hb) ? FSR_DENIED : FSR_OK;
    }
    if (kind == FN_FILE) {
        int i = ov_materialize(a);
        int j = i < 0 ? -1 : ov_set(b, FN_FILE);
        if (j < 0 || !ov_resize(j, fsov[i].size)) return FSR_NOSPACE;
        memcpy(fsov[j].data, fsov[i].data, fsov[i].size);
        ov_set(a, FN_NONE);
        return FSR_OK;
    }
    u32 r = fs_mkdir(b);
    FsName *l = NULL;
    int n = r == FSR_OK ? fs_list(a, &l) : 0;
    for (int i = 0; i < n && r == FSR_OK; i++) {
        char ca[FS_PATH_MAX], cb[FS_PATH_MAX];
        if ((size_t)snprintf(ca, sizeof ca, "%s/%s", a, l[i]) >= sizeof ca || (size_t)snprintf(cb, sizeof cb, "%s/%s", b, l[i]) >= sizeof cb) r = FSR_INVALID;
        else r = fs_rename(ca, cb, fs_stat_path(ca, NULL), depth + 1);
    }
    free(l);
    if (r == FSR_OK) ov_set(a, FN_NONE);
    return r;
}

/* ---- archivos y directorios abiertos ---- */
static void fs_close_slot(int s) {
    if (s < 0 || s >= FS_HMAX || !fsh[s].used) return;
    if (fsh[s].fd >= 0) close(fsh[s].fd);
    free(fsh[s].list);
    memset(&fsh[s], 0, sizeof fsh[s]);
}
static void fs_reset(void) {
    for (int i = 0; i < FS_HMAX; i++) fs_close_slot(i);
    for (int i = 0; i < FS_OV_MAX; i++) free(fsov[i].data);
    memset(fsov, 0, sizeof fsov);
    fsov_bytes = 0;
}
static int fs_new_slot(const char *p) {
    for (int s = 0; s < FS_HMAX; s++)
        if (!fsh[s].used) { fsh[s].used = 1; fsh[s].fd = -1; snprintf(fsh[s].path, sizeof fsh[s].path, "%s", p); return s; }
    kerr("fs: demasiados archivos abiertos");
    return -1;
}
static u32 fs_open(const char *p, u32 flags, int *slot) {
    int kind = fs_stat_path(p, NULL);
    if (kind == FN_DIR) return FSR_WRONGTYPE;
    if ((fs_is_self(p) || fs_is_dspfirm(p)) && (flags & 6u)) return FSR_DENIED;
    if (kind == FN_NONE) {
        if (!(flags & 4u)) return FSR_NOTFOUND;
        u32 r = fs_create_file(p, 0);
        if (r != FSR_OK) return r;
    }
    int s = fs_new_slot(p);
    if (s < 0) return FSR_DENIED;
    fsh[s].wr = (flags & 2u) != 0;
    if (fs_is_self(p)) fsh[s].fd = open(fs_self_h, O_RDONLY);
    else if (fs_is_dspfirm(p)) ;
    else if (!(fs_overlay && ov_find(p) >= 0)) {
        char h[FS_PATH_MAX * 2];
        fs_host(p, h, sizeof h);
        fsh[s].fd = open(h, fsh[s].wr && !fs_overlay ? O_RDWR : O_RDONLY);
        if (fsh[s].fd < 0) { fs_close_slot(s); return FSR_DENIED; }
    }
    *slot = s;
    return FSR_OK;
}
static u32 fs_read(int s, u64 off, u8 *dst, u32 n, u32 *got) {
    int i = fs_overlay && !fs_is_self(fsh[s].path) ? ov_find(fsh[s].path) : -1;
    *got = 0;
    if (i >= 0) {
        if (off < fsov[i].size) {
            size_t left = fsov[i].size - (size_t)off;
            *got = left < n ? (u32)left : n;
            memcpy(dst, fsov[i].data + off, *got);
        }
        return FSR_OK;
    }
    if (fs_is_dspfirm(fsh[s].path)) {
        if (off < 256) { *got = 256 - (u32)off < n ? 256 - (u32)off : n; memset(dst, 0, *got); }
        return FSR_OK;
    }
    if (fsh[s].fd < 0) return FSR_NOTFOUND;
    if (off > FS_MAX_FILE) return FSR_OK;
    while (*got < n) {
        ssize_t r = pread(fsh[s].fd, dst + *got, n - *got, (off_t)(off + *got));
        if (r < 0) return FSR_DENIED;
        if (!r) break;
        *got += (u32)r;
    }
    return FSR_OK;
}
static u32 fs_write(int s, u64 off, const u8 *src, u32 n, u32 *got) {
    *got = 0;
    if (!fsh[s].wr) return FSR_DENIED;
    if (off > FS_MAX_FILE || off + n > FS_MAX_FILE) return FSR_NOSPACE;
    if (fs_overlay) {
        int i = ov_materialize(fsh[s].path);
        if (i < 0 || (off + n > fsov[i].size && !ov_resize(i, (size_t)(off + n)))) return FSR_NOSPACE;
        memcpy(fsov[i].data + off, src, n);
    } else if (pwrite(fsh[s].fd, src, n, (off_t)off) != (ssize_t)n) return FSR_NOSPACE;
    *got = n;
    return FSR_OK;
}
static u32 fs_setsize(int s, u64 size) {
    if (!fsh[s].wr) return FSR_DENIED;
    if (size > FS_MAX_FILE) return FSR_NOSPACE;
    if (fs_overlay) { int i = ov_materialize(fsh[s].path); return i >= 0 && ov_resize(i, (size_t)size) ? FSR_OK : FSR_NOSPACE; }
    return ftruncate(fsh[s].fd, (off_t)size) ? FSR_NOSPACE : FSR_OK;
}
static void fs_dirent(u8 *e, const char *dir, const char *name) {
    char c[FS_PATH_MAX];
    u64 size = 0;
    memset(e, 0, FS_DIRENT_SZ);
    snprintf(c, sizeof c, "%s/%s", dir, name);
    int kind = fs_stat_path(c, &size);
    const u8 *s = (const u8 *)name;
    for (int n = 0; *s && n < 0x105; ) {                       /* UTF-8 -> UTF-16 */
        u32 ch = *s++;
        int extra = ch >= 0xF0u ? 3 : ch >= 0xE0u ? 2 : ch >= 0xC0u ? 1 : 0;
        if (extra) ch &= 0x3Fu >> extra;
        while (extra-- && (*s & 0xC0u) == 0x80u) ch = (ch << 6) | (*s++ & 63u);
        if (ch >= 0x10000u) {
            if (n + 2 > 0x105) break;
            ch -= 0x10000u;
            u32 hi = 0xD800u + (ch >> 10), lo = 0xDC00u + (ch & 0x3FFu);
            e[2 * n] = (u8)hi; e[2 * n + 1] = (u8)(hi >> 8); n++;
            ch = lo;
        }
        e[2 * n] = (u8)ch; e[2 * n + 1] = (u8)(ch >> 8); n++;
    }
    e[0x21A] = 1;                                              /* valid */
    wrle32(e + 0x21C, kind == FN_DIR ? 1u : 0u);
    wrle32(e + 0x220, (u32)size);
    wrle32(e + 0x224, (u32)(size >> 32));
}

/* ---- IPC ---- */
static u32 fs_arg(u32 cb, int i) { u32 v = 0; if (!g32(cb + 4u * (u32)i, &v)) kerr("fs: bufer IPC no accesible"); return v; }
static void fs_reply(u32 cb, u32 hdr, u32 res) { p32(cb, hdr); p32(cb + 4, res); }
static void fs_reply_handle(u32 cb, u32 cmd, u32 res, int service, int slot) {
    u32 h = 0;
    if (res == FSR_OK) {
        h = knew(O_SESSION, service);
        int o = hidx(h);
        if (o < 0) { fs_close_slot(slot); res = FSR_DENIED; }
        else kobj[o].count = (u32)slot + 1u;
    }
    fs_reply(cb, (cmd << 16) | 0x42u, res);
    p32(cb + 8, 0x10u);
    p32(cb + 12, h);
}
/* ruta a partir de los argumentos (tipo, tamano, puntero) situados en esas palabras del bufer */
static int fs_path_arg(u32 cb, int type_i, int size_i, int ptr_i, char *out) {
    return fs_guest_path(fs_arg(cb, type_i), fs_arg(cb, size_i), fs_arg(cb, ptr_i), out);
}

static int fs_user_ipc(u32 hdr, u32 cb) {
    char a[FS_PATH_MAX], b[FS_PATH_MAX];
    int slot = -1;
    u32 cmd = hdr >> 16, r = FSR_OK;
    switch (hdr) {
    case 0x08010002u: case 0x08610042u: case 0x08620040u:                 /* Initialize, SetPriority */
    case 0x080E0080u:                                                     /* CloseArchive */
    case 0x080D0144u:                                                     /* ControlArchive (commit) */
        fs_reply(cb, (cmd << 16) | 0x40u, FSR_OK); return 1;
    case 0x080C00C2u:                                                     /* OpenArchive: solo la SD */
        r = fs_arg(cb, 1) == 9u ? FSR_OK : FSR_NOTFOUND;
        fs_reply(cb, 0x080C00C0u, r); p32(cb + 8, r == FSR_OK ? 1u : 0u); p32(cb + 12, 0); return 1;
    case 0x080201C2u:                                                     /* OpenFile */
        r = fs_path_arg(cb, 4, 5, 9, a) ? fs_open(a, fs_arg(cb, 6), &slot) : FSR_INVALID;
        fs_reply_handle(cb, cmd, r, SV_FILE, slot); return 1;
    case 0x08030204u:                                                     /* OpenFileDirectly */
        if (fs_arg(cb, 2) != 9u) r = FSR_NOTFOUND;
        else r = fs_path_arg(cb, 5, 6, 12, a) ? fs_open(a, fs_arg(cb, 7), &slot) : FSR_INVALID;
        fs_reply_handle(cb, cmd, r, SV_FILE, slot); return 1;
    case 0x08040142u:
        r = fs_path_arg(cb, 4, 5, 7, a) ? fs_delete_file(a) : FSR_INVALID; break;
    case 0x08050244u: case 0x080A0244u:                                   /* RenameFile, RenameDirectory */
        r = fs_path_arg(cb, 4, 5, 11, a) && fs_path_arg(cb, 8, 9, 13, b) ? fs_rename(a, b, cmd == 0x0805u ? FN_FILE : FN_DIR, 0) : FSR_INVALID; break;
    case 0x08060142u: case 0x08070142u:                                   /* DeleteDirectory [Recursively] */
        r = fs_path_arg(cb, 4, 5, 7, a) ? fs_delete_dir(a, cmd == 0x0807u, 0) : FSR_INVALID; break;
    case 0x08080202u:                                                     /* CreateFile */
        r = fs_path_arg(cb, 4, 5, 10, a) ? fs_create_file(a, (u64)fs_arg(cb, 7) | ((u64)fs_arg(cb, 8) << 32)) : FSR_INVALID; break;
    case 0x08090182u:
        r = fs_path_arg(cb, 4, 5, 8, a) ? fs_mkdir(a) : FSR_INVALID; break;
    case 0x080B0102u:                                                     /* OpenDirectory */
        r = fs_path_arg(cb, 3, 4, 6, a) ? FSR_OK : FSR_INVALID;
        if (r == FSR_OK && fs_stat_path(a, NULL) != FN_DIR) r = FSR_NOTFOUND;
        if (r == FSR_OK) {
            slot = fs_new_slot(a);
            if (slot < 0) r = FSR_DENIED;
            else fsh[slot].nlist = fs_list(a, &fsh[slot].list);
        }
        fs_reply_handle(cb, cmd, r, SV_DIR, slot); return 1;
    case 0x08140000u: case 0x08490040u:                                   /* espacio: 2 GB, 1 GB libre */
        fs_reply(cb, (cmd << 16) | 0x140u, FSR_OK);
        p32(cb + 8, 512u); p32(cb + 12, 32768u); p32(cb + 16, 65536u); p32(cb + 20, 32768u); return 1;
    case 0x08170000u: case 0x08180000u:                                   /* IsSdmcDetected / Writable */
        fs_reply(cb, (cmd << 16) | 0x80u, FSR_OK); p32(cb + 8, 1u); return 1;
    default:
        return 0;
    }
    fs_reply(cb, (cmd << 16) | 0x40u, r);
    return 1;
}

static int fs_file_ipc(int s, u32 hdr, u32 cb) {
    u32 cmd = hdr >> 16, r = FSR_OK, got = 0;
    switch (hdr) {
    case 0x080200C2u: case 0x08030102u: {                                 /* Read, Write */
        int rd = cmd == 0x0802u;
        u64 off = (u64)fs_arg(cb, 1) | ((u64)fs_arg(cb, 2) << 32);
        u32 n = fs_arg(cb, 3), ptr = fs_arg(cb, rd ? 5 : 6);
        u8 *p = n ? k_xl(ptr, n, rd) : NULL;
        if (n && !p) { kerr("fs: bufer de lectura/escritura fuera de la memoria guest"); r = FSR_INVALID; }
        else if (n) r = rd ? fs_read(s, off, p, n, &got) : fs_write(s, off, p, n, &got);
        fs_reply(cb, (cmd << 16) | 0x82u, r); p32(cb + 8, got); return 1;
    }
    case 0x08040000u: {                                                   /* GetSize */
        u64 size = 0;
        if (fs_stat_path(fsh[s].path, &size) != FN_FILE) r = FSR_NOTFOUND;
        fs_reply(cb, 0x080400C0u, r); p32(cb + 8, (u32)size); p32(cb + 12, (u32)(size >> 32)); return 1;
    }
    case 0x08050080u:
        r = fs_setsize(s, (u64)fs_arg(cb, 1) | ((u64)fs_arg(cb, 2) << 32));
        fs_reply(cb, 0x08050040u, r); return 1;
    case 0x08060000u: fs_reply(cb, 0x08060080u, r); p32(cb + 8, 0); return 1;   /* GetAttributes */
    case 0x08080000u:                                                     /* Close */
        fs_close_slot(s); fs_reply(cb, 0x08080040u, r); return 1;
    case 0x08090000u: case 0x080A0040u: case 0x08070040u:                 /* Flush, SetPriority, SetAttributes */
        fs_reply(cb, (cmd << 16) | 0x40u, r); return 1;
    default:
        return 0;
    }
}

static int fs_dir_ipc(int s, u32 hdr, u32 cb) {
    switch (hdr) {
    case 0x08010042u: {                                                   /* Read */
        u32 want = fs_arg(cb, 1), ptr = fs_arg(cb, 3), n = 0;
        while (n < want && fsh[s].pos < fsh[s].nlist) {
            u8 *e = k_xl(ptr + n * FS_DIRENT_SZ, FS_DIRENT_SZ, 1);
            if (!e) { kerr("fs: bufer de directorio fuera de la memoria guest"); break; }
            fs_dirent(e, fsh[s].path, fsh[s].list[fsh[s].pos++]);
            n++;
        }
        fs_reply(cb, 0x08010082u, FSR_OK); p32(cb + 8, n); return 1;
    }
    case 0x08020000u: fs_close_slot(s); fs_reply(cb, 0x08020040u, FSR_OK); return 1;
    default:
        return 0;
    }
}
