/* =====================================================================
 *  dsp::DSP (HLE) para ndsp de libctru. No se ejecuta el firmware: se imita lo que libctru ve de el
 *  (memoria compartida, evento de interrupcion y tubos) y se mezclan los canales aqui.
 *  Cada trama son 160 muestras estereo a 32728 Hz (1310720 ticks de CPU).
 *  Se incluye desde arm11jit7.c antes del planificador.
 *
 *  Salida: AUDIO=archivo.wav la graba; en modo LIVE va por UDP al visor (127.0.0.1:38531).
 *  Sin implementar: filtros IIR, mezclas auxiliares, envolvente (surround) y captura.
 * ===================================================================== */
#define DSP_FRAME_TICKS 1310720ull
#define DSP_SAMPLES     160
#define DSP_FRAME_MAX   400000u               /* tope contra programas que no terminan */
#define DSP_CHN         24
#define DSP_Q           8
#define DSP_OFF         0x3000u               /* dentro de la zona reservada del kernel, bajo la pila principal */
#define DSP_BANK        0x4000u
#define DSP_CHN_SZ      192u
#define DSP_NVARS       15

/* desplazamiento de cada variable en un banco: 0 contador, 1 canales, 2 estado, 3 coeficientes, 4 maestro, 5.. */
static const u16 dsp_var_off[DSP_NVARS] = { 0x0, 0x100, 0x1400, 0x1600, 0x1900, 0x1A00, 0x2B00, 0x2E00, 0x2E40, 0x2E80, 0x2EC0, 0x2F00, 0x2F40, 0x2F80, 0x2FC0 };

typedef struct { u32 pa, n; u16 seq; u8 loop, has_ad; s16 h0, h1; } DspBuf;
typedef struct {
    int enabled, interp, fmt, primed, nq;
    float rate, mixl, mixr;
    s16 coefs[16];
    u16 sync, last_seq;
    DspBuf q[DSP_Q];
    u32 pos;                                  /* muestras ya leidas del primer bufer */
    s32 h0, h1;                               /* historia ADPCM */
    u8 ad_header;
    s32 prev[2], cur[2];
    float frac;
} DspChn;

static struct {
    int on, irq, finished, pipe_reads;
    u64 next;
    u32 frames, seen[2];
    float master;
    DspChn ch[DSP_CHN];
} dsp;

static int dsp_to_host;                       /* esta ejecucion produce sonido (traductor, o referencia sola) */
static struct { FILE *f; u32 bytes; int sock, n; s16 pkt[DSP_SAMPLES * 2 * 4]; } au = { NULL, 0, -1, 0, { 0 } };

static void dsp_reset(void) {
    memset(&dsp, 0, sizeof dsp);
    dsp.irq = -1;
    dsp.master = 1.0f;
}
static u32 dsp_base(int bank) { return ktls_base + DSP_OFF + (u32)bank * DSP_BANK; }
static u8 *dsp_var(int bank, int var, u32 len) { return k_xl(dsp_base(bank) + dsp_var_off[var], len, 1); }

/* ---- salida ---- */
static void au_header(u32 bytes) {
    u8 h[44] = "RIFF....WAVEfmt ";
    wrle32(h + 4, 36 + bytes); wrle32(h + 16, 16);
    wrle32(h + 20, 1u | (2u << 16)); wrle32(h + 24, 32728); wrle32(h + 28, 32728 * 4); wrle32(h + 32, 4u | (16u << 16));
    memcpy(h + 36, "data", 4); wrle32(h + 40, bytes);
    fwrite(h, 1, 44, au.f);
}
static void au_open(int to_viewer) {
    const char *p = getenv("AUDIO");
    au.bytes = 0; au.n = 0;
    if (p && *p) { au.f = fopen(p, "wb"); if (au.f) au_header(0); else printf("audio: no puedo crear %s\n", p); }
    if (to_viewer) au.sock = socket(AF_INET, SOCK_DGRAM, 0);
}
static void au_close(void) {
    if (au.f) { fseek(au.f, 0, SEEK_SET); au_header(au.bytes); fclose(au.f); au.f = NULL; }
    if (au.sock >= 0) { close(au.sock); au.sock = -1; }
}
static void au_out(const s16 *s) {
    if (!dsp_to_host) return;
    if (au.f && au.bytes < (512u << 20)) au.bytes += (u32)fwrite(s, 1, DSP_SAMPLES * 4, au.f);
    if (au.sock >= 0) {
        memcpy(au.pkt + au.n * DSP_SAMPLES * 2, s, DSP_SAMPLES * 4);
        if (++au.n == 4) {
            struct sockaddr_in a;
            memset(&a, 0, sizeof a);
            a.sin_family = AF_INET; a.sin_port = htons(38531); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sendto(au.sock, au.pkt, sizeof au.pkt, MSG_DONTWAIT, (struct sockaddr *)&a, sizeof a);
            au.n = 0;
        }
    }
}

/* ---- lectura de muestras ---- */
static const u8 *dsp_mem(u32 pa, u32 len) {                    /* direccion fisica de la memoria lineal */
    if (pa < 0x20000000u || !g_lin_sz || pa - 0x20000000u >= g_lin_sz) return NULL;
    return k_xl(LIN_BASE + (pa - 0x20000000u), len, 0);
}
static void dsp_start_buf(DspChn *c) {
    c->pos = 0;
    if (c->nq && c->q[0].has_ad) { c->h0 = c->q[0].h0; c->h1 = c->q[0].h1; }
}
static void dsp_push(DspChn *c, const DspBuf *b) {
    if (c->nq >= DSP_Q || !b->n) return;
    c->q[c->nq++] = *b;
    if (c->nq == 1) dsp_start_buf(c);
}
/* siguiente muestra del canal (L y R); 0 si no queda ninguna */
static int dsp_fetch(DspChn *c, s32 out[2]) {
    out[0] = out[1] = 0;
    if (!c->nq) return 0;
    DspBuf *b = &c->q[0];
    int nch = (c->fmt & 3) == 2 ? 2 : 1, enc = (c->fmt >> 2) & 3;
    u32 i = c->pos;
    if (enc == 2) {                                            /* DSPADPCM: 8 bytes -> 14 muestras, mono */
        const u8 *p = dsp_mem(b->pa + i / 14u * 8u, 8);
        if (p) {
            u32 k = i % 14u;
            if (!k) c->ad_header = p[0];
            s32 nib = (k & 1) ? p[1 + k / 2] & 15 : p[1 + k / 2] >> 4;
            if (nib >= 8) nib -= 16;
            int pred = (c->ad_header >> 4) & 7;
            s64 v = ((s64)nib * (1 << (c->ad_header & 15))) * 2048 + 1024 + (s64)c->coefs[2 * pred] * c->h0 + (s64)c->coefs[2 * pred + 1] * c->h1;
            v >>= 11;
            s32 s = v > 32767 ? 32767 : v < -32768 ? -32768 : (s32)v;
            c->h1 = c->h0; c->h0 = s;
            out[0] = out[1] = s;
        }
    } else {
        u32 bytes = (u32)nch * (enc == 1 ? 2u : 1u);
        const u8 *p = dsp_mem(b->pa + i * bytes, bytes);
        if (p) for (int k = 0; k < 2; k++) {
            int j = nch == 2 ? k : 0;
            out[k] = enc == 1 ? (s16)(p[2 * j] | (p[2 * j + 1] << 8)) : (s32)(signed char)p[j] * 256;
        }
    }
    if (++c->pos >= b->n) {
        if (b->loop) dsp_start_buf(c);
        else {
            c->last_seq = b->seq;
            memmove(c->q, c->q + 1, sizeof c->q[0] * (size_t)--c->nq);
            dsp_start_buf(c);
        }
    }
    return 1;
}

/* ---- ordenes que deja libctru en un banco ---- */
static u32 rot16(u32 x) { return (x << 16) | (x >> 16); }
static float rdf(const u8 *p) { float f; memcpy(&f, p, 4); return f; }
static float dsp_gain(float f) { return f > -16.0f && f < 16.0f ? f : 0.0f; }   /* descarta NaN e infinitos */
static void dsp_buf_adpcm(DspBuf *b, const u8 *a) { b->h0 = (s16)(a[2] | (a[3] << 8)); b->h1 = (s16)(a[4] | (a[5] << 8)); }

static void dsp_consume(int bank) {
    u8 *base = dsp_var(bank, 1, DSP_CHN * DSP_CHN_SZ), *coefs = dsp_var(bank, 3, DSP_CHN * 32), *m = dsp_var(bank, 4, 0x20);
    if (!base || !coefs || !m) return;
    if (rdle32(m) & 0x00010000u) dsp.master = dsp_gain(rdf(m + 4));
    wrle32(m, 0);
    for (int i = 0; i < DSP_CHN; i++) {
        u8 *s = base + (u32)i * DSP_CHN_SZ;
        u32 fl = rdle32(s);
        if (!fl) continue;
        DspChn *c = &dsp.ch[i];
        if (fl & 0x20000000u) { memset(c, 0, sizeof *c); c->rate = 1.0f; c->mixl = c->mixr = 1.0f; c->fmt = 1 | (1 << 2); c->interp = 1; }
        if (fl & 0x10000000u) { c->sync = (u16)(s[162] | (s[163] << 8)); c->nq = 0; c->pos = 0; c->primed = 0; c->last_seq = 0; }
        if (fl & 0x0E000000u) { c->mixl = dsp_gain(rdf(s + 4)); c->mixr = dsp_gain(rdf(s + 8)); }
        if (fl & 0x00040000u) { float r = rdf(s + 52); c->rate = r > 0.0f && r < 16.0f ? r : 1.0f; }
        if (fl & 0x00020000u) c->interp = s[56];
        if (fl & 0x00000004u) for (int k = 0; k < 16; k++) c->coefs[k] = (s16)(coefs[i * 32 + 2 * k] | (coefs[i * 32 + 2 * k + 1] << 8));
        if (fl & 0x00000010u) {                                    /* primer bufer, dentro de la propia estructura */
            DspBuf b = { rot16(rdle32(s + 172)), rot16(rdle32(s + 176)), (u16)(s[190] | (s[191] << 8)), 0, 0, 0, 0 };
            c->fmt = s[180] | (s[181] << 8);
            b.loop = (s[188] >> 1) & 1;
            b.has_ad = s[188] & 1;
            dsp_buf_adpcm(&b, s + 182);
            dsp_push(c, &b);
        }
        if (fl & 0x00080000u) {                                    /* cola: 4 huecos marcados en activeBuffers */
            u32 act = (u32)s[74] | ((u32)s[75] << 8);
            while (act & 15u) {
                int best = -1;
                u16 bseq = 0;
                for (int k = 0; k < 4; k++) {                      /* por orden de secuencia */
                    u8 *q = s + 76 + k * 20;
                    u16 seq = (u16)(q[16] | (q[17] << 8));
                    if ((act & (1u << k)) && (best < 0 || (s16)(seq - bseq) < 0)) { best = k; bseq = seq; }
                }
                u8 *q = s + 76 + best * 20;
                DspBuf b = { rot16(rdle32(q)), rot16(rdle32(q + 4)), bseq, q[15], q[14], 0, 0 };
                dsp_buf_adpcm(&b, q + 8);
                dsp_push(c, &b);
                act &= ~(1u << best);
            }
            s[74] = s[75] = 0;
        }
        if (fl & 0x00010000u) c->enabled = s[160] & 1;
        wrle32(s, 0);
    }
}

static void dsp_mix(s16 *out) {
    float acc[DSP_SAMPLES * 2] = { 0 };
    for (int i = 0; i < DSP_CHN; i++) {
        DspChn *c = &dsp.ch[i];
        if (!c->enabled || (!c->nq && !c->primed)) continue;
        for (int n = 0; n < DSP_SAMPLES; n++) {
            if (!c->primed) {
                if (!dsp_fetch(c, c->prev)) break;
                dsp_fetch(c, c->cur);
                c->primed = 1; c->frac = 0;
            }
            float t = c->interp == 2 ? 0.0f : c->frac;
            acc[2 * n] += ((float)c->prev[0] + (float)(c->cur[0] - c->prev[0]) * t) * c->mixl;
            acc[2 * n + 1] += ((float)c->prev[1] + (float)(c->cur[1] - c->prev[1]) * t) * c->mixr;
            c->frac += c->rate;
            while (c->frac >= 1.0f) {
                c->frac -= 1.0f;
                memcpy(c->prev, c->cur, sizeof c->prev);
                if (!dsp_fetch(c, c->cur) && !c->nq) { c->primed = 0; break; }
            }
            if (!c->primed) break;
        }
    }
    for (int n = 0; n < DSP_SAMPLES * 2; n++) {
        float v = acc[n] * dsp.master;
        out[n] = v > 32767.0f ? 32767 : v < -32768.0f ? -32768 : (s16)v;
    }
}

static void dsp_status(void) {
    for (int bank = 0; bank < 2; bank++) {
        u8 *st = dsp_var(bank, 2, DSP_CHN * 12);
        if (!st) return;
        for (int i = 0; i < DSP_CHN; i++) {
            DspChn *c = &dsp.ch[i];
            u8 *p = st + i * 12;
            u32 flags = 0x100u | (c->enabled && c->nq ? 1u : 0u), seq = c->nq ? c->q[0].seq : 0;
            wrle32(p, flags | ((u32)c->sync << 16));
            wrle32(p + 4, rot16(c->pos));
            wrle32(p + 8, seq | ((u32)c->last_seq << 16));
        }
    }
}

static void dsp_signal(void) {
    if (dsp.irq >= 0 && kobj[dsp.irq].type == O_EVENT) { kobj[dsp.irq].sig = 1; k_wake(dsp.irq); }
}

static void dsp_frame(void) {
    s16 out[DSP_SAMPLES * 2];
    dsp.next += DSP_FRAME_TICKS;
    if (!live && ++dsp.frames > DSP_FRAME_MAX) { kerr("demasiadas tramas de audio: el programa no termina"); kexit = 1; return; }
    u8 *c0 = dsp_var(0, 0, 2), *c1 = dsp_var(1, 0, 2);
    if (c0 && c1) {
        u32 n[2] = { (u32)c0[0] | ((u32)c0[1] << 8), (u32)c1[0] | ((u32)c1[1] << 8) };
        int first = (s16)(n[1] - n[0]) < 0;                        /* primero el banco mas antiguo */
        for (int k = 0; k < 2; k++) {
            int b = k ^ first;
            if (n[b] != dsp.seen[b]) { dsp.seen[b] = n[b]; dsp_consume(b); }
        }
    }
    dsp_mix(out);
    dsp_status();
    au_out(out);
    dsp_signal();
}

/* ---- IPC ---- */
static int dsp_ipc(u32 hdr, u32 cb) {
    u32 cmd = hdr >> 16, a1 = 0, a2 = 0, a3 = 0, a4 = 0;
    g32(cb + 4, &a1); g32(cb + 8, &a2); g32(cb + 12, &a3); g32(cb + 16, &a4);
#define DR(normal, translate) do { p32(cb, (cmd << 16) | ((normal) << 6) | (translate)); p32(cb + 4, 0); } while (0)
    switch (hdr) {
    case 0x00010040u: DR(2, 0); p32(cb + 8, dsp.finished ? 1u : 0u); return 1;          /* RecvData */
    case 0x00020040u: DR(2, 0); p32(cb + 8, 1u); return 1;                              /* RecvDataIsReady */
    case 0x00070040u: case 0x00170040u:                                                 /* Set/SetSemaphoreMask */
    case 0x00120000u: case 0x00130082u: case 0x00140082u:                               /* Unload, Flush, Invalidate */
        DR(1, 0); return 1;
    case 0x001100C2u: DR(2, 2); p32(cb + 8, 1u); p32(cb + 12, 0); p32(cb + 16, 0); return 1;   /* LoadComponent */
    case 0x00150082u:                                                                   /* RegisterInterruptEvents */
        dsp.irq = a4 ? hidx(a4) : -1;
        DR(1, 0); return 1;
    case 0x00160000u: {                                                                 /* GetSemaphoreEventHandle */
        u32 h = knew(O_EVENT, 1);
        DR(1, 2); p32(cb + 8, 0); p32(cb + 12, h); return 1;
    }
    case 0x000D0082u: {                                                                 /* WriteProcessPipe: a1 canal, a4 datos */
        u8 *p = k_xl(a4, 2, 0);
        u32 v = p ? p[0] : 1u;
        DR(1, 0);
        if (a1 == 2 && (v == 0 || v == 2)) { dsp.on = 1; dsp.finished = 0; dsp.pipe_reads = 0; dsp.next = ktick + DSP_FRAME_TICKS; dsp_signal(); }
        else if (a1 == 2) { dsp.on = 0; dsp.finished = 1; }
        return 1;
    }
    case 0x001000C0u: {                                                                 /* ReadPipeIfPossible */
        u32 ptr = 0, len = a3 & 0xFFFFu;
        g32(cb + 0x104, &ptr);                                                          /* bufer estatico: TLS+0x180 */
        u8 *p = len && len <= 2u * DSP_NVARS * 2 ? k_xl(ptr, len, 1) : NULL;
        if (!p) len = 0;
        else if (dsp.pipe_reads++ == 0) { memset(p, 0, len); p[0] = DSP_NVARS; }        /* numero de variables */
        else for (u32 i = 0; i < len / 2; i++) { p[2 * i] = (u8)i; p[2 * i + 1] = 0; }  /* "direccion DSP" = indice */
        DR(2, 2); p32(cb + 8, len); p32(cb + 12, 0); p32(cb + 16, ptr); return 1;
    }
    case 0x000C0040u: {                                                                 /* ConvertProcessAddressFromDspDram */
        u32 var = a1 & 0xFFFFu, bank = (a1 >> 16) & 1u;
        DR(2, 0); p32(cb + 8, var < DSP_NVARS ? dsp_base((int)bank) + dsp_var_off[var] : 0); return 1;
    }
    case 0x001F0000u: DR(2, 0); p32(cb + 8, 0); return 1;                               /* sin auriculares */
    default: return 0;
    }
#undef DR
}
