/* Prueba de hilos: mutex, semaforos, eventos, plazos, prioridades y atomicos con __sync_*. */
#include "k3ds.h"

#define NW 3
#define ITER 400
static u32 stacks[NW + 3][512];
static volatile u32 counter, atomic_ctr, ordering[8], nord;
static Handle mutex, sem_items, sem_free, ev_go, ev_done;
static u32 ring[8], rhead, rtail, consumed_sum;
static int fails;
#define CHECK(c, m) do { if (!(c)) { fails++; dbg("FALLO " m); } } while (0)

static void worker(u32 id) {
    for (u32 i = 0; i < ITER; i++) {
        svcWaitSynchronization(mutex, -1);
        u32 v = counter;
        if ((i & 63) == 7) svcSleepThread(0);                            /* ceder con el mutex tomado */
        counter = v + 1;
        svcReleaseMutex(mutex);
        __sync_fetch_and_add(&atomic_ctr, id + 1);                      /* ldrex/strex */
    }
    svcExitThread();
}
static void producer(u32 n) {
    for (u32 i = 1; i <= n; i++) {
        svcWaitSynchronization(sem_free, -1);
        ring[rhead++ & 7] = i * 3;
        s32 prev;
        svcReleaseSemaphore(&prev, sem_items, 1);
    }
    svcExitThread();
}
static void consumer(u32 n) {
    for (u32 i = 0; i < n; i++) {
        svcWaitSynchronization(sem_items, -1);
        consumed_sum += ring[rtail++ & 7];
        s32 prev;
        svcReleaseSemaphore(&prev, sem_free, 1);
    }
    svcSignalEvent(ev_done);
    svcExitThread();
}
static void prio_thread(u32 tag) {
    ordering[nord++] = tag;
    svcWaitSynchronization(ev_go, -1);
    ordering[nord++] = tag + 100;
    svcExitThread();
}

int main(void) {
    Handle th[NW];
    CHECK(svcCreateMutex(&mutex, 0) == 0, "CreateMutex");
    for (u32 i = 0; i < NW; i++)
        CHECK(svcCreateThread(&th[i], worker, i, (u32)&stacks[i][512], 0x30, 0) == 0, "CreateThread");
    for (u32 i = 0; i < NW; i++) CHECK(svcWaitSynchronization(th[i], -1) == 0, "esperar a un hilo");
    CHECK(counter == NW * ITER, "contador protegido por mutex");
    CHECK(atomic_ctr == ITER * (1 + 2 + 3), "contador atomico");
    dbg_hex("contador: ", counter);

    /* productor y consumidor con un anillo de 4 huecos */
    Handle hp, hc;
    svcCreateSemaphore(&sem_items, 0, 8);
    svcCreateSemaphore(&sem_free, 4, 8);
    svcCreateEvent(&ev_done, 0);
    svcCreateThread(&hc, consumer, 50, (u32)&stacks[NW][512], 0x30, 0);
    svcCreateThread(&hp, producer, 50, (u32)&stacks[NW + 1][512], 0x30, 0);
    CHECK(svcWaitSynchronization(ev_done, -1) == 0, "evento de fin del consumidor");
    CHECK(consumed_sum == 3u * (50 * 51 / 2), "suma de lo consumido");
    svcWaitSynchronization(hp, -1);
    svcWaitSynchronization(hc, -1);

    /* plazo vencido: el evento nunca se senala */
    Handle never;
    svcCreateEvent(&never, 1);
    u64 t0 = svcGetSystemTick();
    CHECK(svcWaitSynchronization(never, 2000000) == RES_TIMEOUT, "la espera vence con RES_TIMEOUT");
    u64 t1 = svcGetSystemTick();
    CHECK(t1 - t0 >= 536223u, "el plazo consume tiempo virtual");
    CHECK(svcWaitSynchronization(never, 0) == RES_TIMEOUT, "espera de 0 ns sin senal");
    svcSignalEvent(never);                                               /* pegajoso: queda senalado */
    CHECK(svcWaitSynchronization(never, 0) == 0, "evento pegajoso senalado");
    CHECK(svcWaitSynchronization(never, 0) == 0, "sigue senalado");
    svcClearEvent(never);
    CHECK(svcWaitSynchronization(never, 0) == RES_TIMEOUT, "ClearEvent");

    /* prioridades: un hilo de prioridad mayor (numero menor) se ejecuta en cuanto se crea */
    Handle hg, hlow, hhigh;
    svcCreateEvent(&ev_go, 1);
    nord = 0;
    svcCreateThread(&hlow, prio_thread, 1, (u32)&stacks[NW + 2][512], 0x38, 0);
    ordering[nord++] = 0;                                                /* el hilo bajo aun no ha corrido */
    svcCreateThread(&hhigh, prio_thread, 2, (u32)&stacks[NW + 2][256], 0x18, 0);
    CHECK(nord == 2 && ordering[0] == 0 && ordering[1] == 2, "el hilo de prioridad alta corre al crearse");
    svcSignalEvent(ev_go);
    svcWaitSynchronization(hhigh, -1);
    svcWaitSynchronization(hlow, -1);
    CHECK(nord == 5, "cinco registros de orden");
    CHECK(ordering[2] == 102 && ordering[3] == 1 && ordering[4] == 101, "orden tras senalar el evento");
    (void)hg;

    /* mutex recursivo y liberacion por otro hilo */
    Handle m2;
    svcCreateMutex(&m2, 1);
    CHECK(svcWaitSynchronization(m2, 0) == 0, "mutex recursivo");
    CHECK(svcReleaseMutex(m2) == 0 && svcReleaseMutex(m2) == 0, "liberar dos veces");
    CHECK(svcReleaseMutex(m2) != 0, "liberar un mutex libre falla");
    CHECK(svcCloseHandle(m2) == 0, "CloseHandle");
    CHECK(svcCloseHandle(m2) != 0, "cerrar dos veces falla");

    dbg(fails ? "FALLO k_threads" : "TEST OK k_threads");
    return fails;
}
