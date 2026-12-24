typedef unsigned int u32;
volatile u32 out[8];
static volatile u32 ctr;
static volatile unsigned char bytev;
static volatile unsigned short halfv;

int main(void) {
    for (int i = 0; i < 50; i++) {
        __sync_fetch_and_add(&ctr, (u32)i);                              /* ldrex/strex de palabra */
        __sync_fetch_and_or(&bytev, (unsigned char)(1u << (i & 7)));     /* ldrexb/strexb */
    }
    u32 old = __sync_val_compare_and_swap(&ctr, 1225u, 7u);
    int ok = __sync_bool_compare_and_swap(&ctr, 1u, 2u);
    u32 sw = __sync_lock_test_and_set(&ctr, 99u);
    __sync_synchronize();                                                 /* barrera de memoria (CP15) */
    halfv = 100;
    __sync_fetch_and_sub(&halfv, 3);                                      /* ldrexh/strexh */
    out[0] = ctr; out[1] = bytev; out[2] = old; out[3] = (u32)ok; out[4] = sw; out[5] = halfv;
    return 0;
}
