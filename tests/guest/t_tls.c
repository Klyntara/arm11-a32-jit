typedef unsigned int u32;
volatile u32 out[8];
int main(void) {
    u32 tls;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(tls));          /* puntero de hilo, como hace libctru */
    *(volatile u32 *)tls = 0x1234ABCDu;
    out[0] = tls;
    out[1] = *(volatile u32 *)tls;
    return 0;
}
