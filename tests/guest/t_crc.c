typedef unsigned int u32;
typedef unsigned char u8;
volatile u32 out[8];
static u8 buf[256];
int main(void) {
    for (u32 i = 0; i < 256; i++) buf[i] = (u8)(i * 7 + 3);
    u32 crc = 0xFFFFFFFFu;
    for (u32 i = 0; i < 256; i++) {
        crc ^= buf[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    out[0] = ~crc;
    u32 a = 1, b = 0;                                   /* adler32 */
    for (u32 i = 0; i < 256; i++) { a = (a + buf[i]) % 65521u; b = (b + a) % 65521u; }
    out[1] = (b << 16) | a;
    return 0;
}
