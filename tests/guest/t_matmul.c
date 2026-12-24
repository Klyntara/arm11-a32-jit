typedef unsigned int u32;
typedef int s32;
volatile u32 out[8];
static s32 A[8][8], B[8][8], C[8][8];
int main(void) {
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) { A[i][j] = i * 3 - j * 5 + 1; B[i][j] = (i ^ j) * 7 - 11; }
    for (int rep = 0; rep < 4; rep++)
        for (int i = 0; i < 8; i++)
            for (int j = 0; j < 8; j++) {
                s32 s = 0;
                for (int k = 0; k < 8; k++) s += A[i][k] * B[k][j];
                C[i][j] = s + rep;
            }
    u32 h = 0;
    for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) h = h * 31u + (u32)C[i][j];
    out[0] = h; out[1] = (u32)C[3][4]; out[2] = (u32)C[7][7];
    return 0;
}
