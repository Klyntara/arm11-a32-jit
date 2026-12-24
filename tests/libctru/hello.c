/* Primer homebrew REAL con libctru: sin graficos, solo salida de depuracion. libctru arranca pidiendo servicios
 * (svcConnectToPort "srv:", SendSyncRequest...) que aun no estan implementados: el arnes dira cual falta. */
#include <3ds.h>
#include <string.h>
int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *m = "hola desde libctru";
    svcOutputDebugString(m, (s32)strlen(m));
    return 0;
}
