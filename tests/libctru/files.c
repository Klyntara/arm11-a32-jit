/* Prueba de archivos con libctru: RomFS del .3dsx y SD (stdio/dirent). Solo salida de depuracion.
 * Deja en la SD un contador (arm11test_contador.txt) que sube en cada ejecucion real. */
#include <3ds.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;
static void say(const char *s) { svcOutputDebugString(s, (s32)strlen(s)); }
#define CHECK(c, m) do { if (!(c)) { fails++; char e_[96]; snprintf(e_, sizeof e_, "FALLO %s (errno %d)", m, errno); say(e_); } } while (0)

static int count_dir(const char *path) {
    DIR *d = opendir(path);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
    closedir(d);
    return n;
}

int main(int argc, char **argv) {
    char line[128];
    static u8 big[100000];
    snprintf(line, sizeof line, "argv[0] = %s", argc > 0 ? argv[0] : "(nada)");
    say(line);

    Result rc = romfsInit();
    snprintf(line, sizeof line, "romfsInit = %08lx", (unsigned long)rc);
    say(line);
    CHECK(R_SUCCEEDED(rc), "romfsInit");
    if (R_SUCCEEDED(rc)) {
        FILE *f = fopen("romfs:/saludo.txt", "r");
        CHECK(f, "abrir romfs:/saludo.txt");
        if (f) { CHECK(fgets(line, sizeof line, f) && !strcmp(line, "hola desde el RomFS\n"), "contenido de saludo.txt"); fclose(f); }
        f = fopen("romfs:/sub/datos.bin", "rb");
        CHECK(f, "abrir romfs:/sub/datos.bin");
        if (f) {
            CHECK(fread(big, 1, sizeof big, f) == sizeof big, "leer 100000 bytes");
            u32 bad = 0;
            for (u32 i = 0; i < sizeof big; i++) if (big[i] != (u8)(i * 7 + i / 256)) bad++;
            CHECK(!bad, "datos del RomFS");
            CHECK(!fseek(f, 70001, SEEK_SET) && fgetc(f) == (u8)(70001 * 7 + 70001 / 256), "fseek");
            fclose(f);
        }
        CHECK(count_dir("romfs:/sub") == 1, "listar romfs:/sub");
        romfsExit();
    }

    CHECK(mkdir("sdmc:/arm11test", 0777) == 0, "mkdir");
    FILE *f = fopen("sdmc:/arm11test/a.txt", "w");
    CHECK(f, "crear a.txt");
    if (f) { fprintf(f, "linea %d\n", 1); fclose(f); }
    f = fopen("sdmc:/arm11test/a.txt", "a");
    CHECK(f, "abrir para anadir");
    if (f) { fprintf(f, "linea %d\n", 2); fclose(f); }
    struct stat st;
    CHECK(stat("sdmc:/arm11test/a.txt", &st) == 0 && st.st_size == 16, "tamano tras anadir");
    CHECK(stat("sdmc:/arm11test", &st) == 0 && S_ISDIR(st.st_mode), "stat de directorio");
    f = fopen("sdmc:/arm11test/a.txt", "r");
    CHECK(f && fgets(line, sizeof line, f) && !strcmp(line, "linea 1\n") && fgets(line, sizeof line, f) && !strcmp(line, "linea 2\n"), "releer");
    if (f) fclose(f);
    CHECK(rename("sdmc:/arm11test/a.txt", "sdmc:/arm11test/b.txt") == 0, "rename");
    CHECK(count_dir("sdmc:/arm11test") == 1, "listar");
    CHECK(fopen("sdmc:/arm11test/a.txt", "r") == NULL && errno == ENOENT, "a.txt ya no existe");
    CHECK(remove("sdmc:/arm11test/b.txt") == 0, "borrar archivo");
    CHECK(rmdir("sdmc:/arm11test") == 0, "rmdir");
    CHECK(count_dir("sdmc:/arm11test") == -1, "el directorio ya no existe");

    int n = 0;
    f = fopen("sdmc:/arm11test_contador.txt", "r");
    if (f) { if (fscanf(f, "%d", &n) != 1) n = 0; fclose(f); }
    f = fopen("sdmc:/arm11test_contador.txt", "w");
    CHECK(f, "guardar el contador");
    if (f) { fprintf(f, "%d\n", n + 1); fclose(f); }
    snprintf(line, sizeof line, "ejecucion numero %d", n + 1);
    say(line);

    say(fails ? "FALLO files" : "TEST OK files");
    return fails;
}
