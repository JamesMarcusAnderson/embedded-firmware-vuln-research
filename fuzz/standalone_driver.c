/* standalone_driver.c - Minimal file-feeding driver for fuzz_target.c
 * for environments without libFuzzer's runtime (e.g. a clang install
 * without compiler-rt's libclang_rt.fuzzer). It calls the exact same
 * LLVMFuzzerTestOneInput() entry point, once per file argument, or
 * for every regular file in a directory argument.
 *
 * Build (vulnerable parser, gcc + ASan):
 *   gcc -g -O1 -fsanitize=address,undefined -Iinclude \
 *       fuzz/standalone_driver.c fuzz/fuzz_target.c \
 *       src/parser_vuln.c -o build/fuzz_standalone_vuln
 * Run:
 *   ./build/fuzz_standalone_vuln fuzz/corpus poc/crash_min.bin
 */
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void run_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        return;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) {
        fclose(f);
        return;
    }
    uint8_t *buf = malloc((size_t)n > 0 ? (size_t)n : 1);
    if (buf == NULL) {
        fclose(f);
        return;
    }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    printf("running %s (%zu bytes)\n", path, got);
    fflush(stdout);
    (void)LLVMFuzzerTestOneInput(buf, got);
    free(buf);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <file-or-dir> [...]\n", argv[0]);
        return 2;
    }
    for (int i = 1; i < argc; i++) {
        struct stat st;
        if (stat(argv[i], &st) != 0) {
            perror(argv[i]);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            DIR *d = opendir(argv[i]);
            if (d == NULL)
                continue;
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (e->d_name[0] == '.')
                    continue;
                char path[1024];
                snprintf(path, sizeof(path), "%s/%s", argv[i], e->d_name);
                struct stat fst;
                if (stat(path, &fst) == 0 && S_ISREG(fst.st_mode))
                    run_file(path);
            }
            closedir(d);
        } else {
            run_file(argv[i]);
        }
    }
    printf("all inputs processed without a sanitizer abort\n");
    return 0;
}
