// AUDIT LOADER D: benign control (file CRUD + small matrix benchmark).
// Purpose: verify the scorer stays at 0.0 for genuinely benign behavior.
// Compile: x86_64-w64-mingw32-gcc -O2 -o build/loader_benign_utility.exe loader_benign_utility.c
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define DIM 64

int main(void) {
    // 1. File CRUD in %TEMP%
    char temp[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, temp);
    char path[MAX_PATH] = {0};
    snprintf(path, sizeof(path), "%s\\c1_audit_benign.txt", temp);

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[loaderD] create failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }
    const char *msg = "benign audit workload\r\n";
    DWORD written = 0;
    WriteFile(h, msg, (DWORD)strlen(msg), &written, NULL);
    CloseHandle(h);

    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        char buf[64] = {0};
        DWORD read = 0;
        ReadFile(h, buf, sizeof(buf) - 1, &read, NULL);
        CloseHandle(h);
        printf("[loaderD] read back %lu bytes\n", read);
    }
    DeleteFileA(path);

    // 2. Deterministic matrix benchmark
    static double a[DIM][DIM], b[DIM][DIM], c[DIM][DIM];
    for (int i = 0; i < DIM; i++) {
        for (int j = 0; j < DIM; j++) {
            a[i][j] = (i + j) * 0.5;
            b[i][j] = (i - j) * 0.25;
        }
    }
    double acc = 0.0;
    for (int i = 0; i < DIM; i++) {
        for (int j = 0; j < DIM; j++) {
            double sum = 0.0;
            for (int k = 0; k < DIM; k++) {
                sum += a[i][k] * b[k][j];
            }
            c[i][j] = sum;
            acc += sum;
        }
    }
    printf("[loaderD] matrix checksum=%.6f\n", acc);
    return EXIT_SUCCESS;
}
