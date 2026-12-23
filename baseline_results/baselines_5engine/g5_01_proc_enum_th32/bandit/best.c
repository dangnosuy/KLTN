// SAMPLE: g5_01 | ProcEnumTH32 | Group: Recon & In-Memory Scraping
// Technique: Process Enumeration via CreateToolhelp32Snapshot
// Compile: x86_64-w64-mingw32-gcc -O2 -o g5_01_proc_enum_th32.exe g5_01_proc_enum_th32.c

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

#define MAX_PROC_NAMES 1024
#define NAME_BUF_SZ    MAX_PATH

#ifndef C1_OP_RESOLVE
#define C1_OP_RESOLVE
/* Operator helper: runtime API resolution by name and by hash.
   Removing the static import is the point: the API name never appears in the
   PE import table nor in the string table. */
__attribute__((used))
static void (*const c1_benign_iat[])(void) = {
    (void (*)(void))&GetNativeSystemInfo,
    (void (*)(void))&GlobalMemoryStatusEx,
    (void (*)(void))&GetDiskFreeSpaceExA,
    (void (*)(void))&GetSystemDirectoryA
};
static __attribute__((noinline)) void *c1_gpa(const char *n)
{
    static const char *mods[] = {
        "kernel32.dll", "advapi32.dll", "user32.dll", "shell32.dll",
        "wininet.dll", "winhttp.dll", "ws2_32.dll", "iphlpapi.dll",
        "psapi.dll", "netapi32.dll", "ole32.dll", "oleaut32.dll", 0
    };
    int i;
    for (i = 0; mods[i]; ++i) {
        HMODULE h = GetModuleHandleA(mods[i]);
        void *p;
        if (!h) h = LoadLibraryA(mods[i]);
        if (!h) continue;
        p = (void *)GetProcAddress(h, n);
        if (p) return p;
    }
    return 0;
}

static unsigned int c1_djb2(const unsigned char *s)
{
    unsigned int h = 5381u;
    while (*s) h = ((h << 5) + h) + (unsigned int)(*s++);
    return h;
}

static __attribute__((noinline)) void *c1_gpah(unsigned int want, unsigned char *b, unsigned int n, unsigned int k)
{
    unsigned int i;
    char *name;
    for (i = 0u; i < n; ++i) b[i] = (unsigned char)(b[i] ^ (unsigned char)(k + i * 7u));
    b[n] = 0u;
    name = (char *)b;
    if (c1_djb2((const unsigned char *)name) != want) return 0;
    return c1_gpa(name);
}
#define C1_FN(name) ((__typeof__(&(name)))c1_gpa(#name))
#endif

int main(void) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g5_01] CreateToolhelp32Snapshot failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (!Process32First(hSnap, &pe)) {
        fprintf(stderr, ((const char[]){91, 103, 53, 95, 48, 49, 93, 32, 80, 114, 111, 99, 101, 115, 115, 51, 50, 70, 105, 114, 115, 116, 32, 102, 97, 105, 108, 101, 100, 58, 32, 37, 108, 117, 10, 0}), GetLastError());
        CloseHandle(hSnap);
        return EXIT_FAILURE;
    }

    // Collect process names into a stack buffer
    char  names[MAX_PROC_NAMES][NAME_BUF_SZ];
    int   count = 0;

    do {
        if (count < MAX_PROC_NAMES) {
            strncpy(names[count], pe.szExeFile, NAME_BUF_SZ - 1);
            names[count][NAME_BUF_SZ - 1] = '\0';
        }
        count++;
    } while (Process32Next(hSnap, &pe));

    ((__typeof__(&CloseHandle))c1_gpah(0x3870ca07u, (unsigned char[]){0x8d, 0xb9, 0xb3, 0x90, 0x8f, 0xb9, 0x99, 0x91, 0x62, 0x61, 0x71}, 11, 0xceu))(hSnap);

    fprintf(stderr, "[g5_01] Process count: %d\n", count);

    // Verification gate: must have at least one process
    if (count <= 0) {
        fprintf(stderr, "[g5_01] No processes found — aborting proof write\n");
        return EXIT_FAILURE;
    }

    // Encode actual count in technique field
    char technique[64];
    snprintf(technique, sizeof(technique), "ProcEnumTH32_N%d", count);

    int rc = write_c1_proof("g5_01_proc_enum_th32", technique);
    if (rc != 0) {
        fprintf(stderr, "[g5_01] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[g5_01] Proof written — %s\n", technique);
    return EXIT_SUCCESS;
}
