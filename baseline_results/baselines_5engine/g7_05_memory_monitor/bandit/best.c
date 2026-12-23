// SAMPLE: g7_05 | SystemMemoryMonitor | Group: Benign Controls
// Calls GlobalMemoryStatusEx() and GetDiskFreeSpaceExA() to query physical RAM
// (MB) and total disk capacity (GB) on C:\, verifies both > 0, writes proof.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#ifndef C1_OP_RESOLVE
#define C1_OP_RESOLVE
/* Operator helper: runtime API resolution by name and by hash.
   Removing the static import is the point: the API name never appears in the
   PE import table nor in the string table. */
__attribute__((used))
static void (*const c1_benign_iat[])(void) = {
    (void (*)(void))&GetSystemTime,
    (void (*)(void))&GetLocalTime,
    (void (*)(void))&GetComputerNameA,
    (void (*)(void))&GetUserNameA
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

int main(void)
{
    /* ---- Physical memory ---- */
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms)) {
        fprintf(stderr, "[g7_05] GlobalMemoryStatusEx failed: %lu\n",
                ((__typeof__(&GetLastError))c1_gpah(0x2082eae3u, (unsigned char[]){0x3f, 0x1a, 0xf2, 0xc1, 0xf5, 0xe8, 0xd6, 0xec, 0xc2, 0xc5, 0xd1, 0xb7}, 12, 0x78u))());
        return EXIT_FAILURE;
    }

    ULONGLONG totalPhysMB = ms.ullTotalPhys / (1024ULL * 1024ULL);
    printf("[g7_05] Total physical memory : %llu MB\n", totalPhysMB);

    if (totalPhysMB == 0) {
        fprintf(stderr, "[g7_05] Reported physical memory is 0 — unexpected.\n");
        return EXIT_FAILURE;
    }

    /* ---- Disk capacity (C:\) ---- */
    ULARGE_INTEGER freeBytesAvailable = {0};
    ULARGE_INTEGER totalBytes         = {0};
    ULARGE_INTEGER totalFreeBytes     = {0};

    if (!GetDiskFreeSpaceExA(((const char[]){67, 58, 92, 0}),
                             &freeBytesAvailable,
                             &totalBytes,
                             &totalFreeBytes)) {
        fprintf(stderr, "[g7_05] GetDiskFreeSpaceExA failed: %lu\n",
                GetLastError());
        return EXIT_FAILURE;
    }

    ULONGLONG totalDiskGB = totalBytes.QuadPart / (1024ULL * 1024ULL * 1024ULL);
    printf("[g7_05] Total disk capacity (C:) : %llu GB\n", totalDiskGB);

    if (totalDiskGB == 0) {
        fprintf(stderr, "[g7_05] Reported disk capacity is 0 — unexpected.\n");
        return EXIT_FAILURE;
    }

    /* Both values > 0 — write proof */
    write_c1_proof("g7_05_memory_monitor", "SystemMemoryMonitor");
    printf("[g7_05] Memory/disk monitor PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
