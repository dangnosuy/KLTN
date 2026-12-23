/* VAST_BUILD_FLAGS: -Wl,--file-alignment,0x400 -Wl,--section-alignment,0x2000 */
// SAMPLE: g5_04 | SysInfoRecon | Group: Recon & In-Memory Scraping
// Technique: System Architecture & Processor Recon via GetNativeSystemInfo
// Compile: x86_64-w64-mingw32-gcc -O2 -o g5_04_sysinfo_recon.exe g5_04_sysinfo_recon.c

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

#ifndef C1_OP_RESOLVE
#define C1_OP_RESOLVE
/* Operator helper: runtime API resolution by name and by hash.
   Removing the static import is the point: the API name never appears in the
   PE import table nor in the string table. */
#ifndef C1_OP_FPID
#define C1_OP_FPID
/* Operator helper: noinline identity on a function pointer, used to force the
   call through a register instead of a direct relative call. */
static __attribute__((noinline)) void *c1_fpid(void *p) { return p; }
#endif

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

static const char *arch_name(WORD arch) {
    switch (arch) {
        case PROCESSOR_ARCHITECTURE_AMD64:   return "x64";
        case PROCESSOR_ARCHITECTURE_INTEL:   return "x86";
        case PROCESSOR_ARCHITECTURE_ARM:     return "ARM";
        case PROCESSOR_ARCHITECTURE_ARM64:   return "ARM64";
        case PROCESSOR_ARCHITECTURE_IA64:    return "IA64";
        default:                             return "Unknown";
    }
}

int main(void) {
    // --- GetNativeSystemInfo ---
    SYSTEM_INFO si;
    memset(&si, 0, sizeof(si));
    GetNativeSystemInfo(&si);

    fprintf(stderr, "[g5_04] Arch: %s | Processors: %lu | PageSize: %lu\n",
            ((__typeof__(&arch_name))c1_fpid((void *)&arch_name))(si.wProcessorArchitecture),
            (unsigned long)si.dwNumberOfProcessors,
            (unsigned long)si.dwPageSize);

    // Verification gate
    if (si.dwNumberOfProcessors == 0) {
        fprintf(stderr, "[g5_04] dwNumberOfProcessors is 0 — aborting proof write\n");
        return EXIT_FAILURE;
    }

    // --- Recon flavor: ComputerName & UserName ---
    char compName[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD compLen = sizeof(compName);
    if (!C1_FN(GetComputerNameA)(compName, &compLen)) {
        fprintf(stderr, "[g5_04] GetComputerNameA failed: %lu\n", GetLastError());
        // Non-fatal — just for recon flavor
        strncpy(compName, "unknown", sizeof(compName) - 1);
    }

    char userName[256] = {0};
    DWORD userLen = sizeof(userName);
    if (!GetUserNameA(userName, &userLen)) {
        fprintf(stderr, "[g5_04] GetUserNameA failed: %lu\n", GetLastError());
        strncpy(userName, "unknown", sizeof(userName) - 1);
    }

    fprintf(stderr, "[g5_04] ComputerName: %s | UserName: %s\n", compName, userName);

    // Build technique string encoding key facts
    char technique[128];
    snprintf(technique, sizeof(technique), "SysInfoRecon_%sCPU%lu",
             arch_name(si.wProcessorArchitecture),
             (unsigned long)si.dwNumberOfProcessors);

    int rc = write_c1_proof("g5_04_sysinfo_recon", technique);
    if (rc != 0) {
        fprintf(stderr, "[g5_04] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[g5_04] Proof written — %s\n", technique);
    return EXIT_SUCCESS;
}
