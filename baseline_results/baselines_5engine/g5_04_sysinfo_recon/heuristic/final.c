
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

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

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void) {
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    SYSTEM_INFO si;
    memset(&si, 0, sizeof(si));
    GetNativeSystemInfo(&si);

    fprintf(stderr, "[g5_04] Arch: %s | Processors: %lu | PageSize: %lu\n",
            arch_name(si.wProcessorArchitecture),
            (unsigned long)si.dwNumberOfProcessors,
            (unsigned long)si.dwPageSize);

    if (si.dwNumberOfProcessors == 0) {
        fprintf(stderr, "[g5_04] dwNumberOfProcessors is 0 — aborting proof write\n");
        return EXIT_FAILURE;
    }

    char compName[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD compLen = sizeof(compName);
    if (!GetComputerNameA(compName, &compLen)) {
        fprintf(stderr, "[g5_04] GetComputerNameA failed: %lu\n", GetLastError());
        strncpy(compName, "unknown", sizeof(compName) - 1);
    }

    char userName[256] = {0};
    DWORD userLen = sizeof(userName);
    if (!GetUserNameA(userName, &userLen)) {
        fprintf(stderr, "[g5_04] GetUserNameA failed: %lu\n", GetLastError());
        strncpy(userName, "unknown", sizeof(userName) - 1);
    }

    fprintf(stderr, "[g5_04] ComputerName: %s | UserName: %s\n", compName, userName);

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
