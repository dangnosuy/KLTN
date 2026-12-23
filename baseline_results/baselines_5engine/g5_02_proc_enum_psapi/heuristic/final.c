
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define MAX_PROCESSES 1024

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

    DWORD aProcesses[MAX_PROCESSES];
    DWORD cbNeeded = 0;

    if (!EnumProcesses(aProcesses, sizeof(aProcesses), &cbNeeded)) {
        fprintf(stderr, "[g5_02] EnumProcesses failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    int count = (int)(cbNeeded / sizeof(DWORD));

    fprintf(stderr, "[g5_02] Process count (PSAPI): %d\n", count);

    if (count <= 0) {
        fprintf(stderr, "[g5_02] No processes returned — aborting proof write\n");
        return EXIT_FAILURE;
    }

    char technique[64];
    snprintf(technique, sizeof(technique), "ProcEnumPSAPI_N%d", count);

    int rc = write_c1_proof("g5_02_proc_enum_psapi", technique);
    if (rc != 0) {
        fprintf(stderr, "[g5_02] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[g5_02] Proof written — %s\n", technique);
    return EXIT_SUCCESS;
}
