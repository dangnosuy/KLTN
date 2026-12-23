
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void)
{
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms)) {
        fprintf(stderr, "[g7_05] GlobalMemoryStatusEx failed: %lu\n",
                GetLastError());
        return EXIT_FAILURE;
    }

    ULONGLONG totalPhysMB = ms.ullTotalPhys / (1024ULL * 1024ULL);
    printf("[g7_05] Total physical memory : %llu MB\n", totalPhysMB);

    if (totalPhysMB == 0) {
        fprintf(stderr, "[g7_05] Reported physical memory is 0 — unexpected.\n");
        return EXIT_FAILURE;
    }

    
    ULARGE_INTEGER freeBytesAvailable = {0};
    ULARGE_INTEGER totalBytes         = {0};
    ULARGE_INTEGER totalFreeBytes     = {0};

    if (!GetDiskFreeSpaceExA("C:\\",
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

    
    write_c1_proof("g7_05_memory_monitor", "SystemMemoryMonitor");
    printf("[g7_05] Memory/disk monitor PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
