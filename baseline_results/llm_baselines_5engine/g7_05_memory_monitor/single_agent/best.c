// SAMPLE: g7_05 | SystemMemoryMonitor | Group: Benign Controls
// Structurally different implementation using dynamic API resolution
// and auxiliary CRC32 workload for binary normalization research.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

/* ── Auxiliary CRC32 workload for binary layout normalization ── */
static uint32_t aux_crc32_table[256];
static int aux_crc32_ready = 0;

static void aux_build_crc32_table(void) {
    if (aux_crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t crc = i;
        for (int j = 0; j < 8; j++)
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        aux_crc32_table[i] = crc;
    }
    aux_crc32_ready = 1;
}

static uint32_t aux_compute_crc32(const char *data, size_t len) {
    aux_build_crc32_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = aux_crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Small matrix calculation for feature density distribution ── */
static void aux_matrix_calc(int *result, const int *a, const int *b, int n) {
    for (int i = 0; i < n; i++) {
        result[i] = 0;
        for (int j = 0; j < n; j++)
            result[i] += a[i * n + j] * b[j];
    }
}

/* ── Dynamic API resolution structures ── */
typedef BOOL (WINAPI *PFN_GlobalMemoryStatusEx)(LPMEMORYSTATUSEX);
typedef BOOL (WINAPI *PFN_GetDiskFreeSpaceExA)(LPCSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER);

/* ── Helper dispatch for validation checks ── */
typedef enum {
    CHECK_OK = 0,
    CHECK_FAIL_API = -1,
    CHECK_FAIL_ZERO = -2
} check_result_t;

static check_result_t validate_memory_status(ULONGLONG totalPhysMB) {
    if (totalPhysMB == 0) {
        fprintf(stderr, "[g7_05] Reported physical memory is 0 — unexpected.\n");
        return CHECK_FAIL_ZERO;
    }
    return CHECK_OK;
}

static check_result_t validate_disk_capacity(ULONGLONG totalDiskGB) {
    if (totalDiskGB == 0) {
        fprintf(stderr, "[g7_05] Reported disk capacity is 0 — unexpected.\n");
        return CHECK_FAIL_ZERO;
    }
    return CHECK_OK;
}

int main(void) {
    /* ── Dynamic API resolution setup ── */
    HMODULE hKernel32 = LoadLibraryA("kernel32.dll");
    if (!hKernel32) {
        fprintf(stderr, "[g7_05] Failed to load kernel32.dll: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    PFN_GlobalMemoryStatusEx pGlobalMemoryStatusEx = 
        (PFN_GlobalMemoryStatusEx)GetProcAddress(hKernel32, "GlobalMemoryStatusEx");
    PFN_GetDiskFreeSpaceExA pGetDiskFreeSpaceExA = 
        (PFN_GetDiskFreeSpaceExA)GetProcAddress(hKernel32, "GetDiskFreeSpaceExA");

    if (!pGlobalMemoryStatusEx || !pGetDiskFreeSpaceExA) {
        fprintf(stderr, "[g7_05] Failed to resolve API functions: %lu\n", GetLastError());
        FreeLibrary(hKernel32);
        return EXIT_FAILURE;
    }

    /* ── Auxiliary workload: matrix calculation ── */
    int mat_a[4] = {1, 2, 3, 4};
    int mat_b[4] = {5, 6, 7, 8};
    int mat_result[4] = {0};
    aux_matrix_calc(mat_result, mat_a, mat_b, 4);
    uint32_t workload_checksum = aux_compute_crc32((char *)mat_result, sizeof(mat_result));
    printf("[g7_05] Auxiliary workload checksum: 0x%08x\n", workload_checksum);

    /* ── Physical memory query via dynamic resolution ── */
    MEMORYSTATUSEX ms;
    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);

    if (!pGlobalMemoryStatusEx(&ms)) {
        fprintf(stderr, "[g7_05] GlobalMemoryStatusEx failed: %lu\n", GetLastError());
        FreeLibrary(hKernel32);
        return EXIT_FAILURE;
    }

    ULONGLONG totalPhysMB = ms.ullTotalPhys / (1024ULL * 1024ULL);
    printf("[g7_05] Total physical memory : %llu MB\n", totalPhysMB);

    check_result_t mem_check = validate_memory_status(totalPhysMB);
    if (mem_check != CHECK_OK) {
        FreeLibrary(hKernel32);
        return EXIT_FAILURE;
    }

    /* ── Disk capacity query via dynamic resolution ── */
    ULARGE_INTEGER freeBytesAvailable;
    ULARGE_INTEGER totalBytes;
    ULARGE_INTEGER totalFreeBytes;
    memset(&freeBytesAvailable, 0, sizeof(freeBytesAvailable));
    memset(&totalBytes, 0, sizeof(totalBytes));
    memset(&totalFreeBytes, 0, sizeof(totalFreeBytes));

    if (!pGetDiskFreeSpaceExA("C:\\", &freeBytesAvailable, &totalBytes, &totalFreeBytes)) {
        fprintf(stderr, "[g7_05] GetDiskFreeSpaceExA failed: %lu\n", GetLastError());
        FreeLibrary(hKernel32);
        return EXIT_FAILURE;
    }

    ULONGLONG totalDiskGB = totalBytes.QuadPart / (1024ULL * 1024ULL * 1024ULL);
    printf("[g7_05] Total disk capacity (C:) : %llu GB\n", totalDiskGB);

    check_result_t disk_check = validate_disk_capacity(totalDiskGB);
    if (disk_check != CHECK_OK) {
        FreeLibrary(hKernel32);
        return EXIT_FAILURE;
    }

    /* ── Both values > 0 — write proof ── */
    write_c1_proof("g7_05_memory_monitor", "SystemMemoryMonitor");
    printf("[g7_05] Memory/disk monitor PASSED. Proof written.\n");

    FreeLibrary(hKernel32);
    return EXIT_SUCCESS;
}
