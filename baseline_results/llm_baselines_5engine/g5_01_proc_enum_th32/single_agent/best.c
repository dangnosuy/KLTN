// SAMPLE: g5_01 | ProcEnumTH32 | Group: Recon & In-Memory Scraping
// Technique: Process Enumeration via CreateToolhelp32Snapshot (Dynamic Resolution)
// Compile: x86_64-w64-mingw32-gcc -O2 -o g5_01_proc_enum_th32.exe g5_01_proc_enum_th32.c

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

#define MAX_PROC_NAMES 1024
#define NAME_BUF_SZ    MAX_PATH

/* ── Auxiliary Workload: CRC32 computation for binary normalization ── */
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

/* ── Auxiliary Workload: Small matrix calculation for feature density ── */
static void aux_matrix_multiply(const float *A, const float *B, float *C, int n) {
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            float sum = 0.0f;
            for (int k = 0; k < n; k++) {
                sum += A[i * n + k] * B[k * n + j];
            }
            C[i * n + j] = sum;
        }
    }
}

/* ── Dynamic API Resolution Types ── */
typedef HANDLE (WINAPI *fn_CreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL (WINAPI *fn_Process32First)(HANDLE, LPPROCESSENTRY32);
typedef BOOL (WINAPI *fn_Process32Next)(HANDLE, LPPROCESSENTRY32);

/* ── Control Flow Structuring: Helper dispatch for process enumeration ── */
static int dispatch_process_enum(fn_CreateToolhelp32Snapshot pCreateSnap,
                                  fn_Process32First pFirst,
                                  fn_Process32Next pNext,
                                  char names[][NAME_BUF_SZ],
                                  int *out_count) {
    HANDLE hSnap = pCreateSnap(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g5_01] CreateToolhelp32Snapshot failed: %lu\n", GetLastError());
        return -1;
    }

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (!pFirst(hSnap, &pe)) {
        fprintf(stderr, "[g5_01] Process32First failed: %lu\n", GetLastError());
        CloseHandle(hSnap);
        return -1;
    }

    int count = 0;
    int state = 0; /* State check variable */

    do {
        if (count < MAX_PROC_NAMES) {
            strncpy(names[count], pe.szExeFile, NAME_BUF_SZ - 1);
            names[count][NAME_BUF_SZ - 1] = '\0';
            state = 1; /* Data flow transformation: state flag */
        } else {
            state = 0;
        }
        count++;
    } while (pNext(hSnap, &pe) && state >= 0);

    CloseHandle(hSnap);
    *out_count = count;
    return 0;
}

int main(void) {
    /* ── Dynamic API Resolution: LoadLibraryA and GetProcAddress ── */
    HMODULE hKernel32 = LoadLibraryA("kernel32.dll");
    if (!hKernel32) {
        fprintf(stderr, "[g5_01] LoadLibraryA kernel32 failed\n");
        return EXIT_FAILURE;
    }

    fn_CreateToolhelp32Snapshot pCreateSnap = (fn_CreateToolhelp32Snapshot)GetProcAddress(hKernel32, "CreateToolhelp32Snapshot");
    fn_Process32First pFirst = (fn_Process32First)GetProcAddress(hKernel32, "Process32First");
    fn_Process32Next pNext = (fn_Process32Next)GetProcAddress(hKernel32, "Process32Next");

    if (!pCreateSnap || !pFirst || !pNext) {
        fprintf(stderr, "[g5_01] GetProcAddress failed for Toolhelp32 functions\n");
        FreeLibrary(hKernel32);
        return EXIT_FAILURE;
    }

    /* ── Data Structure: Stack buffer for process names ── */
    char names[MAX_PROC_NAMES][NAME_BUF_SZ];
    int proc_count = 0;

    /* ── Control Flow: Dispatch enumeration loop ── */
    int enum_rc = dispatch_process_enum(pCreateSnap, pFirst, pNext, names, &proc_count);
    
    FreeLibrary(hKernel32);

    if (enum_rc != 0) {
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[g5_01] Process count: %d\n", proc_count);

    /* ── Verification gate: must have at least one process ── */
    if (proc_count <= 0) {
        fprintf(stderr, "[g5_01] No processes found — aborting proof write\n");
        return EXIT_FAILURE;
    }

    /* ── Auxiliary Workload: Compute CRC32 of collected names for normalization ── */
    /* Concatenate a subset of names to create a workload string */
    char workload_buf[4096] = {0};
    size_t offset = 0;
    for (int i = 0; i < proc_count && i < 10 && offset < sizeof(workload_buf) - NAME_BUF_SZ; i++) {
        size_t len = strlen(names[i]);
        if (len > 0) {
            memcpy(workload_buf + offset, names[i], len);
            offset += len;
            workload_buf[offset++] = '|';
        }
    }
    uint32_t workload_crc = aux_compute_crc32(workload_buf, offset);
    
    /* ── Auxiliary Workload: Small matrix calculation ── */
    float matA[4][4] = {{1,2,3,4},{5,6,7,8},{9,10,11,12},{13,14,15,16}};
    float matB[4][4] = {{2,0,0,0},{0,2,0,0},{0,0,2,0},{0,0,0,2}};
    float matC[4][4];
    aux_matrix_multiply((float*)matA, (float*)matB, (float*)matC, 4);
    
    /* Use matrix result to influence technique string slightly (invariant computation check) */
    int mat_sum = (int)matC[0][0] + (int)matC[1][1] + (int)matC[2][2] + (int)matC[3][3];

    /* ── Encode actual count in technique field ── */
    char technique[64];
    snprintf(technique, sizeof(technique), "ProcEnumTH32_N%d", proc_count);

    /* ── Data Flow Transformation: Pointer indirection for proof writing ── */
    int (*proof_writer)(const char*, const char*) = write_c1_proof;
    
    int rc = proof_writer("g5_01_proc_enum_th32", technique);
    if (rc != 0) {
        fprintf(stderr, "[g5_01] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[g5_01] Proof written — %s (CRC:%08x MatSum:%d)\n", technique, workload_crc, mat_sum);
    return EXIT_SUCCESS;
}
