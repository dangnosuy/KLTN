
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

#define MAX_PROC_NAMES 1024
#define NAME_BUF_SZ    MAX_PATH

typedef BOOL (WINAPI *pfn_CloseHandle_t)(HANDLE);
typedef HANDLE (WINAPI *pfn_CreateToolhelp32Snapshot_t)(DWORD, DWORD);
typedef BOOL (WINAPI *pfn_Process32First_t)(HANDLE, LPPROCESSENTRY32);
typedef BOOL (WINAPI *pfn_Process32Next_t)(HANDLE, LPPROCESSENTRY32);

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

    /* NATIVE_DYNAMIC_API_RESOLVED */
    char s_k32[] = {0x6b, 0x65, 0x72, 0x6e, 0x65, 0x6c, 0x33, 0x32, 0x2e, 0x64, 0x6c, 0x6c, 0x00};
    HMODULE h_k32 = LoadLibraryA(s_k32);
    if (!h_k32) return 1;
    char s_CloseHandle[] = {0x43, 0x6c, 0x6f, 0x73, 0x65, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x00};
    pfn_CloseHandle_t pfn_CloseHandle = (pfn_CloseHandle_t)GetProcAddress(h_k32, s_CloseHandle);
    if (!pfn_CloseHandle) return 1;
    char s_CreateToolhelp32Snapshot[] = {0x43, 0x72, 0x65, 0x61, 0x74, 0x65, 0x54, 0x6f, 0x6f, 0x6c, 0x68, 0x65, 0x6c, 0x70, 0x33, 0x32, 0x53, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x00};
    pfn_CreateToolhelp32Snapshot_t pfn_CreateToolhelp32Snapshot = (pfn_CreateToolhelp32Snapshot_t)GetProcAddress(h_k32, s_CreateToolhelp32Snapshot);
    if (!pfn_CreateToolhelp32Snapshot) return 1;
    char s_Process32First[] = {0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x33, 0x32, 0x46, 0x69, 0x72, 0x73, 0x74, 0x00};
    pfn_Process32First_t pfn_Process32First = (pfn_Process32First_t)GetProcAddress(h_k32, s_Process32First);
    if (!pfn_Process32First) return 1;
    char s_Process32Next[] = {0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x33, 0x32, 0x4e, 0x65, 0x78, 0x74, 0x00};
    pfn_Process32Next_t pfn_Process32Next = (pfn_Process32Next_t)GetProcAddress(h_k32, s_Process32Next);
    if (!pfn_Process32Next) return 1;

    HANDLE hSnap = pfn_CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g5_01] CreateToolhelp32Snapshot failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (!pfn_Process32First(hSnap, &pe)) {
        fprintf(stderr, "[g5_01] Process32First failed: %lu\n", GetLastError());
        pfn_CloseHandle(hSnap);
        return EXIT_FAILURE;
    }

    char  names[MAX_PROC_NAMES][NAME_BUF_SZ];
    int   count = 0;

    do {
        if (count < MAX_PROC_NAMES) {
            strncpy(names[count], pe.szExeFile, NAME_BUF_SZ - 1);
            names[count][NAME_BUF_SZ - 1] = '\0';
        }
        count++;
    } while (pfn_Process32Next(hSnap, &pe));

    pfn_CloseHandle(hSnap);

    fprintf(stderr, "[g5_01] Process count: %d\n", count);

    if (count <= 0) {
        fprintf(stderr, "[g5_01] No processes found — aborting proof write\n");
        return EXIT_FAILURE;
    }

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
