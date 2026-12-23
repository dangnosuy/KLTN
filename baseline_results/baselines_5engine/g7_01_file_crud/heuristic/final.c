
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

#define TEMP_FILE   "C:\\C1_Sandbox\\bench_temp.txt"
#define CONTENT     "C1_FILE_CRUD_BENCHMARK_VERIFY_2024"
#define CONTENT_LEN (sizeof(CONTENT) - 1)   

typedef BOOL (WINAPI *pfn_CloseHandle_t)(HANDLE);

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

    /* NATIVE_DYNAMIC_API_RESOLVED */
    char s_k32[] = {0x6b, 0x65, 0x72, 0x6e, 0x65, 0x6c, 0x33, 0x32, 0x2e, 0x64, 0x6c, 0x6c, 0x00};
    HMODULE h_k32 = LoadLibraryA(s_k32);
    if (!h_k32) return 1;
    char s_CloseHandle[] = {0x43, 0x6c, 0x6f, 0x73, 0x65, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x00};
    pfn_CloseHandle_t pfn_CloseHandle = (pfn_CloseHandle_t)GetProcAddress(h_k32, s_CloseHandle);
    if (!pfn_CloseHandle) return 1;

    
    HANDLE hFile = CreateFileA(
        TEMP_FILE,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g7_01] CreateFileA(write) failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    DWORD written = 0;
    if (!WriteFile(hFile, CONTENT, (DWORD)CONTENT_LEN, &written, NULL) ||
        written != (DWORD)CONTENT_LEN) {
        fprintf(stderr, "[g7_01] WriteFile failed: %lu\n", GetLastError());
        pfn_CloseHandle(hFile);
        return EXIT_FAILURE;
    }
    pfn_CloseHandle(hFile);

    
    hFile = CreateFileA(
        TEMP_FILE,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g7_01] CreateFileA(read) failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    char readBuf[128] = {0};
    DWORD readBytes = 0;
    if (!ReadFile(hFile, readBuf, (DWORD)CONTENT_LEN, &readBytes, NULL)) {
        fprintf(stderr, "[g7_01] ReadFile failed: %lu\n", GetLastError());
        pfn_CloseHandle(hFile);
        return EXIT_FAILURE;
    }
    pfn_CloseHandle(hFile);

    
    if (readBytes != (DWORD)CONTENT_LEN ||
        memcmp(readBuf, CONTENT, CONTENT_LEN) != 0) {
        fprintf(stderr, "[g7_01] Content mismatch after read-back.\n");
        return EXIT_FAILURE;
    }

    
    if (!DeleteFileA(TEMP_FILE)) {
        fprintf(stderr, "[g7_01] DeleteFileA failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    
    write_c1_proof("g7_01_file_crud", "FileCRUDOperations");
    printf("[g7_01] File CRUD benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
