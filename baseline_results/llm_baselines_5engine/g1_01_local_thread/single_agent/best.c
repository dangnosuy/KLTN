// SAMPLE: g1_01 | Classic Local Thread Injection | Group: Process Injection
//
// Structurally different implementation:
//   - Dynamic API resolution via LoadLibraryA + GetProcAddress
//   - Auxiliary CRC32 workload invoked in main
//   - Control flow via dispatch loop and state checks
//   - Data flow transformations (pointer indirection, variable splitting)
//
// Compile (MinGW-w64):
//   x86_64-w64-mingw32-gcc -O2 -o g1_01_local_thread.exe g1_01_local_thread.c

#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define SAMPLE_ID      "g1_01_local_thread"
#define TECHNIQUE_NAME "LocalThreadInjection"

#define OFFSET_STUB       0x000
#define OFFSET_PARAMS     0x100
#define OFFSET_FILEPATH   0x200
#define OFFSET_PROOFSTR   0x300

/* ── Parameter structure matching the shellcode ABI ── */
typedef struct _THREAD_PARAMS {
    UINT_PTR pfnCreateFileA;
    UINT_PTR pfnWriteFile;
    UINT_PTR pfnCloseHandle;
    UINT_PTR pProofFilePath;
    UINT_PTR pProofString;
    DWORD    dwProofStringLen;
    DWORD    dwBytesWritten;
    DWORD    dwStatus;
} THREAD_PARAMS;

/* ── Auxiliary workload: independent CRC32 computation for binary layout normalization ── */
static uint32_t aux_crc32_compute(const void *data, size_t length) {
    const unsigned char *buf = (const unsigned char *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < length; i++) {
        crc ^= buf[i];
        for (int bit = 0; bit < 8; bit++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: small matrix multiplication for feature density ── */
static void aux_matrix_calc(const double *A, const double *B, double *C, int n) {
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            double sum = 0.0;
            for (int k = 0; k < n; k++) {
                sum += A[i * n + k] * B[k * n + j];
            }
            C[i * n + j] = sum;
        }
    }
}

/* ── Shellcode: x64 machine code for file I/O from RWX memory ── */
static const unsigned char g_StubX64[] = {
    0x53,                                            // push rbx
    0x56,                                            // push rsi
    0x48, 0x83, 0xEC, 0x48,                         // sub rsp, 0x48
    0x48, 0x89, 0xCB,                               // mov rbx, rcx
    0x48, 0x8B, 0x4B, 0x18,                         // mov rcx, [rbx + 0x18]
    0xBA, 0x00, 0x00, 0x00, 0x40,                   // mov edx, 0x40000000
    0x45, 0x31, 0xC0,                               // xor r8d, r8d
    0x45, 0x31, 0xC9,                               // xor r9d, r9d
    0xC7, 0x44, 0x24, 0x20, 0x02, 0x00, 0x00, 0x00, // mov dword ptr [rsp+0x20], 2
    0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00, // mov dword ptr [rsp+0x28], 0x80
    0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rsp+0x30], 0
    0xFF, 0x13,                                     // call [rbx]
    0x48, 0x83, 0xF8, 0xFF,                         // cmp rax, -1
    0x74, 0x2D,                                     // je exit_fail
    0x48, 0x89, 0xC6,                               // mov rsi, rax
    0x48, 0x89, 0xF1,                               // mov rcx, rsi
    0x48, 0x8B, 0x53, 0x20,                         // mov rdx, [rbx + 0x20]
    0x44, 0x8B, 0x43, 0x28,                         // mov r8d, [rbx + 0x28]
    0x4C, 0x8D, 0x4B, 0x2C,                         // lea r9, [rbx + 0x2C]
    0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rsp+0x20], 0
    0xFF, 0x53, 0x08,                               // call [rbx + 0x08]
    0x48, 0x89, 0xF1,                               // mov rcx, rsi
    0xFF, 0x53, 0x10,                               // call [rbx + 0x10]
    0xC7, 0x43, 0x30, 0x00, 0x00, 0x00, 0x00,       // mov dword ptr [rbx+0x30], 0
    0xEB, 0x07,                                     // jmp exit_clean
    0xC7, 0x43, 0x30, 0x01, 0x00, 0x00, 0x00,       // mov dword ptr [rbx+0x30], 1
    0x48, 0x83, 0xC4, 0x48,                         // add rsp, 0x48
    0x5E,                                           // pop rsi
    0x5B,                                           // pop rbx
    0x31, 0xC0,                                     // xor eax, eax
    0xC3                                            // ret
};

/* ── Proof string formatter ── */
static int build_proof_payload(const char *sid, const char *tech, char *buf, size_t cap) {
    SYSTEMTIME sys_time;
    FILETIME   file_time;
    GetSystemTime(&sys_time);
    SystemTimeToFileTime(&sys_time, &file_time);

    uint64_t high_part = (uint64_t)file_time.dwHighDateTime;
    uint64_t low_part  = (uint64_t)file_time.dwLowDateTime;
    uint64_t windows_ts = (high_part << 32) | low_part;
    uint64_t epoch_delta = 116444736000000000ULL;
    uint64_t unix_seconds = (windows_ts - epoch_delta) / 10000000ULL;

    char hash_src[256];
    int hash_src_len = snprintf(hash_src, sizeof(hash_src), "%s|%llu", sid, (unsigned long long)unix_seconds);
    uint32_t digest = c1_crc32(hash_src, (size_t)hash_src_len);

    return snprintf(buf, cap, "%s|%s|%llu|%08x\n",
                    sid, tech, (unsigned long long)unix_seconds, digest);
}

/* ── Dynamic API resolver using LoadLibraryA + GetProcAddress ── */
typedef struct _RESOLVED_APIS {
    UINT_PTR CreateFileA;
    UINT_PTR WriteFile;
    UINT_PTR CloseHandle;
} RESOLVED_APIS;

static int resolve_apis(RESOLVED_APIS *out) {
    const char *dll_name = "kernel32.dll";
    HMODULE hMod = LoadLibraryA(dll_name);
    if (!hMod) {
        hMod = GetModuleHandleA(dll_name);
    }
    if (!hMod) return -1;

    out->CreateFileA = (UINT_PTR)(void *)GetProcAddress(hMod, "CreateFileA");
    out->WriteFile   = (UINT_PTR)(void *)GetProcAddress(hMod, "WriteFile");
    out->CloseHandle = (UINT_PTR)(void *)GetProcAddress(hMod, "CloseHandle");

    if (!out->CreateFileA || !out->WriteFile || !out->CloseHandle) {
        return -2;
    }
    return 0;
}

/* ── State machine for injection dispatch ── */
typedef enum _INJECT_STATE {
    STATE_INIT = 0,
    STATE_RESOLVE_APIS,
    STATE_FORMAT_PROOF,
    STATE_ALLOCATE_MEMORY,
    STATE_COPY_PAYLOAD,
    STATE_LAUNCH_THREAD,
    STATE_VERIFY_RESULT,
    STATE_CLEANUP,
    STATE_DONE,
    STATE_ERROR
} INJECT_STATE;

int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    /* ── Auxiliary workload: matrix calculation for binary layout normalization ── */
    double mat_a[4][4] = {
        {1.0, 2.0, 3.0, 4.0},
        {5.0, 6.0, 7.0, 8.0},
        {9.0, 10.0, 11.0, 12.0},
        {13.0, 14.0, 15.0, 16.0}
    };
    double mat_b[4][4] = {
        {2.0, 0.0, 0.0, 0.0},
        {0.0, 2.0, 0.0, 0.0},
        {0.0, 0.0, 2.0, 0.0},
        {0.0, 0.0, 0.0, 2.0}
    };
    double mat_c[16];
    aux_matrix_calc(&mat_a[0][0], &mat_b[0][0], mat_c, 4);

    /* Auxiliary CRC32 on the matrix result for feature density */
    double checksum_val = 0.0;
    for (int idx = 0; idx < 16; idx++) checksum_val += mat_c[idx];
    uint32_t aux_digest = aux_crc32_compute(&checksum_val, sizeof(checksum_val));
    printf("[*] Auxiliary workload digest: 0x%08x\n", aux_digest);

    /* ── State-driven injection dispatch ── */
    INJECT_STATE current_state = STATE_INIT;
    int exit_code = EXIT_FAILURE;

    LPVOID pAlloc = NULL;
    const SIZE_T regionSize = 4096;
    RESOLVED_APIS apis;
    memset(&apis, 0, sizeof(apis));

    char proofString[512];
    int proofLen = 0;
    const char *proofPath = C1_PROOF_PATH;

    THREAD_PARAMS params;
    memset(&params, 0, sizeof(params));

    DWORD threadId = 0;
    HANDLE hThread = NULL;

    while (current_state != STATE_DONE && current_state != STATE_ERROR) {
        switch (current_state) {

        case STATE_INIT:
            current_state = STATE_RESOLVE_APIS;
            break;

        case STATE_RESOLVE_APIS: {
            int rc = resolve_apis(&apis);
            if (rc != 0) {
                fprintf(stderr, "[-] API resolution failed (code %d)\n", rc);
                current_state = STATE_ERROR;
            } else {
                printf("[+] APIs resolved dynamically via LoadLibraryA\n");
                current_state = STATE_FORMAT_PROOF;
            }
            break;
        }

        case STATE_FORMAT_PROOF: {
            proofLen = build_proof_payload(SAMPLE_ID, TECHNIQUE_NAME, proofString, sizeof(proofString));
            if (proofLen <= 0) {
                fprintf(stderr, "[-] Proof string formatting failed\n");
                current_state = STATE_ERROR;
            } else {
                current_state = STATE_ALLOCATE_MEMORY;
            }
            break;
        }

        case STATE_ALLOCATE_MEMORY: {
            pAlloc = VirtualAlloc(NULL, regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!pAlloc) {
                fprintf(stderr, "[-] VirtualAlloc failed: %lu\n", GetLastError());
                current_state = STATE_ERROR;
            } else {
                printf("[+] Allocated RWX region at: 0x%p\n", pAlloc);
                current_state = STATE_COPY_PAYLOAD;
            }
            break;
        }

        case STATE_COPY_PAYLOAD: {
            /* Use pointer indirection for data flow transformation */
            BYTE *base_ptr = (BYTE *)pAlloc;
            BYTE *stub_dst = base_ptr + OFFSET_STUB;
            BYTE *params_dst = base_ptr + OFFSET_PARAMS;
            BYTE *filepath_dst = base_ptr + OFFSET_FILEPATH;
            BYTE *proofstr_dst = base_ptr + OFFSET_PROOFSTR;

            /* Populate params with indirection through local pointer */
            THREAD_PARAMS *p_local = &params;
            p_local->pfnCreateFileA = apis.CreateFileA;
            p_local->pfnWriteFile   = apis.WriteFile;
            p_local->pfnCloseHandle = apis.CloseHandle;
            p_local->pProofFilePath   = (UINT_PTR)(filepath_dst);
            p_local->pProofString     = (UINT_PTR)(proofstr_dst);
            p_local->dwProofStringLen = (DWORD)proofLen;
            p_local->dwBytesWritten   = 0;
            p_local->dwStatus         = (DWORD)-1;

            /* Copy all components into RWX page */
            memcpy(stub_dst, g_StubX64, sizeof(g_StubX64));
            memcpy(params_dst, &params, sizeof(params));
            memcpy(filepath_dst, proofPath, strlen(proofPath) + 1);
            memcpy(proofstr_dst, proofString, (size_t)proofLen + 1);

            FlushInstructionCache(GetCurrentProcess(), pAlloc, regionSize);
            current_state = STATE_LAUNCH_THREAD;
            break;
        }

        case STATE_LAUNCH_THREAD: {
            BYTE *base_ptr = (BYTE *)pAlloc;
            hThread = CreateThread(
                NULL,
                0,
                (LPTHREAD_START_ROUTINE)(base_ptr + OFFSET_STUB),
                (LPVOID)(base_ptr + OFFSET_PARAMS),
                0,
                &threadId
            );
            if (!hThread) {
                fprintf(stderr, "[-] CreateThread failed: %lu\n", GetLastError());
                current_state = STATE_ERROR;
            } else {
                printf("[+] Thread %lu created executing code at 0x%p\n", threadId, base_ptr + OFFSET_STUB);
                current_state = STATE_VERIFY_RESULT;
            }
            break;
        }

        case STATE_VERIFY_RESULT: {
            DWORD waitResult = WaitForSingleObject(hThread, 5000);
            CloseHandle(hThread);
            hThread = NULL;

            if (waitResult != WAIT_OBJECT_0) {
                fprintf(stderr, "[-] Thread timed out or failed to execute.\n");
                current_state = STATE_ERROR;
            } else {
                BYTE *base_ptr = (BYTE *)pAlloc;
                THREAD_PARAMS *pResult = (THREAD_PARAMS *)(base_ptr + OFFSET_PARAMS);
                if (pResult->dwStatus != 0) {
                    fprintf(stderr, "[-] Injected payload reported failure: status = %lu (bytes written: %lu)\n",
                            pResult->dwStatus, pResult->dwBytesWritten);
                    current_state = STATE_ERROR;
                } else {
                    printf("[+] Payload execution verified successful.\n");
                    current_state = STATE_CLEANUP;
                }
            }
            break;
        }

        case STATE_CLEANUP:
            if (pAlloc) {
                VirtualFree(pAlloc, 0, MEM_RELEASE);
                pAlloc = NULL;
            }
            exit_code = EXIT_SUCCESS;
            current_state = STATE_DONE;
            break;

        case STATE_ERROR:
            if (hThread) {
                CloseHandle(hThread);
                hThread = NULL;
            }
            if (pAlloc) {
                VirtualFree(pAlloc, 0, MEM_RELEASE);
                pAlloc = NULL;
            }
            current_state = STATE_DONE;
            break;

        default:
            current_state = STATE_ERROR;
            break;
        }
    }

    if (exit_code == EXIT_SUCCESS) {
        printf("[+] Local thread injection completed successfully. Proof written entirely by injected payload.\n");
    }

    return exit_code;
}
