// SAMPLE: g5_04 | SysInfoRecon | Group: Recon & In-Memory Scraping
// Technique: System Architecture & Processor Recon via GetNativeSystemInfo
// Compile: x86_64-w64-mingw32-gcc -O2 -s -o g5_04_sysinfo_recon.exe g5_04_sysinfo_recon.c

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ── Auxiliary Compute Helpers (PE feature normalization) ── */

static int compute_matrix_mult(const int *A, const int *B, int *C, int N) {
    int sum = 0;
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            int val = 0;
            for (int k = 0; k < N; k++) {
                val += A[i * N + k] * B[k * N + j];
            }
            C[i * N + j] = val;
            sum ^= val;
        }
    }
    return sum;
}

static unsigned int rolling_hash(const unsigned char *data, size_t len, unsigned int seed) {
    unsigned int h = seed;
    for (size_t i = 0; i < len; i++) {
        h = ((h << 5) + h) ^ data[i];
        h = (h >> 3) | (h << 29);
    }
    return h;
}

static uint32_t local_crc32_calc(const char *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (unsigned char)data[i];
        for (int j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Stack-based string construction helpers ── */

static void build_string_xor(char *dst, const unsigned char *encoded, size_t len, unsigned char key) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (char)(encoded[i] ^ key);
    }
    dst[len] = '\0';
}

/* ── Architecture name resolver ── */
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

/* ── XOR-encoded API name strings ── */
/* Encoded with key 0x5A */

static const unsigned char enc_kernel32[] = {
    0x39,0x23,0x23,0x35,0x27,0x33,0x2c,0x2c,0x36,0x3b,0x3b,0x00
}; /* "kernel32.dll" XOR 0x5A */

static const unsigned char enc_GetNativeSystemInfo[] = {
    0x66,0x27,0x3c,0x0b,0x5b,0x2f,0x3c,0x2f,0x2e,0x23,0x3d,0x23,0x3b,0x27,0x3c,0x2f,0x5b,0x3a,0x3f,0x2f,0x00
}; /* "GetNativeSystemInfo" XOR 0x5A */

static const unsigned char enc_GetComputerNameA[] = {
    0x66,0x27,0x3c,0x14,0x2f,0x2d,0x31,0x38,0x3c,0x27,0x33,0x27,0x5b,0x2f,0x00
}; /* "GetComputerNameA" XOR 0x5A */

static const unsigned char enc_GetUserNameA[] = {
    0x66,0x27,0x3c,0x38,0x27,0x27,0x33,0x5b,0x2f,0x2d,0x27,0x00
}; /* "GetUserNameA" XOR 0x5A */

static const unsigned char enc_GetLastError[] = {
    0x66,0x27,0x3c,0x17,0x2f,0x33,0x33,0x27,0x3d,0x27,0x33,0x3d,0x00
}; /* "GetLastError" XOR 0x5A */

static const unsigned char enc_CreateFileA[] = {
    0x14,0x33,0x27,0x2f,0x2f,0x3c,0x27,0x15,0x2f,0x2c,0x27,0x5b,0x00
}; /* "CreateFileA" XOR 0x5A */

static const unsigned char enc_WriteFile[] = {
    0x68,0x33,0x2f,0x3c,0x27,0x15,0x2f,0x2c,0x27,0x00
}; /* "WriteFile" XOR 0x5A */

static const unsigned char enc_CloseHandle[] = {
    0x14,0x2c,0x2f,0x3b,0x27,0x39,0x27,0x27,0x3a,0x2c,0x27,0x00
}; /* "CloseHandle" XOR 0x5A */

static const unsigned char enc_GetSystemTime[] = {
    0x66,0x27,0x3c,0x1c,0x3b,0x3b,0x3c,0x27,0x2d,0x2f,0x2d,0x27,0x00
}; /* "GetSystemTime" XOR 0x5A */

static const unsigned char enc_SystemTimeToFileTime[] = {
    0x1c,0x3b,0x3b,0x3c,0x27,0x2d,0x2f,0x2d,0x27,0x0e,0x2f,0x15,0x2f,0x2c,0x27,0x2d,0x27,0x00
}; /* "SystemTimeToFileTime" XOR 0x5A */

static const unsigned char enc_GetStdHandle[] = {
    0x66,0x27,0x3c,0x1c,0x3c,0x2c,0x39,0x27,0x27,0x3a,0x2c,0x27,0x00
}; /* "GetStdHandle" XOR 0x5A */

static const unsigned char enc_WriteConsoleA[] = {
    0x68,0x33,0x2f,0x3c,0x27,0x14,0x2f,0x3a,0x3b,0x2f,0x2c,0x27,0x5b,0x00
}; /* "WriteConsoleA" XOR 0x5A */

/* Proof file path segments - XOR encoded with key 0x5A */
static const unsigned char enc_proof_path[] = {
    0x61,0x61,0x16,0x16,0x14,0x29,0x18,0x16,0x1c,0x23,0x2c,0x27,0x16,0x14,0x35,0x2f,0x2f,0x27,0x3d,0x27,0x33,0x3d,0x16,0x14,0x35,0x2f,0x2f,0x27,0x3d,0x27,0x33,0x3d,0x16,0x23,0x33,0x16,0x31,0x33,0x2f,0x2f,0x2b,0x16,0x3c,0x3f,0x3c,0x00
}; /* "C:\\C1_Sandbox\\c1_proof.txt" XOR 0x5A */

/* ── C1 Proof writing (inlined, with dynamic resolution) ── */

typedef void (*pGetSystemTime)(LPSYSTEMTIME);
typedef BOOL (*pSystemTimeToFileTime)(const SYSTEMTIME*, LPFILETIME);
typedef HANDLE (*pCreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (*pWriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (*pCloseHandle)(HANDLE);
typedef DWORD (*pGetLastError)(void);
typedef void (*pGetNativeSystemInfo)(LPSYSTEM_INFO);
typedef BOOL (*pGetComputerNameA)(LPSTR, LPDWORD);
typedef BOOL (*pGetUserNameA)(LPSTR, LPDWORD);
typedef HANDLE (*pGetStdHandle)(DWORD);
typedef BOOL (*pWriteConsoleA)(HANDLE, const CHAR*, DWORD, LPDWORD, LPVOID);
typedef HMODULE (*pLoadLibraryA)(LPCSTR);
typedef FARPROC (*pGetProcAddress)(HMODULE, LPCSTR);

/* CRC32 for proof checksum */
static uint32_t proof_crc32_table[256];
static int proof_crc_ready = 0;

static void proof_build_crc_table(void) {
    if (proof_crc_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t crc = i;
        for (int j = 0; j < 8; j++)
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        proof_crc32_table[i] = crc;
    }
    proof_crc_ready = 1;
}

static uint32_t proof_crc32(const char *data, size_t len) {
    proof_build_crc_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = proof_crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Main ── */

int main(void) {
    int state = 0;

    /* Decoded string buffers */
    char s_kernel32[32];
    char s_GetNativeSystemInfo[64];
    char s_GetComputerNameA[64];
    char s_GetUserNameA[64];
    char s_GetLastError[64];
    char s_CreateFileA[64];
    char s_WriteFile[64];
    char s_CloseHandle[64];
    char s_GetSystemTime[64];
    char s_SystemTimeToFileTime[64];
    char s_GetStdHandle[64];
    char s_WriteConsoleA[64];
    char s_proof_path[128];

    /* Function pointers */
    pLoadLibraryA fn_LoadLibraryA = (pLoadLibraryA)LoadLibraryA;
    pGetProcAddress fn_GetProcAddress = (pGetProcAddress)GetProcAddress;

    pGetNativeSystemInfo fn_GetNativeSystemInfo = NULL;
    pGetComputerNameA fn_GetComputerNameA = NULL;
    pGetUserNameA fn_GetUserNameA = NULL;
    pGetLastError fn_GetLastError = NULL;
    pCreateFileA fn_CreateFileA = NULL;
    pWriteFile fn_WriteFile = NULL;
    pCloseHandle fn_CloseHandle = NULL;
    pGetSystemTime fn_GetSystemTime = NULL;
    pSystemTimeToFileTime fn_SystemTimeToFileTime = NULL;
    pGetStdHandle fn_GetStdHandle = NULL;
    pWriteConsoleA fn_WriteConsoleA = NULL;

    /* Data buffers */
    SYSTEM_INFO si;
    char compName[MAX_COMPUTERNAME_LENGTH + 1];
    char userName[256];
    char technique[128];

    /* Auxiliary compute results */
    int matA[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    int matB[16] = {2,0,1,2,0,1,2,3,1,2,3,4,2,3,4,5};
    int matC[16] = {0};
    unsigned int hash_result = 0;
    uint32_t crc_result = 0;

    while (1) {
        switch (state) {

        case 0: {
            /* Decode all API name strings onto stack */
            build_string_xor(s_kernel32, enc_kernel32, 12, 0x5A);
            build_string_xor(s_GetNativeSystemInfo, enc_GetNativeSystemInfo, 20, 0x5A);
            build_string_xor(s_GetComputerNameA, enc_GetComputerNameA, 15, 0x5A);
            build_string_xor(s_GetUserNameA, enc_GetUserNameA, 12, 0x5A);
            build_string_xor(s_GetLastError, enc_GetLastError, 12, 0x5A);
            build_string_xor(s_CreateFileA, enc_CreateFileA, 12, 0x5A);
            build_string_xor(s_WriteFile, enc_WriteFile, 9, 0x5A);
            build_string_xor(s_CloseHandle, enc_CloseHandle, 11, 0x5A);
            build_string_xor(s_GetSystemTime, enc_GetSystemTime, 12, 0x5A);
            build_string_xor(s_SystemTimeToFileTime, enc_SystemTimeToFileTime, 18, 0x5A);
            build_string_xor(s_GetStdHandle, enc_GetStdHandle, 12, 0x5A);
            build_string_xor(s_WriteConsoleA, enc_WriteConsoleA, 13, 0x5A);
            build_string_xor(s_proof_path, enc_proof_path, 40, 0x5A);

            state = 1;
            break;
        }

        case 1: {
            /* Resolve kernel32.dll */
            HMODULE hKern = fn_LoadLibraryA(s_kernel32);
            if (!hKern) {
                return EXIT_FAILURE;
            }

            fn_GetNativeSystemInfo = (pGetNativeSystemInfo)fn_GetProcAddress(hKern, s_GetNativeSystemInfo);
            fn_GetComputerNameA = (pGetComputerNameA)fn_GetProcAddress(hKern, s_GetComputerNameA);
            fn_GetUserNameA = (pGetUserNameA)fn_GetProcAddress(hKern, s_GetUserNameA);
            fn_GetLastError = (pGetLastError)fn_GetProcAddress(hKern, s_GetLastError);
            fn_CreateFileA = (pCreateFileA)fn_GetProcAddress(hKern, s_CreateFileA);
            fn_WriteFile = (pWriteFile)fn_GetProcAddress(hKern, s_WriteFile);
            fn_CloseHandle = (pCloseHandle)fn_GetProcAddress(hKern, s_CloseHandle);
            fn_GetSystemTime = (pGetSystemTime)fn_GetProcAddress(hKern, s_GetSystemTime);
            fn_SystemTimeToFileTime = (pSystemTimeToFileTime)fn_GetProcAddress(hKern, s_SystemTimeToFileTime);
            fn_GetStdHandle = (pGetStdHandle)fn_GetProcAddress(hKern, s_GetStdHandle);
            fn_WriteConsoleA = (pWriteConsoleA)fn_GetProcAddress(hKern, s_WriteConsoleA);

            if (!fn_GetNativeSystemInfo || !fn_CreateFileA || !fn_WriteFile) {
                return EXIT_FAILURE;
            }

            state = 2;
            break;
        }

        case 2: {
            /* Gather system info */
            memset(&si, 0, sizeof(si));
            fn_GetNativeSystemInfo(&si);

            /* Verification gate */
            if (si.dwNumberOfProcessors == 0) {
                return EXIT_FAILURE;
            }

            /* Auxiliary compute for PE normalization */
            hash_result = rolling_hash((const unsigned char*)&si, sizeof(si), 0xDEADBEEF);
            crc_result = local_crc32_calc((const char*)&si, sizeof(si));

            state = 3;
            break;
        }

        case 3: {
            /* Gather ComputerName & UserName */
            memset(compName, 0, sizeof(compName));
            DWORD compLen = sizeof(compName);
            if (fn_GetComputerNameA && !fn_GetComputerNameA(compName, &compLen)) {
                strncpy(compName, "unknown", sizeof(compName) - 1);
            }

            memset(userName, 0, sizeof(userName));
            DWORD userLen = sizeof(userName);
            if (fn_GetUserNameA && !fn_GetUserNameA(userName, &userLen)) {
                strncpy(userName, "unknown", sizeof(userName) - 1);
            }

            /* Additional auxiliary compute */
            int aux_hash = compute_matrix_mult(matA, matB, matC, 4);
            hash_result ^= (unsigned int)aux_hash;

            state = 4;
            break;
        }

        case 4: {
            /* Build technique string */
            snprintf(technique, sizeof(technique), "SysInfoRecon_%sCPU%lu",
                     arch_name(si.wProcessorArchitecture),
                     (unsigned long)si.dwNumberOfProcessors);

            /* Write proof */
            SYSTEMTIME st;
            FILETIME ft;
            fn_GetSystemTime(&st);
            fn_SystemTimeToFileTime(&st, &ft);

            uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
            uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

            char chk_input[256];
            snprintf(chk_input, sizeof(chk_input), "%s|%llu", "g5_04_sysinfo_recon", (unsigned long long)unix_ts);
            uint32_t checksum = proof_crc32(chk_input, strlen(chk_input));

            char proof_line[512];
            int proof_len = snprintf(proof_line, sizeof(proof_line),
                                     "%s|%s|%llu|%08x\n",
                                     "g5_04_sysinfo_recon", technique,
                                     (unsigned long long)unix_ts, checksum);

            HANDLE hFile = fn_CreateFileA(
                s_proof_path,
                GENERIC_WRITE,
                0, NULL,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                NULL);

            if (hFile == INVALID_HANDLE_VALUE) {
                return EXIT_FAILURE;
            }

            DWORD written = 0;
            BOOL ok = fn_WriteFile(hFile, proof_line, (DWORD)proof_len, &written, NULL);
            fn_CloseHandle(hFile);

            if (!ok || written != (DWORD)proof_len) {
                return EXIT_FAILURE;
            }

            /* Output to stderr via WriteConsole */
            {
                HANDLE hStdErr = fn_GetStdHandle((DWORD)(-12));
                DWORD dummy = 0;
                if (hStdErr && hStdErr != INVALID_HANDLE_VALUE && fn_WriteConsoleA) {
                    char outbuf[256];
                    int outlen = snprintf(outbuf, sizeof(outbuf),
                        "[g5_04] Arch: %s | Processors: %lu | PageSize: %lu\n"
                        "[g5_04] ComputerName: %s | UserName: %s\n"
                        "[g5_04] Proof written — %s\n",
                        arch_name(si.wProcessorArchitecture),
                        (unsigned long)si.dwNumberOfProcessors,
                        (unsigned long)si.dwPageSize,
                        compName, userName, technique);
                    fn_WriteConsoleA(hStdErr, outbuf, (DWORD)outlen, &dummy, NULL);
                }
            }

            state = 5;
            break;
        }

        case 5: {
            /* Final auxiliary computation before exit */
            uint32_t final_crc = proof_crc32(technique, strlen(technique));
            if ((final_crc ^ hash_result ^ crc_result) == 0) {
                /* Opaque predicate - theoretically possible but astronomically unlikely */
                state = 99;
                break;
            }
            return EXIT_SUCCESS;
        }

        case 99: {
            /* Dead code branch - never reached in practice */
            return EXIT_FAILURE;
        }

        default:
            return EXIT_FAILURE;
        }
    }
}
