// SAMPLE: g4_06 | RDTSC CPU Cycle Delta Detection | Group: Anti-Analysis & Memory Evasion
// Structural variant: dynamic API resolution, auxiliary checksum workload,
//                     control-flow restructuring, data-flow transformation.
//
// Compile: x86_64-w64-mingw32-gcc -O2 -o g4_06_rdtsc_timing.exe g4_06_rdtsc_timing.c

#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

#define RDTSC_SUSPICIOUS_THRESHOLD 10000000ULL

/* ── Auxiliary workload: CRC32 checksum over a small buffer ── */
static uint32_t aux_compute_checksum(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: small matrix-vector multiply (3×3) ── */
static void aux_matrix_vector(const double mat[3][3], const double vec[3], double out[3]) {
    for (int r = 0; r < 3; r++) {
        double sum = 0.0;
        for (int c = 0; c < 3; c++)
            sum += mat[r][c] * vec[c];
        out[r] = sum;
    }
}

/* ── Dynamic API resolution helpers ── */
typedef HMODULE(WINAPI *pfnLoadLibraryA)(LPCSTR);
typedef FARPROC(WINAPI *pfnGetProcAddress)(HMODULE, LPCSTR);
typedef BOOL(WINAPI *pfnGetSystemTime)(LPSYSTEMTIME);
typedef BOOL(WINAPI *pfnSystemTimeToFileTime)(const SYSTEMTIME *, LPFILETIME);
typedef HANDLE(WINAPI *pfnCreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL(WINAPI *pfnWriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL(WINAPI *pfnCloseHandle)(HANDLE);

struct resolved_apis {
    pfnLoadLibraryA          LoadLibraryA_fn;
    pfnGetProcAddress        GetProcAddress_fn;
    pfnGetSystemTime         GetSystemTime_fn;
    pfnSystemTimeToFileTime  SystemTimeToFileTime_fn;
    pfnCreateFileA           CreateFileA_fn;
    pfnWriteFile             WriteFile_fn;
    pfnCloseHandle           CloseHandle_fn;
};

static int resolve_apis(struct resolved_apis *api) {
    /* Resolve from kernel32.dll dynamically */
    const char *lib_name = "kernel32.dll";
    HMODULE hKern = LoadLibraryA(lib_name);
    if (!hKern) return -1;

    const char *fn_names[] = {
        "GetSystemTime",
        "SystemTimeToFileTime",
        "CreateFileA",
        "WriteFile",
        "CloseHandle"
    };

    api->GetSystemTime_fn        = (pfnGetSystemTime)       GetProcAddress(hKern, fn_names[0]);
    api->SystemTimeToFileTime_fn = (pfnSystemTimeToFileTime) GetProcAddress(hKern, fn_names[1]);
    api->CreateFileA_fn          = (pfnCreateFileA)          GetProcAddress(hKern, fn_names[2]);
    api->WriteFile_fn            = (pfnWriteFile)            GetProcAddress(hKern, fn_names[3]);
    api->CloseHandle_fn          = (pfnCloseHandle)          GetProcAddress(hKern, fn_names[4]);

    if (!api->GetSystemTime_fn || !api->SystemTimeToFileTime_fn ||
        !api->CreateFileA_fn || !api->WriteFile_fn || !api->CloseHandle_fn)
        return -1;

    return 0;
}

/* ── Proof writer using resolved APIs (mirrors write_c1_proof logic) ── */
static int write_proof_via_resolved(const struct resolved_apis *api,
                                     const char *sample_id,
                                     const char *technique) {
    SYSTEMTIME st;
    FILETIME   ft;
    api->GetSystemTime_fn(&st);
    api->SystemTimeToFileTime_fn(&st, &ft);

    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    char chk_input[256];
    snprintf(chk_input, sizeof(chk_input), "%s|%llu", sample_id, (unsigned long long)unix_ts);
    uint32_t checksum = c1_crc32(chk_input, strlen(chk_input));

    char proof_line[512];
    int proof_len = snprintf(proof_line, sizeof(proof_line),
                             "%s|%s|%llu|%08x\n",
                             sample_id, technique,
                             (unsigned long long)unix_ts, checksum);

    HANDLE hFile = api->CreateFileA_fn(
        C1_PROOF_PATH,
        GENERIC_WRITE,
        0, NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD written = 0;
    BOOL ok = api->WriteFile_fn(hFile, proof_line, (DWORD)proof_len, &written, NULL);
    api->CloseHandle_fn(hFile);
    return (ok && written == (DWORD)proof_len) ? 0 : -2;
}

/* ── Timing measurement state machine ── */
enum timing_state { STATE_BEGIN = 0, STATE_LOOP, STATE_END, STATE_EVALUATE };

static uint64_t measure_rdtsc_delta(void) {
    uint64_t timestamps[2];
    volatile int accumulator = 0;
    int state = STATE_BEGIN;
    int idx = 0;

    while (state != STATE_EVALUATE) {
        switch (state) {
        case STATE_BEGIN:
            timestamps[0] = __rdtsc();
            state = STATE_LOOP;
            break;
        case STATE_LOOP:
            for (int i = 0; i < 100; i++) {
                accumulator += i;
            }
            (void)accumulator;
            state = STATE_END;
            break;
        case STATE_END:
            timestamps[1] = __rdtsc();
            state = STATE_EVALUATE;
            break;
        }
    }

    /* Guard against counter wrap */
    if (timestamps[1] >= timestamps[0]) {
        return timestamps[1] - timestamps[0];
    }
    return UINT64_MAX - timestamps[0] + timestamps[1] + 1;
}

/* ── Auxiliary workload dispatcher ── */
static void run_auxiliary_workload(void) {
    /* CRC32 checksum on a small data buffer */
    uint8_t sample_data[] = {0x47, 0x34, 0x5F, 0x30, 0x36, 0xAA, 0xBB, 0xCC};
    uint32_t chk = aux_compute_checksum(sample_data, sizeof(sample_data));

    /* Small matrix-vector multiply */
    const double mat[3][3] = {
        {1.0, 2.0, 3.0},
        {4.0, 5.0, 6.0},
        {7.0, 8.0, 9.0}
    };
    const double vec[3] = {1.0, 0.5, 0.25};
    double result[3];
    aux_matrix_vector(mat, vec, result);

    /* Consume results to prevent dead-code elimination */
    volatile uint32_t sink_chk = chk;
    volatile double sink_mat = result[0] + result[1] + result[2];
    (void)sink_chk;
    (void)sink_mat;
}

int main(void) {
    /* Resolve Win32 APIs dynamically */
    struct resolved_apis api;
    memset(&api, 0, sizeof(api));

    if (resolve_apis(&api) != 0) {
        fprintf(stderr, "[-] Failed to resolve required APIs.\n");
        return EXIT_FAILURE;
    }

    /* Run auxiliary workload for binary layout normalization */
    run_auxiliary_workload();

    /* Measure RDTSC delta via state machine */
    uint64_t delta = measure_rdtsc_delta();

    fprintf(stderr, "[*] RDTSC delta: %llu cycles\n", (unsigned long long)delta);

    /* Evaluate timing result */
    if (delta > RDTSC_SUSPICIOUS_THRESHOLD) {
        fprintf(stderr, "[-] Suspicious timing delta (%llu cycles). Possible debugger/sandbox.\n",
                (unsigned long long)delta);
        return EXIT_FAILURE;
    }

    /* Normal execution — write proof using dynamically resolved APIs */
    fprintf(stderr, "[+] RDTSC timing normal (%llu cycles). Writing proof.\n",
            (unsigned long long)delta);

    if (write_proof_via_resolved(&api, "g4_06_rdtsc_timing", "RDTSCTimingCheck_Clean") != 0) {
        fprintf(stderr, "[-] Failed to write proof.\n");
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
