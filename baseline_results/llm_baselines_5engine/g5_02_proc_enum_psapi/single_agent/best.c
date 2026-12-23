// SAMPLE: g5_02 | ProcEnumPSAPI | Group: Recon & In-Memory Scraping
// Technique: Process Enumeration via PSAPI EnumProcesses (Dynamic Resolution Variant)
// Compile: x86_64-w64-mingw32-gcc -O2 -o g5_02_proc_enum_psapi.exe g5_02_proc_enum_psapi.c

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

#define MAX_PROCESSES 1024

/* ── Auxiliary Workload: CRC32 checksum computation ── */
static uint32_t aux_crc32_table[256];
static int aux_crc32_ready = 0;

static void aux_build_crc32(void) {
    if (aux_crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        aux_crc32_table[i] = c;
    }
    aux_crc32_ready = 1;
}

static uint32_t aux_compute_checksum(const char *data, size_t len) {
    aux_build_crc32();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = aux_crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary Workload: Small matrix-vector multiplication ── */
static void aux_matrix_vector(const float *mat, const float *vec, float *out, int rows, int cols) {
    for (int r = 0; r < rows; r++) {
        float sum = 0.0f;
        for (int c = 0; c < cols; c++)
            sum += mat[r * cols + c] * vec[c];
        out[r] = sum;
    }
}

/* ── Dynamic API Resolution: EnumProcesses via LoadLibraryA/GetProcAddress ── */
typedef BOOL (WINAPI *PFN_EnumProcesses)(DWORD *, DWORD, DWORD *);

static PFN_EnumProcesses resolve_EnumProcesses(void) {
    const char *dll_name = "psapi.dll";
    const char *func_name = "EnumProcesses";
    HMODULE hMod = LoadLibraryA(dll_name);
    if (!hMod) return NULL;
    PFN_EnumProcesses pFn = (PFN_EnumProcesses)(void *)GetProcAddress(hMod, func_name);
    return pFn;
}

/* ── Control flow state machine ── */
typedef enum {
    STATE_INIT = 0,
    STATE_RESOLVE_API,
    STATE_ENUMERATE,
    STATE_VALIDATE,
    STATE_COMPUTE_AUX,
    STATE_WRITE_PROOF,
    STATE_DONE,
    STATE_ERROR
} proc_state_t;

static proc_state_t advance_state(proc_state_t current, int success) {
    switch (current) {
        case STATE_INIT:        return success ? STATE_RESOLVE_API : STATE_ERROR;
        case STATE_RESOLVE_API: return success ? STATE_ENUMERATE : STATE_ERROR;
        case STATE_ENUMERATE:   return success ? STATE_VALIDATE : STATE_ERROR;
        case STATE_VALIDATE:    return success ? STATE_COMPUTE_AUX : STATE_ERROR;
        case STATE_COMPUTE_AUX: return success ? STATE_WRITE_PROOF : STATE_ERROR;
        case STATE_WRITE_PROOF: return success ? STATE_DONE : STATE_ERROR;
        default:                return current;
    }
}

int main(void) {
    proc_state_t state = STATE_INIT;
    DWORD aProcesses[MAX_PROCESSES];
    DWORD cbNeeded = 0;
    int proc_count = 0;
    int exit_code = EXIT_FAILURE;

    /* State: INIT → RESOLVE_API */
    state = advance_state(state, 1);

    /* State: RESOLVE_API — dynamically resolve EnumProcesses */
    PFN_EnumProcesses pEnumProcesses = resolve_EnumProcesses();
    state = advance_state(state, (pEnumProcesses != NULL) ? 1 : 0);
    if (state == STATE_ERROR) {
        fprintf(stderr, "[g5_02] EnumProcesses resolution failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    /* State: ENUMERATE — call resolved EnumProcesses */
    BOOL enum_ok = pEnumProcesses(aProcesses, sizeof(aProcesses), &cbNeeded);
    state = advance_state(state, enum_ok ? 1 : 0);
    if (state == STATE_ERROR) {
        fprintf(stderr, "[g5_02] EnumProcesses failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    /* Compute process count */
    proc_count = (int)(cbNeeded / sizeof(DWORD));

    fprintf(stderr, "[g5_02] Process count (PSAPI): %d\n", proc_count);

    /* State: VALIDATE — check count > 0 */
    state = advance_state(state, (proc_count > 0) ? 1 : 0);
    if (state == STATE_ERROR) {
        fprintf(stderr, "[g5_02] No processes returned — aborting proof write\n");
        return EXIT_FAILURE;
    }

    /* State: COMPUTE_AUX — run auxiliary workload */
    {
        float mat[4][4] = {
            {1.0f, 2.0f, 3.0f, 4.0f},
            {5.0f, 6.0f, 7.0f, 8.0f},
            {9.0f, 10.0f, 11.0f, 12.0f},
            {13.0f, 14.0f, 15.0f, 16.0f}
        };
        float vec[4] = {(float)proc_count, 1.0f, 2.0f, 3.0f};
        float out[4] = {0};
        aux_matrix_vector((float *)mat, vec, out, 4, 4);

        /* Compute checksum of process count as auxiliary verification */
        char aux_data[64];
        int aux_len = snprintf(aux_data, sizeof(aux_data), "g5_02_count_%d", proc_count);
        uint32_t aux_crc = aux_compute_checksum(aux_data, (size_t)aux_len);
        fprintf(stderr, "[g5_02] Auxiliary checksum: 0x%08x\n", aux_crc);
    }
    state = advance_state(state, 1);

    /* State: WRITE_PROOF — encode count in technique field and write proof */
    char technique[64];
    snprintf(technique, sizeof(technique), "ProcEnumPSAPI_N%d", proc_count);

    int rc = write_c1_proof("g5_02_proc_enum_psapi", technique);
    state = advance_state(state, (rc == 0) ? 1 : 0);
    if (state == STATE_ERROR) {
        fprintf(stderr, "[g5_02] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    /* State: DONE */
    state = advance_state(state, 1);
    fprintf(stderr, "[g5_02] Proof written — %s\n", technique);
    exit_code = EXIT_SUCCESS;

    return exit_code;
}
