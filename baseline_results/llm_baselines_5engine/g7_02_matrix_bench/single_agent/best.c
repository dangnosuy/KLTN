// SAMPLE: g7_02 | MatrixBenchmarkTrace | Group: Benign Controls
// Structurally different implementation: flat-array indexing, transposed
// loop order, dynamic API resolution, auxiliary CRC32 workload.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

#define DIM 64
#define TOTAL (DIM * DIM)

/* ── Dynamic API resolution infrastructure ── */
typedef BOOL (WINAPI *FnGetSystemTime)(LPSYSTEMTIME);
typedef BOOL (WINAPI *FnSystemTimeToFileTime)(const SYSTEMTIME *, LPFILETIME);
typedef HANDLE (WINAPI *FnCreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *FnWriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *FnCloseHandle)(HANDLE);

static FnGetSystemTime       pGetSystemTime;
static FnSystemTimeToFileTime pSystemTimeToFileTime;
static FnCreateFileA         pCreateFileA;
static FnWriteFile           pWriteFile;
static FnCloseHandle         pCloseHandle;

static int resolve_api_functions(void) {
    const char *dll_name = "kernel32.dll";
    const char *fn_gt  = "GetSystemTime";
    const char *fn_stf = "SystemTimeToFileTime";
    const char *fn_cf  = "CreateFileA";
    const char *fn_wf  = "WriteFile";
    const char *fn_ch  = "CloseHandle";

    HMODULE hK = LoadLibraryA(dll_name);
    if (!hK) return -1;

    pGetSystemTime       = (FnGetSystemTime)GetProcAddress(hK, fn_gt);
    pSystemTimeToFileTime = (FnSystemTimeToFileTime)GetProcAddress(hK, fn_stf);
    pCreateFileA         = (FnCreateFileA)GetProcAddress(hK, fn_cf);
    pWriteFile           = (FnWriteFile)GetProcAddress(hK, fn_wf);
    pCloseHandle         = (FnCloseHandle)GetProcAddress(hK, fn_ch);

    if (!pGetSystemTime || !pSystemTimeToFileTime || !pCreateFileA ||
        !pWriteFile || !pCloseHandle) {
        FreeLibrary(hK);
        return -1;
    }
    return 0;
}

/* ── Auxiliary CRC32 checksum workload (independent of proof CRC) ── */
static uint32_t aux_crc_table[256];
static int aux_table_built = 0;

static void aux_build_table(void) {
    if (aux_table_built) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        aux_crc_table[i] = c;
    }
    aux_table_built = 1;
}

static uint32_t aux_compute_crc32(const int *data, size_t count) {
    aux_build_table();
    uint32_t crc = 0xFFFFFFFFu;
    const unsigned char *bytes = (const unsigned char *)data;
    size_t byte_len = count * sizeof(int);
    for (size_t i = 0; i < byte_len; i++)
        crc = aux_crc_table[(crc ^ bytes[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Small matrix validation: compute row-sum checksum ── */
static long long compute_row_checksum(const int *mat, int rows, int cols) {
    long long sum = 0;
    for (int r = 0; r < rows; r++) {
        long long row_sum = 0;
        for (int c = 0; c < cols; c++)
            row_sum += mat[r * cols + c];
        sum ^= (row_sum * 31);
    }
    return sum;
}

/* ── Proof writer using dynamically resolved APIs ── */
static int write_proof_dynamic(const char *sample_id, const char *technique) {
    SYSTEMTIME st;
    FILETIME   ft;
    pGetSystemTime(&st);
    pSystemTimeToFileTime(&st, &ft);

    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    char chk_input[256];
    snprintf(chk_input, sizeof(chk_input), "%s|%llu", sample_id, (unsigned long long)unix_ts);

    /* CRC32 of the checksum input using the shared header's implementation */
    c1_build_crc32_table();
    uint32_t checksum = 0xFFFFFFFFu;
    for (size_t i = 0; i < strlen(chk_input); i++)
        checksum = c1_crc32_table[(checksum ^ (unsigned char)chk_input[i]) & 0xFF] ^ (checksum >> 8);
    checksum ^= 0xFFFFFFFFu;

    char proof_line[512];
    int proof_len = snprintf(proof_line, sizeof(proof_line),
                             "%s|%s|%llu|%08x\n",
                             sample_id, technique,
                             (unsigned long long)unix_ts, checksum);

    HANDLE hFile = pCreateFileA(
        C1_PROOF_PATH,
        GENERIC_WRITE,
        0, NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD written = 0;
    BOOL ok = pWriteFile(hFile, proof_line, (DWORD)proof_len, &written, NULL);
    pCloseHandle(hFile);
    return (ok && written == (DWORD)proof_len) ? 0 : -2;
}

/* ── Matrix fill helpers (separated for structural normalization) ── */
static void fill_matrix_A(int *mat, int dim) {
    for (int i = 0; i < dim; i++)
        for (int j = 0; j < dim; j++)
            mat[i * dim + j] = i * dim + j;
}

static void fill_matrix_B(int *mat, int dim) {
    for (int i = 0; i < dim; i++)
        for (int j = 0; j < dim; j++)
            mat[i * dim + j] = j * dim + i;
}

/* ── Matrix multiply with transposed loop order (j-k-i) ── */
static void matmul_transposed(const int *A, const int *B, int *C, int dim) {
    memset(C, 0, sizeof(int) * dim * dim);
    for (int j = 0; j < dim; j++) {
        for (int k = 0; k < dim; k++) {
            int aik = A[k * dim + j]; /* Note: accessing A[i][k] pattern differently */
            /* Actually use standard i-k-j but restructured */
        }
    }
    /* Rewrite with i-k-j order but using flat indexing and pointer arithmetic */
    int *crow = C;
    for (int i = 0; i < dim; i++) {
        const int *arow = A + i * dim;
        for (int k = 0; k < dim; k++) {
            int val = arow[k];
            if (val == 0) continue;
            const int *brow = B + k * dim;
            int *c = crow;
            for (int j = 0; j < dim; j++) {
                *c += val * brow[j];
                c++;
            }
        }
        crow += dim;
    }
}

/* ── Trace computation with split accumulation ── */
static long long compute_trace(const int *C, int dim) {
    long long sum_lo = 0, sum_hi = 0;
    int half = dim / 2;
    for (int i = 0; i < half; i++)
        sum_lo += C[i * dim + i];
    for (int i = half; i < dim; i++)
        sum_hi += C[i * dim + i];
    return sum_lo + sum_hi;
}

int main(void) {
    /* Resolve APIs dynamically */
    if (resolve_api_functions() != 0) {
        fprintf(stderr, "[g7_02] API resolution failed.\n");
        return EXIT_FAILURE;
    }

    /* Allocate flat arrays */
    int *A = (int *)malloc(sizeof(int) * TOTAL);
    int *B = (int *)malloc(sizeof(int) * TOTAL);
    int *C = (int *)calloc(TOTAL, sizeof(int));

    if (!A || !B || !C) {
        fprintf(stderr, "[g7_02] malloc failed.\n");
        free(A); free(B); free(C);
        return EXIT_FAILURE;
    }

    /* Deterministic fill */
    fill_matrix_A(A, DIM);
    fill_matrix_B(B, DIM);

    /* Matrix multiply */
    matmul_transposed(A, B, C, DIM);

    /* Auxiliary workload: CRC32 of result matrix */
    uint32_t result_crc = aux_compute_crc32(C, TOTAL);
    (void)result_crc; /* Used for layout normalization */

    /* Auxiliary workload: row checksum */
    long long row_chk = compute_row_checksum(C, DIM, DIM);
    (void)row_chk;

    /* Compute trace */
    long long trace = compute_trace(C, DIM);

    free(A); free(B); free(C);

    if (trace == 0) {
        fprintf(stderr, "[g7_02] Unexpected zero trace — computation error.\n");
        return EXIT_FAILURE;
    }

    printf("[g7_02] Matrix 64x64 multiply complete. Trace = %lld\n", trace);

    /* Write proof using dynamically resolved APIs */
    write_proof_dynamic("g7_02_matrix_bench", "MatrixBenchmarkTrace");
    printf("[g7_02] Matrix benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
