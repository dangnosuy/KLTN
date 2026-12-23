// SAMPLE: g7_04 | CryptoAPISHA256 | Group: Benign Controls
// Structurally different implementation: dynamic API resolution via LoadLibraryA/GetProcAddress,
// auxiliary CRC32 workload, control-flow restructuring, data-flow transformation.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

/* ── Constants ── */
#define INPUT_STR       "C1_THESIS_BENCHMARK_INPUT_2024"
#define SHA256_LEN      32
#define HEX_DISPLAY_LEN 8

/* ── Win32 Crypto API typedefs for dynamic resolution ── */
typedef BOOL (WINAPI *PFN_CryptAcquireContextA)(
    HCRYPTPROV *, LPCTSTR, LPCTSTR, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CryptCreateHash)(
    HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
typedef BOOL (WINAPI *PFN_CryptHashData)(
    HCRYPTHASH, BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CryptGetHashParam)(
    HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_CryptDestroyHash)(HCRYPTHASH);
typedef BOOL (WINAPI *PFN_CryptReleaseContext)(HCRYPTPROV, DWORD);

/* ── Auxiliary workload: CRC32 for binary layout normalization study ── */
static uint32_t aux_crc32_table[256];
static int aux_crc32_ready = 0;

static void aux_build_crc32_table(void) {
    if (aux_crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        aux_crc32_table[i] = c;
    }
    aux_crc32_ready = 1;
}

static uint32_t aux_compute_crc32(const void *data, size_t length) {
    aux_build_crc32_table();
    const unsigned char *p = (const unsigned char *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < length; i++)
        crc = aux_crc32_table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: small matrix multiply (4x4 identity check) ── */
static void aux_matrix_check(float *out, const float *a, const float *b, int n) {
    for (int r = 0; r < n; r++) {
        for (int c = 0; c < n; c++) {
            float sum = 0.0f;
            for (int k = 0; k < n; k++)
                sum += a[r * n + k] * b[k * n + c];
            out[r * n + c] = sum;
        }
    }
}

/* ── State machine for crypto operations ── */
enum crypto_state {
    STATE_INIT = 0,
    STATE_CONTEXT_ACQUIRED,
    STATE_HASH_CREATED,
    STATE_DATA_HASHED,
    STATE_HASH_RETRIEVED,
    STATE_CLEANUP,
    STATE_ERROR
};

/* ── Helper: format bytes to hex string ── */
static void format_hex_prefix(const BYTE *bytes, int count, char *buf, int buf_size) {
    int pos = 0;
    for (int i = 0; i < count && pos < buf_size - 3; i++) {
        pos += sprintf(buf + pos, "%02x", bytes[i]);
    }
    buf[pos] = '\0';
}

/* ── Helper: resolve a single API function from a loaded library ── */
static FARPROC resolve_api(HMODULE hLib, const char *name) {
    return GetProcAddress(hLib, name);
}

/* ── Helper: run auxiliary workload ── */
static uint32_t run_auxiliary_workload(const char *input, size_t input_len) {
    /* CRC32 of input */
    uint32_t crc = aux_compute_crc32(input, input_len);

    /* Small matrix multiply: identity * identity = identity */
    float identity[16] = {
        1,0,0,0,
        0,1,0,0,
        0,0,1,0,
        0,0,0,1
    };
    float result[16];
    aux_matrix_check(result, identity, identity, 4);

    /* Verify diagonal is 1 (invariant computation) */
    int diag_ok = 1;
    for (int i = 0; i < 4; i++) {
        if (result[i * 4 + i] < 0.99f || result[i * 4 + i] > 1.01f)
            diag_ok = 0;
    }

    /* Incorporate result into checksum to avoid dead code elimination */
    if (!diag_ok) {
        crc ^= 0xDEADBEEFu;
    }
    return crc;
}

/* ── Main ── */
int main(void) {
    int exit_code = EXIT_FAILURE;
    enum crypto_state state = STATE_INIT;
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    BYTE hashBytes[SHA256_LEN];
    DWORD hashLen = SHA256_LEN;
    int hash_valid = 0;

    /* ── Dynamic API resolution ── */
    const char *dll_candidates[] = { "advapi32.dll", "advapi32.dll", NULL };
    HMODULE hAdvApi = NULL;
    PFN_CryptAcquireContextA pAcquireCtx = NULL;
    PFN_CryptCreateHash      pCreateHash = NULL;
    PFN_CryptHashData        pHashData   = NULL;
    PFN_CryptGetHashParam    pGetParam   = NULL;
    PFN_CryptDestroyHash     pDestroyH   = NULL;
    PFN_CryptReleaseContext  pReleaseCtx = NULL;

    for (int d = 0; dll_candidates[d] != NULL; d++) {
        hAdvApi = LoadLibraryA(dll_candidates[d]);
        if (hAdvApi != NULL) break;
    }

    if (hAdvApi == NULL) {
        fprintf(stderr, "[g7_04] Failed to load advapi32.dll: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    pAcquireCtx = (PFN_CryptAcquireContextA)resolve_api(hAdvApi, "CryptAcquireContextA");
    pCreateHash = (PFN_CryptCreateHash)resolve_api(hAdvApi, "CryptCreateHash");
    pHashData   = (PFN_CryptHashData)resolve_api(hAdvApi, "CryptHashData");
    pGetParam   = (PFN_CryptGetHashParam)resolve_api(hAdvApi, "CryptGetHashParam");
    pDestroyH   = (PFN_CryptDestroyHash)resolve_api(hAdvApi, "CryptDestroyHash");
    pReleaseCtx = (PFN_CryptReleaseContext)resolve_api(hAdvApi, "CryptReleaseContext");

    if (!pAcquireCtx || !pCreateHash || !pHashData || !pGetParam || !pDestroyH || !pReleaseCtx) {
        fprintf(stderr, "[g7_04] Failed to resolve one or more CryptoAPI functions.\n");
        FreeLibrary(hAdvApi);
        return EXIT_FAILURE;
    }

    /* ── State-driven crypto workflow ── */
    while (state != STATE_CLEANUP && state != STATE_ERROR) {
        switch (state) {
        case STATE_INIT:
            if (pAcquireCtx(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
                state = STATE_CONTEXT_ACQUIRED;
            } else {
                fprintf(stderr, "[g7_04] CryptAcquireContextA failed: %lu\n", GetLastError());
                state = STATE_ERROR;
            }
            break;

        case STATE_CONTEXT_ACQUIRED:
            if (pCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
                state = STATE_HASH_CREATED;
            } else {
                fprintf(stderr, "[g7_04] CryptCreateHash failed: %lu\n", GetLastError());
                state = STATE_ERROR;
            }
            break;

        case STATE_HASH_CREATED: {
            const char *data_ptr = INPUT_STR;
            DWORD data_len = (DWORD)strlen(data_ptr);
            if (pHashData(hHash, (BYTE *)data_ptr, data_len, 0)) {
                state = STATE_DATA_HASHED;
            } else {
                fprintf(stderr, "[g7_04] CryptHashData failed: %lu\n", GetLastError());
                state = STATE_ERROR;
            }
            break;
        }

        case STATE_DATA_HASHED:
            hashLen = SHA256_LEN;
            if (pGetParam(hHash, HP_HASHVAL, hashBytes, &hashLen, 0)) {
                state = STATE_HASH_RETRIEVED;
            } else {
                fprintf(stderr, "[g7_04] CryptGetHashParam failed: %lu\n", GetLastError());
                state = STATE_ERROR;
            }
            break;

        case STATE_HASH_RETRIEVED:
            /* Verify hash length */
            if (hashLen == SHA256_LEN) {
                hash_valid = 1;
            } else {
                fprintf(stderr, "[g7_04] Unexpected hash length %lu (expected %d).\n",
                        hashLen, SHA256_LEN);
            }
            state = STATE_CLEANUP;
            break;

        case STATE_ERROR:
            state = STATE_CLEANUP;
            break;

        default:
            state = STATE_ERROR;
            break;
        }
    }

    /* ── Cleanup resources ── */
    if (hHash) {
        pDestroyH(hHash);
        hHash = NULL;
    }
    if (hProv) {
        pReleaseCtx(hProv, 0);
        hProv = 0;
    }
    FreeLibrary(hAdvApi);

    /* ── Run auxiliary workload (binary layout normalization) ── */
    uint32_t aux_result = run_auxiliary_workload(INPUT_STR, strlen(INPUT_STR));
    /* Use aux_result to prevent dead-code elimination */
    if (aux_result == 0 && strlen(INPUT_STR) > 0) {
        fprintf(stderr, "[g7_04] Auxiliary workload anomaly detected.\n");
    }

    /* ── Output and proof ── */
    if (state == STATE_CLEANUP && hash_valid) {
        char hexBuf[17] = {0};
        format_hex_prefix(hashBytes, HEX_DISPLAY_LEN, hexBuf, sizeof(hexBuf));
        printf("[g7_04] SHA-256 first 8 bytes: %s\n", hexBuf);

        write_c1_proof("g7_04_sha256_hash", "CryptoAPISHA256");
        printf("[g7_04] SHA-256 benchmark PASSED. Proof written.\n");
        exit_code = EXIT_SUCCESS;
    } else {
        exit_code = EXIT_FAILURE;
    }

    return exit_code;
}
