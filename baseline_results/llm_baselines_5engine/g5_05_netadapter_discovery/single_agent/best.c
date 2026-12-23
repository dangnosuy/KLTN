// SAMPLE: g5_05 | NetAdapterDiscovery | Group: Recon & In-Memory Scraping
// Technique: Network Adapter Discovery via GetAdaptersInfo (IP Helper API)
// Compile: x86_64-w64-mingw32-gcc -O2 -o g5_05_netadapter_discovery.exe g5_05_netadapter_discovery.c -liphlpapi

#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

/* ── Auxiliary workload: CRC32 checksum over adapter description data ── */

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

static uint32_t aux_compute_checksum(const char *data, size_t len) {
    aux_build_crc32_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = aux_crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: small matrix-vector multiply for layout normalization ── */

static void aux_matrix_vector_multiply(const double *mat, const double *vec,
                                       double *result, int rows, int cols) {
    for (int r = 0; r < rows; r++) {
        double sum = 0.0;
        for (int c = 0; c < cols; c++) {
            sum += mat[r * cols + c] * vec[c];
        }
        result[r] = sum;
    }
}

/* ── Dynamic API resolution via LoadLibraryA / GetProcAddress ── */

typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);

static PFN_GetAdaptersInfo resolve_GetAdaptersInfo(void) {
    const char *dll_candidates[] = { "iphlpapi.dll", "IPHLPAPI.DLL", "iphlpapi" };
    HMODULE hLib = NULL;
    for (int i = 0; i < 3; i++) {
        hLib = LoadLibraryA(dll_candidates[i]);
        if (hLib) break;
    }
    if (!hLib) return NULL;

    const char *func_name = "GetAdaptersInfo";
    PFN_GetAdaptersInfo pFn = (PFN_GetAdaptersInfo)(void*)GetProcAddress(hLib, func_name);
    /* Note: we do NOT FreeLibrary here because the function pointer must remain valid */
    return pFn;
}

/* ── State machine for adapter enumeration phases ── */

enum enum_state {
    STATE_ALLOCATE_INITIAL = 0,
    STATE_QUERY_FIRST_PASS,
    STATE_CHECK_OVERFLOW,
    STATE_REALLOCATE,
    STATE_QUERY_SECOND_PASS,
    STATE_VALIDATE_RESULT,
    STATE_WALK_ADAPTERS,
    STATE_COMPUTE_CHECKSUM,
    STATE_BUILD_TECHNIQUE,
    STATE_WRITE_PROOF,
    STATE_DONE,
    STATE_ERROR
};

/* ── Main entry point with restructured control flow ── */

int main(void) {
    /* Dynamic API resolution */
    PFN_GetAdaptersInfo pGetAdaptersInfo = resolve_GetAdaptersInfo();
    if (!pGetAdaptersInfo) {
        fprintf(stderr, "[g5_05] Failed to resolve GetAdaptersInfo dynamically\n");
        return EXIT_FAILURE;
    }

    /* State machine variables */
    enum enum_state state = STATE_ALLOCATE_INITIAL;
    ULONG ulOutBufLen = 0;
    IP_ADAPTER_INFO *pAdapterInfo = NULL;
    DWORD dwRetVal = NO_ERROR;
    int adapter_count = 0;
    int rc = 0;

    /* Auxiliary workload: prepare matrix data for layout normalization */
    double mat_a[4] = { 1.5, 2.3, 3.1, 4.7 };
    double vec_b[2] = { 1.0, 2.0 };
    double vec_result[2] = { 0.0 };
    aux_matrix_vector_multiply(mat_a, vec_b, vec_result, 2, 2);

    /* Checksum accumulator for adapter descriptions */
    uint32_t desc_checksum = 0;
    char desc_accum[1024];
    memset(desc_accum, 0, sizeof(desc_accum));
    size_t desc_accum_len = 0;

    /* State dispatch loop */
    while (state != STATE_DONE && state != STATE_ERROR) {
        switch (state) {

        case STATE_ALLOCATE_INITIAL:
            ulOutBufLen = sizeof(IP_ADAPTER_INFO);
            pAdapterInfo = (IP_ADAPTER_INFO *)malloc(ulOutBufLen);
            if (!pAdapterInfo) {
                fprintf(stderr, "[g5_05] malloc failed\n");
                state = STATE_ERROR;
            } else {
                state = STATE_QUERY_FIRST_PASS;
            }
            break;

        case STATE_QUERY_FIRST_PASS:
            dwRetVal = pGetAdaptersInfo(pAdapterInfo, &ulOutBufLen);
            state = STATE_CHECK_OVERFLOW;
            break;

        case STATE_CHECK_OVERFLOW:
            if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
                state = STATE_REALLOCATE;
            } else {
                state = STATE_VALIDATE_RESULT;
            }
            break;

        case STATE_REALLOCATE: {
            free(pAdapterInfo);
            pAdapterInfo = (IP_ADAPTER_INFO *)malloc(ulOutBufLen);
            if (!pAdapterInfo) {
                fprintf(stderr, "[g5_05] malloc (resize) failed\n");
                state = STATE_ERROR;
            } else {
                state = STATE_QUERY_SECOND_PASS;
            }
            break;
        }

        case STATE_QUERY_SECOND_PASS:
            dwRetVal = pGetAdaptersInfo(pAdapterInfo, &ulOutBufLen);
            state = STATE_VALIDATE_RESULT;
            break;

        case STATE_VALIDATE_RESULT:
            if (dwRetVal != NO_ERROR) {
                fprintf(stderr, "[g5_05] GetAdaptersInfo failed: %lu\n", dwRetVal);
                free(pAdapterInfo);
                state = STATE_ERROR;
            } else {
                state = STATE_WALK_ADAPTERS;
            }
            break;

        case STATE_WALK_ADAPTERS: {
            IP_ADAPTER_INFO *pCurrent = pAdapterInfo;
            while (pCurrent) {
                fprintf(stderr, "[g5_05] Adapter #%d: %s | IP: %s\n",
                        adapter_count + 1,
                        pCurrent->Description,
                        pCurrent->IpAddressList.IpAddress.String);

                /* Accumulate description data for checksum computation */
                size_t desc_len = strlen(pCurrent->Description);
                if (desc_accum_len + desc_len + 1 < sizeof(desc_accum)) {
                    memcpy(desc_accum + desc_accum_len, pCurrent->Description, desc_len);
                    desc_accum_len += desc_len;
                    desc_accum[desc_accum_len++] = '|';
                }

                adapter_count++;
                pCurrent = pCurrent->Next;
            }
            free(pAdapterInfo);
            state = STATE_COMPUTE_CHECKSUM;
            break;
        }

        case STATE_COMPUTE_CHECKSUM:
            /* Run auxiliary checksum on accumulated adapter descriptions */
            if (desc_accum_len > 0) {
                desc_checksum = aux_compute_checksum(desc_accum, desc_accum_len);
            }
            fprintf(stderr, "[g5_05] Total adapters found: %d (desc_crc: %08x)\n",
                    adapter_count, desc_checksum);
            state = STATE_BUILD_TECHNIQUE;
            break;

        case STATE_BUILD_TECHNIQUE:
            if (adapter_count < 1) {
                fprintf(stderr, "[g5_05] No network adapters found — aborting proof write\n");
                state = STATE_ERROR;
            } else {
                state = STATE_WRITE_PROOF;
            }
            break;

        case STATE_WRITE_PROOF: {
            char technique[64];
            snprintf(technique, sizeof(technique), "NetAdapterDiscovery_N%d", adapter_count);

            rc = write_c1_proof("g5_05_netadapter_discovery", technique);
            if (rc != 0) {
                fprintf(stderr, "[g5_05] write_c1_proof failed: %d\n", rc);
                state = STATE_ERROR;
            } else {
                fprintf(stderr, "[g5_05] Proof written — %s\n", technique);
                state = STATE_DONE;
            }
            break;
        }

        default:
            state = STATE_ERROR;
            break;
        }
    }

    /* Use auxiliary computation result to prevent dead-code elimination */
    if (vec_result[0] < 0.0 || vec_result[1] < 0.0) {
        /* This branch should never execute with valid inputs; serves as invariant check */
        fprintf(stderr, "[g5_05] Internal invariant violation in auxiliary computation\n");
    }

    return (state == STATE_DONE) ? EXIT_SUCCESS : EXIT_FAILURE;
}
