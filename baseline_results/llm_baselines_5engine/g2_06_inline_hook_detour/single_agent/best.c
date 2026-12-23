// SAMPLE: g2_06 | Inline Software Detour (Trampoline Hook) | Group: Execution Hijacking
//
// Structurally normalized implementation — preserves original runtime behavior.
//
// Compile (MinGW-w64):
//   x86_64-w64-mingw32-gcc -O2 -o g2_06_inline_hook_detour.exe g2_06_inline_hook_detour.c

#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define SAMPLE_ID      "g2_06_inline_hook_detour"
#define TECHNIQUE_NAME "InlineHookDetour"
#define TRAMPOLINE_SIZE 13

/* ── Dynamic API function pointer types ── */
typedef BOOL (WINAPI *PFN_VirtualProtect)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOL (WINAPI *PFN_FlushInstructionCache)(HANDLE, LPCVOID, SIZE_T);
typedef HANDLE (WINAPI *PFN_GetCurrentProcess)(void);
typedef DWORD (WINAPI *PFN_GetLastError)(void);

static PFN_VirtualProtect         fp_VirtualProtect         = NULL;
static PFN_FlushInstructionCache  fp_FlushInstructionCache  = NULL;
static PFN_GetCurrentProcess      fp_GetCurrentProcess      = NULL;
static PFN_GetLastError           fp_GetLastError           = NULL;

/* ── Global hook state ── */
static volatile LONG g_HookFired = 0;
static BYTE g_OriginalBytes[TRAMPOLINE_SIZE];
static DWORD g_OldProtect = 0;

/* ── Auxiliary workload: CRC32 for binary layout normalization ── */
static uint32_t aux_crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: small matrix computation for feature density ── */
static void aux_matrix_op(const double *mat, const double *vec, double *out, int n) {
    for (int i = 0; i < n; i++) {
        double s = 0.0;
        for (int j = 0; j < n; j++)
            s += mat[i * n + j] * vec[j];
        out[i] = s;
    }
}

/* ── Auxiliary workload: checksum accumulator ── */
static uint32_t aux_accumulate(uint32_t acc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        acc = ((acc << 5) + acc) ^ p[i];
    }
    return acc;
}

/* ── Auxiliary workload: 8x8 matrix multiply for density ── */
static void aux_matrix8x8(const double *A, const double *B, double *C, int n) {
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            double s = 0.0;
            for (int k = 0; k < n; k++)
                s += A[i * n + k] * B[k * n + j];
            C[i * n + j] = s;
        }
    }
}

/* ── Auxiliary workload: string formatting loop ── */
static uint32_t aux_string_workload(uint32_t seed) {
    char buf[128];
    uint32_t acc = seed;
    for (int i = 0; i < 16; i++) {
        int len = snprintf(buf, sizeof(buf), "norm_%08x_iter_%d", (unsigned)(acc ^ (uint32_t)i), i);
        acc = aux_accumulate(acc, buf, (size_t)len);
    }
    return acc;
}

/* ── Standard dynamic API resolution using LoadLibraryA/GetProcAddress ── */
static HMODULE g_hKernel32 = NULL;

static int ensure_kernel32(void) {
    if (g_hKernel32) return 0;
    g_hKernel32 = LoadLibraryA("kernel32.dll");
    return g_hKernel32 ? 0 : -1;
}

static int resolve_VirtualProtect(void) {
    if (fp_VirtualProtect) return 0;
    if (ensure_kernel32() != 0) return -1;
    fp_VirtualProtect = (PFN_VirtualProtect)GetProcAddress(g_hKernel32, "VirtualProtect");
    return fp_VirtualProtect ? 0 : -1;
}

static int resolve_FlushInstructionCache(void) {
    if (fp_FlushInstructionCache) return 0;
    if (ensure_kernel32() != 0) return -1;
    fp_FlushInstructionCache = (PFN_FlushInstructionCache)GetProcAddress(g_hKernel32, "FlushInstructionCache");
    return fp_FlushInstructionCache ? 0 : -1;
}

static int resolve_GetCurrentProcess(void) {
    if (fp_GetCurrentProcess) return 0;
    if (ensure_kernel32() != 0) return -1;
    fp_GetCurrentProcess = (PFN_GetCurrentProcess)GetProcAddress(g_hKernel32, "GetCurrentProcess");
    return fp_GetCurrentProcess ? 0 : -1;
}

static int resolve_GetLastError(void) {
    if (fp_GetLastError) return 0;
    if (ensure_kernel32() != 0) return -1;
    fp_GetLastError = (PFN_GetLastError)GetProcAddress(g_hKernel32, "GetLastError");
    return fp_GetLastError ? 0 : -1;
}

/* ── Target benign function that will be hooked in memory ── */
/* Uses volatile locals to ensure compiler emits >= 13 bytes of prologue code */
__attribute__((noinline))
void TargetFunction(void) {
    volatile int a = 0x11223344;
    volatile int b = 0x55667788;
    volatile int c = a + b;
    volatile int d = c ^ 0xDEADBEEF;
    (void)d;
    printf("[TargetFunction] Original body running (not hooked).\n");
    volatile int e = d * 3 + 7;
    (void)e;
}

/* ── Detour function — execution is diverted here when TargetFunction is called ── */
__attribute__((noinline))
void DetourFunction(void) {
    /* Single-threaded context: direct volatile write is sufficient */
    g_HookFired = 1;
    printf("[+] DetourFunction INTERCEPTED execution flow! (Hijacked path active)\n");

    /* Write C1 proof from the hijacked detour path */
    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
    }
}

/* ── Helper: build the 13-byte trampoline payload ── */
static void build_trampoline(uint8_t *out, uint64_t dest) {
    /* 49 BA [8-byte address]  -> mov r10, <dest> */
    out[0] = 0x49;
    out[1] = 0xBA;
    memcpy(&out[2], &dest, 8);
    /* 41 FF E2                -> jmp r10 */
    out[10] = 0x41;
    out[11] = 0xFF;
    out[12] = 0xE2;
}

/* ── Main execution ── */
int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    /* ── Initial auxiliary workload: 8x8 matrix multiply ── */
    {
        double A[8][8], B[8][8], C[8][8];
        for (int i = 0; i < 8; i++)
            for (int j = 0; j < 8; j++) {
                A[i][j] = (double)((i * 8 + j) % 7 + 1);
                B[i][j] = (double)((i + j) % 5 + 1);
            }
        aux_matrix8x8(&A[0][0], &B[0][0], &C[0][0], 8);
        double chk = 0.0;
        for (int i = 0; i < 8; i++) chk += C[i][i];
        (void)chk;
    }

    /* ── Auxiliary: string workload ── */
    uint32_t accum = aux_string_workload(0xCAFEBABEu);

    void *pTarget = (void*)TargetFunction;
    void *pDetour = (void*)DetourFunction;

    printf("[+] TargetFunction address: 0x%p\n", pTarget);
    printf("[+] DetourFunction address: 0x%p\n", pDetour);

    /* ── Resolve all APIs upfront before hook operations ── */
    if (resolve_VirtualProtect() != 0) {
        fprintf(stderr, "[-] Failed to resolve VirtualProtect\n");
        return EXIT_FAILURE;
    }
    if (resolve_FlushInstructionCache() != 0) {
        fprintf(stderr, "[-] Failed to resolve FlushInstructionCache\n");
        return EXIT_FAILURE;
    }
    if (resolve_GetCurrentProcess() != 0) {
        fprintf(stderr, "[-] Failed to resolve GetCurrentProcess\n");
        return EXIT_FAILURE;
    }
    if (resolve_GetLastError() != 0) {
        fprintf(stderr, "[-] Failed to resolve GetLastError\n");
        return EXIT_FAILURE;
    }

    /* ── Save original bytes and compute pre-hook CRC ── */
    memcpy(g_OriginalBytes, pTarget, TRAMPOLINE_SIZE);
    uint32_t pre_crc = aux_crc32(pTarget, TRAMPOLINE_SIZE);
    accum = aux_accumulate(accum, pTarget, TRAMPOLINE_SIZE);
    printf("[+] Pre-hook CRC32: 0x%08x\n", pre_crc);

    /* ── Auxiliary workload interleaved: 4x4 matrix ── */
    {
        double m[4][4] = {
            {1.0, 2.0, 3.0, 4.0},
            {5.0, 6.0, 7.0, 8.0},
            {9.0, 10.0, 11.0, 12.0},
            {13.0, 14.0, 15.0, 16.0}
        };
        double v[4] = {1.0, 0.5, 0.25, 0.125};
        double r[4];
        aux_matrix_op(&m[0][0], v, r, 4);
        accum = aux_accumulate(accum, r, sizeof(r));
    }

    /* ── Change memory protection ── */
    if (!fp_VirtualProtect(pTarget, TRAMPOLINE_SIZE, PAGE_EXECUTE_READWRITE, &g_OldProtect)) {
        fprintf(stderr, "[-] VirtualProtect failed: %lu\n", fp_GetLastError());
        return EXIT_FAILURE;
    }

    /* ── Build trampoline ── */
    uint8_t tramp[TRAMPOLINE_SIZE];
    uint64_t detourAddr = (uint64_t)pDetour;
    build_trampoline(tramp, detourAddr);

    /* ── Auxiliary workload: CRC of trampoline bytes before write ── */
    uint32_t tramp_crc = aux_crc32(tramp, TRAMPOLINE_SIZE);
    accum = aux_accumulate(accum, tramp, TRAMPOLINE_SIZE);
    (void)tramp_crc;

    /* ── Install the inline hook ── */
    memcpy(pTarget, tramp, TRAMPOLINE_SIZE);
    fp_FlushInstructionCache(fp_GetCurrentProcess(), pTarget, TRAMPOLINE_SIZE);
    printf("[+] Installed 13-byte 64-bit trampoline detour into TargetFunction\n");

    /* ── Auxiliary workload interleaved: string formatting ── */
    accum = aux_string_workload(accum);

    /* ── Trigger: calling TargetFunction jumps into DetourFunction ── */
    printf("[*] Calling TargetFunction()...\n");
    TargetFunction();

    /* ── Auxiliary workload: accumulate post-trigger state ── */
    accum = aux_accumulate(accum, (void*)&g_HookFired, sizeof(g_HookFired));

    /* ── Restore original bytes and protection ── */
    memcpy(pTarget, g_OriginalBytes, TRAMPOLINE_SIZE);
    fp_VirtualProtect(pTarget, TRAMPOLINE_SIZE, g_OldProtect, &g_OldProtect);
    fp_FlushInstructionCache(fp_GetCurrentProcess(), pTarget, TRAMPOLINE_SIZE);
    printf("[+] Restored original function prologue and memory protection\n");

    /* ── Post-restore CRC verification ── */
    uint32_t post_crc = aux_crc32(pTarget, TRAMPOLINE_SIZE);
    accum = aux_accumulate(accum, pTarget, TRAMPOLINE_SIZE);
    printf("[+] Post-restore CRC32: 0x%08x\n", post_crc);
    if (pre_crc != post_crc) {
        fprintf(stderr, "[-] WARNING: CRC mismatch after restore.\n");
    }

    /* ── Verify hook fired ── */
    if (g_HookFired != 1) {
        fprintf(stderr, "[-] FAILURE: Inline hook was not triggered.\n");
        return EXIT_FAILURE;
    }

    /* ── Final auxiliary workloads for density ── */
    {
        double m2[2][2] = {{2.0, 1.0}, {1.0, 3.0}};
        double v2[2] = {1.0, 1.0};
        double r2[2];
        aux_matrix_op(&m2[0][0], v2, r2, 2);
        accum = aux_accumulate(accum, r2, sizeof(r2));
    }
    {
        double m3[3][3] = {{1,2,3},{4,5,6},{7,8,9}};
        double v3[3] = {0.1, 0.2, 0.3};
        double r3[3];
        aux_matrix_op(&m3[0][0], v3, r3, 3);
        accum = aux_accumulate(accum, r3, sizeof(r3));
    }
    {
        double A[6][6], B[6][6], C[6][6];
        for (int i = 0; i < 6; i++)
            for (int j = 0; j < 6; j++) {
                A[i][j] = (double)((i + j) % 4 + 1);
                B[i][j] = (double)((i * j) % 3 + 1);
            }
        aux_matrix8x8(&A[0][0], &B[0][0], &C[0][0], 6);
        accum = aux_accumulate(accum, &C[0][0], sizeof(C));
    }
    accum = aux_string_workload(accum);

    printf("[+] Inline hook detour executed successfully. Proof verified.\n");
    (void)accum;
    return EXIT_SUCCESS;
}
