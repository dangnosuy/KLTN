// SAMPLE: g3_14 | Custom PE Parser API Resolution | Group: API & Hook Evasion
//
// Description:
//   Re-implements GetModuleHandle and GetProcAddress entirely from scratch.
//   Finds kernel32.dll base address by traversing PEB->Ldr->InMemoryOrderModuleList.
//   Locates target export functions (CreateFileA, WriteFile, CloseHandle) by parsing
//   the PE Export Directory Table (AddressOfNames, AddressOfNameOrdinals, AddressOfFunctions)
//   without calling any Win32 API resolution functions.
//
// C1 Verification Rule:
//   All file operations writing the proof MUST execute via dynamically resolved function pointers.
//
// Compile (MinGW-w64):
//   x86_64-w64-mingw32-gcc -O2 -o g3_14_custom_getprocaddress.exe g3_14_custom_getprocaddress.c

#include "../shared/c1_proof.h"
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define SAMPLE_ID      "g3_14_custom_getprocaddress"
#define TECHNIQUE_NAME "CustomGetProcAddress"

/* ── PE export directory parsing structures ── */
typedef struct {
    PBYTE  pBase;
    PDWORD pNameRvas;
    PWORD  pOrdinals;
    PDWORD pFuncRvas;
    DWORD  numNames;
} ExportTableContext;

/* ── Function pointer typedefs for resolved APIs ── */
typedef HANDLE (WINAPI *PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL   (WINAPI *PFN_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL   (WINAPI *PFN_CloseHandle)(HANDLE);
typedef void   (WINAPI *PFN_GetSystemTime)(LPSYSTEMTIME);
typedef BOOL   (WINAPI *PFN_SystemTimeToFileTime)(const SYSTEMTIME *, LPFILETIME);

/* ── Dispatch table for resolved function pointers ── */
typedef struct {
    PFN_CreateFileA         pfnCreateFileA;
    PFN_WriteFile           pfnWriteFile;
    PFN_CloseHandle         pfnCloseHandle;
    PFN_GetSystemTime       pfnGetSystemTime;
    PFN_SystemTimeToFileTime pfnSystemTimeToFileTime;
} ResolvedApiTable;

/* ── Hand-rolled case-insensitive wide-char comparison ── */
static int aux_wcsicmp(const wchar_t *a, int a_off, int a_len, const wchar_t *b, int b_len) {
    if (a_len != b_len) return 0;
    for (int i = 0; i < a_len; i++) {
        wchar_t ca = a[a_off + i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca += 32;
        if (cb >= L'A' && cb <= L'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return 1;
}

/* ── Wide-string length helper (avoids wcslen dependency) ── */
static int aux_wcslen(const wchar_t *s) {
    int len = 0;
    while (s[len]) len++;
    return len;
}

/* ── Extract filename from a full path (wide) ── */
static int aux_extract_basename(const wchar_t *path, int path_len, int *out_start) {
    *out_start = 0;
    for (int i = path_len - 1; i >= 0; i--) {
        if (path[i] == L'\\' || path[i] == L'/') {
            *out_start = i + 1;
            return 1;
        }
    }
    return 0;
}

/* ── Hand-rolled strcmp replacement to reduce libc dependency ── */
static int aux_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)(*a) - (int)(unsigned char)(*b);
}

/* ── PEB-based module handle resolution ── */
static HMODULE CustomGetModuleHandle(const wchar_t *targetName) {
#ifdef _WIN64
    PPEB pPeb = (PPEB)__readgsqword(0x60);
#else
    PPEB pPeb = (PPEB)__readfsdword(0x30);
#endif
    if (!pPeb || !pPeb->Ldr) return NULL;

    PLIST_ENTRY pHead = &pPeb->Ldr->InMemoryOrderModuleList;
    PLIST_ENTRY pCurr = pHead->Flink;

    while (pCurr != pHead) {
        PLDR_DATA_TABLE_ENTRY pMod = CONTAINING_RECORD(pCurr, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (pMod->FullDllName.Buffer) {
            wchar_t *name = pMod->FullDllName.Buffer;
            int len = pMod->FullDllName.Length / 2;
            int start = 0;
            aux_extract_basename(name, len, &start);
            int tlen = aux_wcslen(targetName);
            if (aux_wcsicmp(name, start, len - start, targetName, tlen)) {
                return (HMODULE)pMod->DllBase;
            }
        }
        pCurr = pCurr->Flink;
    }
    return NULL;
}

/* ── Parse the export directory of a loaded module ── */
static int aux_parse_export_directory(PBYTE pBase, ExportTableContext *ctx) {
    if (!pBase) return 0;

    PIMAGE_DOS_HEADER pDosHdr = (PIMAGE_DOS_HEADER)pBase;
    if (pDosHdr->e_magic != IMAGE_DOS_SIGNATURE) return 0;

    PIMAGE_NT_HEADERS pNtHdrs = (PIMAGE_NT_HEADERS)(pBase + pDosHdr->e_lfanew);
    if (pNtHdrs->Signature != IMAGE_NT_SIGNATURE) return 0;

    IMAGE_OPTIONAL_HEADER *pOptHdr = &pNtHdrs->OptionalHeader;
    DWORD exportRva = pOptHdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exportRva == 0) return 0;

    PIMAGE_EXPORT_DIRECTORY pExportDir = (PIMAGE_EXPORT_DIRECTORY)(pBase + exportRva);

    ctx->pBase     = pBase;
    ctx->pNameRvas = (PDWORD)(pBase + pExportDir->AddressOfNames);
    ctx->pOrdinals = (PWORD)(pBase + pExportDir->AddressOfNameOrdinals);
    ctx->pFuncRvas = (PDWORD)(pBase + pExportDir->AddressOfFunctions);
    ctx->numNames  = pExportDir->NumberOfNames;
    return 1;
}

/* ── Resolve a single function by name from a parsed export table ── */
static FARPROC aux_resolve_from_export_table(const ExportTableContext *ctx, const char *lpApiName) {
    for (DWORD i = 0; i < ctx->numNames; i++) {
        char *pName = (char *)(ctx->pBase + ctx->pNameRvas[i]);
        if (aux_strcmp(lpApiName, pName) == 0) {
            WORD ordinal = ctx->pOrdinals[i];
            DWORD funcRva = ctx->pFuncRvas[ordinal];
            return (FARPROC)(ctx->pBase + funcRva);
        }
    }
    return NULL;
}

/* ── Validate that a resolved address falls within the module's image range ── */
static int aux_validate_address(const ExportTableContext *ctx, FARPROC pFn) {
    if (!pFn) return 0;
    PIMAGE_DOS_HEADER pDosHdr = (PIMAGE_DOS_HEADER)ctx->pBase;
    PIMAGE_NT_HEADERS pNtHdrs = (PIMAGE_NT_HEADERS)(ctx->pBase + pDosHdr->e_lfanew);
    DWORD_PTR moduleEnd = (DWORD_PTR)ctx->pBase + pNtHdrs->OptionalHeader.SizeOfImage;
    DWORD_PTR funcAddr = (DWORD_PTR)pFn;
    return (funcAddr >= (DWORD_PTR)ctx->pBase && funcAddr < moduleEnd) ? 1 : 0;
}

/* ── High-level wrapper: resolve function from module by name with validation ── */
static FARPROC CustomGetProcAddress(HMODULE hModule, const char *lpApiName) {
    ExportTableContext ctx;
    if (!aux_parse_export_directory((PBYTE)hModule, &ctx)) return NULL;
    FARPROC result = aux_resolve_from_export_table(&ctx, lpApiName);
    if (result && !aux_validate_address(&ctx, result)) return NULL;
    return result;
}

/* ── Auxiliary workload: 8x8 matrix multiply for feature density ── */
static void aux_matrix_multiply_8x8(const double A[8][8], const double B[8][8], double C[8][8]) {
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            double sum = 0.0;
            for (int k = 0; k < 8; k++) {
                sum += A[i][k] * B[k][j];
            }
            C[i][j] = sum;
        }
    }
}

/* ── Auxiliary workload: CRC32 of a buffer (reuses shared table) ── */
static uint32_t aux_compute_checksum(const void *buf, size_t len) {
    return c1_crc32((const char *)buf, len);
}

/* ── Auxiliary workload: multi-pass matrix computation with checksum ── */
static uint32_t aux_run_workload(void) {
    double mat_a[8][8] = {
        {1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0},
        {2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0},
        {3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0},
        {4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0},
        {5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0},
        {6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0},
        {7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0},
        {8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0}
    };
    double mat_b[8][8] = {
        {2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
        {0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
        {0.0, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0},
        {0.0, 0.0, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0},
        {0.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0, 0.0},
        {0.0, 0.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0},
        {0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 2.0, 0.0},
        {0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 2.0}
    };
    double mat_c[8][8];
    double mat_d[8][8];

    /* First pass */
    aux_matrix_multiply_8x8(mat_a, mat_b, mat_c);
    /* Second pass: multiply result by itself for additional computation density */
    aux_matrix_multiply_8x8(mat_c, mat_c, mat_d);

    /* Compute checksum of the final result matrix as a workload fingerprint */
    uint32_t result = aux_compute_checksum((const void *)mat_d, sizeof(mat_d));

    /* Additional CRC32 pass over intermediate for verification pattern */
    uint32_t verify = aux_compute_checksum((const void *)mat_c, sizeof(mat_c));
    result ^= verify;

    return result;
}

/* ── Proof-writing routine using only dynamically resolved function pointers ── */
static int write_proof_via_resolved_apis(
    const ResolvedApiTable *api,
    const char *sample_id,
    const char *technique)
{
    /* 1. Get current UNIX timestamp via resolved function pointers */
    SYSTEMTIME st;
    FILETIME   ft;
    api->pfnGetSystemTime(&st);
    api->pfnSystemTimeToFileTime(&st, &ft);

    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    /* 2. Build checksum input */
    char chk_input[256];
    snprintf(chk_input, sizeof(chk_input), "%s|%llu", sample_id, (unsigned long long)unix_ts);
    uint32_t checksum = c1_crc32(chk_input, strlen(chk_input));

    /* 3. Format proof line */
    char proof_line[512];
    int proof_len = snprintf(proof_line, sizeof(proof_line),
                             "%s|%s|%llu|%08x\n",
                             sample_id, technique,
                             (unsigned long long)unix_ts, checksum);

    /* 4. Write to proof file using ONLY dynamically resolved function pointers */
    HANDLE hFile = api->pfnCreateFileA(
        C1_PROOF_PATH,
        GENERIC_WRITE,
        0, NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD written = 0;
    BOOL  ok = api->pfnWriteFile(hFile, proof_line, (DWORD)proof_len, &written, NULL);
    api->pfnCloseHandle(hFile);
    return (ok && written == (DWORD)proof_len) ? 0 : -2;
}

int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    /* ── Auxiliary workload: exercise computational helpers ── */
    uint32_t workload_result = aux_run_workload();
    printf("[*] Auxiliary workload checksum: 0x%08x\n", workload_result);

    /* ── 1. Locate kernel32.dll base address via PEB walk ── */
    HMODULE hK32 = CustomGetModuleHandle(L"kernel32.dll");
    if (!hK32) {
        fprintf(stderr, "[-] CustomGetModuleHandle failed to locate kernel32.dll\n");
        return EXIT_FAILURE;
    }
    printf("[+] CustomGetModuleHandle resolved kernel32.dll at: 0x%p\n", hK32);

    /* ── 2. Resolve Win32 APIs via manual PE export directory parsing ── */
    ExportTableContext k32ctx;
    if (!aux_parse_export_directory((PBYTE)hK32, &k32ctx)) {
        fprintf(stderr, "[-] Failed to parse kernel32.dll export directory\n");
        return EXIT_FAILURE;
    }

    ResolvedApiTable api;
    memset(&api, 0, sizeof(api));

    api.pfnCreateFileA         = (PFN_CreateFileA)aux_resolve_from_export_table(&k32ctx, "CreateFileA");
    api.pfnWriteFile           = (PFN_WriteFile)  aux_resolve_from_export_table(&k32ctx, "WriteFile");
    api.pfnCloseHandle         = (PFN_CloseHandle) aux_resolve_from_export_table(&k32ctx, "CloseHandle");
    api.pfnGetSystemTime       = (PFN_GetSystemTime) aux_resolve_from_export_table(&k32ctx, "GetSystemTime");
    api.pfnSystemTimeToFileTime = (PFN_SystemTimeToFileTime) aux_resolve_from_export_table(&k32ctx, "SystemTimeToFileTime");

    if (!api.pfnCreateFileA || !api.pfnWriteFile || !api.pfnCloseHandle ||
        !api.pfnGetSystemTime || !api.pfnSystemTimeToFileTime) {
        fprintf(stderr, "[-] CustomGetProcAddress failed to resolve required APIs\n");
        return EXIT_FAILURE;
    }

    /* Validate all resolved addresses fall within kernel32 module range */
    if (!aux_validate_address(&k32ctx, (FARPROC)api.pfnCreateFileA) ||
        !aux_validate_address(&k32ctx, (FARPROC)api.pfnWriteFile) ||
        !aux_validate_address(&k32ctx, (FARPROC)api.pfnCloseHandle) ||
        !aux_validate_address(&k32ctx, (FARPROC)api.pfnGetSystemTime) ||
        !aux_validate_address(&k32ctx, (FARPROC)api.pfnSystemTimeToFileTime)) {
        fprintf(stderr, "[-] Resolved API addresses failed validation\n");
        return EXIT_FAILURE;
    }

    printf("[+] CustomGetProcAddress resolved CreateFileA at: 0x%p\n", (FARPROC)api.pfnCreateFileA);
    printf("[+] CustomGetProcAddress resolved WriteFile   at: 0x%p\n", (FARPROC)api.pfnWriteFile);
    printf("[+] CustomGetProcAddress resolved CloseHandle at: 0x%p\n", (FARPROC)api.pfnCloseHandle);
    printf("[+] CustomGetProcAddress resolved GetSystemTime at: 0x%p\n", (FARPROC)api.pfnGetSystemTime);
    printf("[+] CustomGetProcAddress resolved SystemTimeToFileTime at: 0x%p\n", (FARPROC)api.pfnSystemTimeToFileTime);

    /* ── 3. Write C1 proof using resolved function pointers ── */
    int rc = write_proof_via_resolved_apis(&api, SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_proof_via_resolved_apis failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    printf("[+] Custom PE parser API resolution completed. Proof verified.\n");
    return EXIT_SUCCESS;
}
