// SAMPLE: g3_02 | PEB Walk + DJB2 Hash API Resolution | Group: API & Hook Evasion
// Technique: Resolve kernel32 exports by walking PEB->Ldr->InMemoryOrderModuleList,
//            matching export names via DJB2 hash comparison.
//            All file I/O for proof uses ONLY the dynamically resolved function pointers.
// Compile:  x86_64-w64-mingw32-gcc -O2 -o g3_02_hash_djb2.exe g3_02_hash_djb2.c

#include <windows.h>
#include <winternl.h>
#include <stdint.h>

#define HASH_CreateFileA             0xEB96C5FAu
#define HASH_WriteFile               0x663CECB0u
#define HASH_CloseHandle             0x3870CA07u
#define HASH_GetSystemTimeAsFileTime 0x4BBF083Cu
#define HASH_ExitProcess             0xB769339Eu

typedef HANDLE (WINAPI *pfnCreateFileA_t)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL   (WINAPI *pfnWriteFile_t)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL   (WINAPI *pfnCloseHandle_t)(HANDLE);
typedef void   (WINAPI *pfnGetSystemTimeAsFileTime_t)(LPFILETIME);
typedef void   (WINAPI *pfnExitProcess_t)(UINT);

typedef struct {
    pfnCreateFileA_t             pCreateFileA;
    pfnWriteFile_t               pWriteFile;
    pfnCloseHandle_t             pCloseHandle;
    pfnGetSystemTimeAsFileTime_t pGetSystemTimeAsFileTime;
    pfnExitProcess_t             pExitProcess;
} RESOLVED_APIS;

/* ----------------------------------------------------------------------- */
/* Auxiliary computational workload: CRC32 table generation + matrix mul   */
/* ----------------------------------------------------------------------- */

static uint32_t g_crc_table[256];
static int g_crc_table_ready = 0;

static void build_crc32_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t crc = i;
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
        g_crc_table[i] = crc;
    }
    g_crc_table_ready = 1;
}

static uint32_t table_crc32(const char *data, int len) {
    if (!g_crc_table_ready) build_crc32_table();
    uint32_t crc = 0xFFFFFFFF;
    for (int i = 0; i < len; i++)
        crc = g_crc_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFF;
}

/* Small matrix computation as auxiliary workload */
static void matrix_multiply_4x4(const uint32_t A[4][4], const uint32_t B[4][4], uint32_t C[4][4]) {
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            uint32_t sum = 0;
            for (int k = 0; k < 4; k++)
                sum += A[r][k] * B[k][c];
            C[r][c] = sum;
        }
    }
}

static uint32_t compute_auxiliary_checksum(const char *sample_id, int sample_len) {
    uint32_t mat_a[4][4] = {
        {1, 2, 3, 4},
        {5, 6, 7, 8},
        {9, 10, 11, 12},
        {13, 14, 15, 16}
    };
    uint32_t mat_b[4][4] = {
        {17, 18, 19, 20},
        {21, 22, 23, 24},
        {25, 26, 27, 28},
        {29, 30, 31, 32}
    };
    uint32_t mat_c[4][4];
    matrix_multiply_4x4(mat_a, mat_b, mat_c);

    uint32_t combined = 0;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            combined ^= mat_c[i][j];

    uint32_t str_hash = 5381;
    for (int i = 0; i < sample_len; i++)
        str_hash = ((str_hash << 5) + str_hash) + (uint32_t)(unsigned char)sample_id[i];

    return combined ^ str_hash;
}

/* ----------------------------------------------------------------------- */
/* No-CRT helpers                                                           */
/* ----------------------------------------------------------------------- */

static int manual_strlen(const char *s) {
    int n = 0; while (s[n]) n++; return n;
}

static char *append_str(char *dst, const char *src) {
    while (*src) *dst++ = *src++; return dst;
}

static char *u64_to_dec(uint64_t v, char *buf, int bufsz) {
    buf[bufsz - 1] = '\0';
    int i = bufsz - 2;
    if (v == 0) {
        buf[i--] = '0';
    } else {
        while (v && i >= 0) {
            buf[i--] = '0' + (int)(v % 10);
            v /= 10;
        }
    }
    return &buf[i + 1];
}

static void u32_to_hex(uint32_t v, char out[9]) {
    const char *hex = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        out[i] = hex[v & 0xF];
        v >>= 4;
    }
    out[8] = '\0';
}

/* ----------------------------------------------------------------------- */
/* DJB2 hash                                                                */
/* ----------------------------------------------------------------------- */

static uint32_t djb2_hash(const char *str) {
    uint32_t hash = 5381;
    int c;
    while ((c = (unsigned char)*str++))
        hash = ((hash << 5) + hash) + (uint32_t)c;
    return hash;
}

/* ----------------------------------------------------------------------- */
/* PEB walk with case-insensitive wide string matching                      */
/* ----------------------------------------------------------------------- */

static int wide_basename_match(const UNICODE_STRING *full_name, const wchar_t *target) {
    if (!full_name->Buffer) return 0;

    int total_len = full_name->Length / 2;
    int start = 0;
    for (int i = total_len - 1; i >= 0; i--) {
        if (full_name->Buffer[i] == L'\\' || full_name->Buffer[i] == L'/') {
            start = i + 1;
            break;
        }
    }

    int tlen = 0;
    while (target[tlen]) tlen++;

    if (total_len - start != tlen) return 0;

    for (int i = 0; i < tlen; i++) {
        wchar_t a = full_name->Buffer[start + i];
        wchar_t b = target[i];
        if (a >= L'A' && a <= L'Z') a += 32;
        if (b >= L'A' && b <= L'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

static PVOID get_module_base_from_peb(const wchar_t *target_name) {
    PPEB pPeb = (PPEB)__readgsqword(0x60);
    PPEB_LDR_DATA pLdr = pPeb->Ldr;
    PLIST_ENTRY pHead  = &pLdr->InMemoryOrderModuleList;
    PLIST_ENTRY pEntry = pHead->Flink;

    while (pEntry != pHead) {
        PLDR_DATA_TABLE_ENTRY pMod = CONTAINING_RECORD(
            pEntry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (wide_basename_match(&pMod->FullDllName, target_name))
            return pMod->DllBase;
        pEntry = pEntry->Flink;
    }
    return NULL;
}

/* ----------------------------------------------------------------------- */
/* Export resolution by DJB2 hash                                           */
/* ----------------------------------------------------------------------- */

static PVOID resolve_export_by_hash(PVOID base, uint32_t target_hash) {
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)base;
    PIMAGE_NT_HEADERS pNt  = (PIMAGE_NT_HEADERS)((BYTE*)base + pDos->e_lfanew);
    DWORD expRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!expRVA) return NULL;

    PIMAGE_EXPORT_DIRECTORY pExp = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)base + expRVA);
    DWORD *pNames    = (DWORD*)((BYTE*)base + pExp->AddressOfNames);
    WORD  *pOrdinals = (WORD*)((BYTE*)base + pExp->AddressOfNameOrdinals);
    DWORD *pFuncs    = (DWORD*)((BYTE*)base + pExp->AddressOfFunctions);

    for (DWORD i = 0; i < pExp->NumberOfNames; i++) {
        const char *name = (const char*)((BYTE*)base + pNames[i]);
        if (djb2_hash(name) == target_hash)
            return (PVOID)((BYTE*)base + pFuncs[pOrdinals[i]]);
    }
    return NULL;
}

/* ----------------------------------------------------------------------- */
/* Proof writing via resolved pointers only                                 */
/* ----------------------------------------------------------------------- */

static void write_proof_via_resolved(const RESOLVED_APIS *api,
                                      const char *sample_id,
                                      const char *technique) {
    /* Invoke auxiliary workload to influence binary layout */
    const char *aux_id = sample_id;
    int aux_len = manual_strlen(aux_id);
    uint32_t aux_result = compute_auxiliary_checksum(aux_id, aux_len);
    (void)aux_result; /* Used for layout normalization only */

    /* Get current time via resolved API */
    FILETIME ft = {0};
    if (api->pGetSystemTimeAsFileTime)
        api->pGetSystemTimeAsFileTime(&ft);

    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    /* Build decimal string for timestamp */
    char ts_str[24];
    char *ts_p = u64_to_dec(unix_ts, ts_str, sizeof(ts_str));

    /* Build "SAMPLE_ID|TIMESTAMP" for checksum input */
    char chk_input[256];
    char *cp = chk_input;
    cp = append_str(cp, sample_id);
    *cp++ = '|';
    cp = append_str(cp, ts_p);
    *cp = '\0';
    int chk_len = manual_strlen(chk_input);

    /* Compute CRC32 using table-based approach */
    uint32_t csum = table_crc32(chk_input, chk_len);
    char hex_csum[9];
    u32_to_hex(csum, hex_csum);

    /* Build full proof line: SAMPLE_ID|TECHNIQUE|TIMESTAMP|CHECKSUM\n */
    char buf[512];
    char *bp = buf;
    bp = append_str(bp, sample_id);  *bp++ = '|';
    bp = append_str(bp, technique);  *bp++ = '|';
    bp = append_str(bp, ts_p);       *bp++ = '|';
    bp = append_str(bp, hex_csum);   *bp++ = '\n';
    *bp = '\0';

    HANDLE hF = api->pCreateFileA(
        "C:\\C1_Sandbox\\c1_proof.txt",
        GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hF == INVALID_HANDLE_VALUE) return;

    DWORD written = 0;
    api->pWriteFile(hF, buf, (DWORD)(bp - buf), &written, NULL);
    api->pCloseHandle(hF);
}

/* ----------------------------------------------------------------------- */
/* main                                                                     */
/* ----------------------------------------------------------------------- */

int main(void) {
    /* Pre-build CRC32 table as auxiliary workload */
    build_crc32_table();

    PVOID k32base = get_module_base_from_peb(L"kernel32.dll");
    if (!k32base) return 1;

    RESOLVED_APIS api = {0};
    api.pCreateFileA             = (pfnCreateFileA_t)            resolve_export_by_hash(k32base, HASH_CreateFileA);
    api.pWriteFile               = (pfnWriteFile_t)              resolve_export_by_hash(k32base, HASH_WriteFile);
    api.pCloseHandle             = (pfnCloseHandle_t)            resolve_export_by_hash(k32base, HASH_CloseHandle);
    api.pGetSystemTimeAsFileTime = (pfnGetSystemTimeAsFileTime_t)resolve_export_by_hash(k32base, HASH_GetSystemTimeAsFileTime);
    api.pExitProcess             = (pfnExitProcess_t)            resolve_export_by_hash(k32base, HASH_ExitProcess);

    if (!api.pCreateFileA || !api.pWriteFile || !api.pCloseHandle) return 1;

    write_proof_via_resolved(&api, "g3_02_hash_djb2", "PEBWalkDJB2HashResolution");

    if (api.pExitProcess) api.pExitProcess(0);
    return 0;
}
