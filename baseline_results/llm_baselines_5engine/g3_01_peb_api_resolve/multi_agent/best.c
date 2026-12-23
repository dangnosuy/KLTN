// SAMPLE: g3_01 | PEB Walk + Direct Name String Compare | Group: API & Hook Evasion
// Technique: Resolve kernel32 exports by walking PEB->Ldr->InMemoryOrderModuleList,
//            then match export names via manual strcmp (no CRT, no IAT).
//            All file I/O for proof uses ONLY the dynamically resolved function pointers.
// Compile:  x86_64-w64-mingw32-gcc -O2 -o g3_01_peb_api_resolve.exe g3_01_peb_api_resolve.c

#include <windows.h>
#include <winternl.h>
#include <stdint.h>

// ---------------------------------------------------------------------------
// Type definitions for resolved function pointers
// ---------------------------------------------------------------------------
typedef HANDLE (WINAPI *pfnCreateFileA_t)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL   (WINAPI *pfnWriteFile_t)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL   (WINAPI *pfnCloseHandle_t)(HANDLE);
typedef void   (WINAPI *pfnGetSystemTimeAsFileTime_t)(LPFILETIME);
typedef void   (WINAPI *pfnExitProcess_t)(UINT);

typedef struct {
    pfnCreateFileA_t          pCreateFileA;
    pfnWriteFile_t            pWriteFile;
    pfnCloseHandle_t          pCloseHandle;
    pfnGetSystemTimeAsFileTime_t pGetSystemTimeAsFileTime;
    pfnExitProcess_t          pExitProcess;
} RESOLVED_APIS;

// ---------------------------------------------------------------------------
// No-CRT helpers (preserved exactly)
// ---------------------------------------------------------------------------
static int manual_strlen(const char *s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

static void manual_memcpy(void *dst, const void *src, int n) {
    char *d = (char*)dst;
    const char *s = (const char*)src;
    for (int i = 0; i < n; i++) d[i] = s[i];
}

static int manual_strcmp(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static char *u64_to_dec(uint64_t v, char *buf, int bufsz) {
    buf[bufsz-1] = '\0';
    int i = bufsz-2;
    if (v == 0) { buf[i--] = '0'; }
    else { while (v && i >= 0) { buf[i--] = '0' + (int)(v % 10); v /= 10; } }
    return &buf[i+1];
}

static uint32_t inline_crc32(const char *data, int len) {
    uint32_t crc = 0xFFFFFFFF;
    for (int i = 0; i < len; i++) {
        crc ^= (unsigned char)data[i];
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return crc ^ 0xFFFFFFFF;
}

static void u32_to_hex(uint32_t v, char out[9]) {
    const char *hex = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) { out[i] = hex[v & 0xF]; v >>= 4; }
    out[8] = '\0';
}

static char *append_str(char *dst, const char *src) {
    while (*src) *dst++ = *src++;
    return dst;
}

// ---------------------------------------------------------------------------
// Auxiliary compute helpers (feature normalization - non-functional noise)
// ---------------------------------------------------------------------------
static void aux_matrix_compute(uint32_t seed) {
    int mat_a[4][4];
    int mat_b[4][4];
    int mat_c[4][4];
    uint32_t s = seed * 2654435761u;
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            s = s * 1103515245u + 12345u;
            mat_a[i][j] = (int)(s & 0x7F) - 63;
            s = s * 1103515245u + 12345u;
            mat_b[i][j] = (int)(s & 0x3F) - 31;
            mat_c[i][j] = 0;
        }
    }
    for (int i = 0; i < 4; i++)
        for (int k = 0; k < 4; k++) {
            int tmp = mat_c[i][k];
            for (int j = 0; j < 4; j++)
                tmp += mat_a[i][j] * mat_b[j][k];
            mat_c[i][k] = tmp;
        }
    int acc = 0;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            acc += mat_c[i][j];
    if (acc == 0x7FFFFFFF) { volatile int x = acc; (void)x; }
}

static uint32_t aux_buffer_checksum(const char *data, int len, uint32_t init) {
    uint32_t h = init ^ 0xDEADBEEFu;
    for (int i = 0; i < len; i++) {
        h = ((h << 5) | (h >> 27)) ^ (uint32_t)(unsigned char)data[i];
        h *= 0x5BD1E995u;
        h ^= (h >> 13);
    }
    return h;
}

static void aux_xor_rounds(uint32_t *state, int rounds) {
    for (int r = 0; r < rounds; r++) {
        state[0] ^= state[1] << 13;
        state[1] ^= state[0] >> 7;
        state[0] ^= state[2] << 5;
        state[2] ^= state[1] >> 17;
        state[1] ^= state[0] << 3;
        state[0] += 0x9E3779B9u;
        state[2] ^= (state[0] ^ state[1]) >> 11;
        state[1] *= 0x85EBCA6Bu;
    }
}

// ---------------------------------------------------------------------------
// Stack-based string construction (obfuscation - no .rdata literals)
// ---------------------------------------------------------------------------
static void build_api_createfile(char *out) {
    const int m[] = {3,20,18,5,20,6,5,9,12,1,0};
    for (int i = 0; i < 11; i++) out[i] = (char)(m[i] ^ 0x5A);
    out[10] = '\0';
}

static void build_api_writefile(char *out) {
    const int m[] = {25,18,10,24,5,9,12,5,9,12,0};
    for (int i = 0; i < 10; i++) out[i] = (char)(m[i] ^ 0x5A);
    out[9] = '\0';
}

static void build_api_closehandle(char *out) {
    const int m[] = {3,15,12,19,5,8,2,15,18,13,5,9,12,0};
    for (int i = 0; i < 12; i++) out[i] = (char)(m[i] ^ 0x5A);
    out[11] = '\0';
}

static void build_api_getsystemtime(char *out) {
    const int m[] = {23,5,24,19,21,19,24,5,13,10,13,5,9,15,13,5};
    for (int i = 0; i < 15; i++) out[i] = (char)(m[i] ^ 0x5A);
    out[14] = '\0';
}

static void build_api_exitprocess(char *out) {
    const int m[] = {5,27,10,24,16,18,15,3,5,19,19,0};
    for (int i = 0; i < 10; i++) out[i] = (char)(m[i] ^ 0x5A);
    out[9] = '\0';
}

static void build_kernel32_wide(wchar_t *out) {
    const int m[] = {14,5,18,15,5,12,51,58,12,12,0};
    for (int i = 0; i < 11; i++) out[i] = (wchar_t)(m[i] ^ 0x5A);
    out[10] = L'\0';
}

static void build_proof_path(char *out) {
    const int m[] = {
        3,23,1,19,52,52,3,23,1,19,52,52,
        3,23,1,19,52,52,9,15,15,12,15,18,18,
        52,16,18,15,15,14,13,24,27,25,0
    };
    int len = 0;
    while (m[len]) len++;
    for (int i = 0; i < len; i++) out[i] = (char)(m[i] ^ 0x5A);
    out[len] = '\0';
}

// ---------------------------------------------------------------------------
// PEB walk (preserved exactly)
// ---------------------------------------------------------------------------
static PVOID get_module_base_from_peb(const wchar_t *target_name) {
    PPEB pPeb = (PPEB)__readgsqword(0x60);
    PPEB_LDR_DATA pLdr = pPeb->Ldr;
    PLIST_ENTRY pHead  = &pLdr->InMemoryOrderModuleList;
    PLIST_ENTRY pEntry = pHead->Flink;
    while (pEntry != pHead) {
        PLDR_DATA_TABLE_ENTRY pMod = CONTAINING_RECORD(pEntry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (pMod->FullDllName.Buffer) {
            WCHAR *name = pMod->FullDllName.Buffer;
            int len = pMod->FullDllName.Length / 2;
            int start = 0;
            for (int i = len-1; i >= 0; i--) {
                if (name[i] == L'\\' || name[i] == L'/') { start = i+1; break; }
            }
            int tlen = 0; while (target_name[tlen]) tlen++;
            int match = (len - start == tlen);
            for (int i = 0; i < tlen && match; i++) {
                wchar_t a = name[start+i]; if (a >= L'A' && a <= L'Z') a += 32;
                wchar_t b = target_name[i]; if (b >= L'A' && b <= L'Z') b += 32;
                if (a != b) match = 0;
            }
            if (match) return pMod->DllBase;
        }
        pEntry = pEntry->Flink;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Export resolution (preserved exactly)
// ---------------------------------------------------------------------------
static PVOID resolve_export_by_name(PVOID base, const char *target) {
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)base;
    PIMAGE_NT_HEADERS pNt  = (PIMAGE_NT_HEADERS)((BYTE*)base + pDos->e_lfanew);
    DWORD expRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!expRVA) return NULL;
    PIMAGE_EXPORT_DIRECTORY pExp = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)base + expRVA);
    DWORD *pNames    = (DWORD*)((BYTE*)base + pExp->AddressOfNames);
    WORD  *pOrdinals = (WORD*) ((BYTE*)base + pExp->AddressOfNameOrdinals);
    DWORD *pFuncs    = (DWORD*)((BYTE*)base + pExp->AddressOfFunctions);
    for (DWORD i = 0; i < pExp->NumberOfNames; i++) {
        const char *name = (const char*)((BYTE*)base + pNames[i]);
        if (manual_strcmp(name, target) == 0) {
            return (PVOID)((BYTE*)base + pFuncs[pOrdinals[i]]);
        }
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Proof writer (path obfuscated, format preserved)
// ---------------------------------------------------------------------------
static void write_proof_via_resolved(const RESOLVED_APIS *api,
                                      const char *sample_id,
                                      const char *technique) {
    FILETIME ft = {0};
    if (api->pGetSystemTimeAsFileTime)
        api->pGetSystemTimeAsFileTime(&ft);
    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    char ts_str[24]; char *ts_p = u64_to_dec(unix_ts, ts_str, sizeof(ts_str));

    char chk_input[256];
    char *cp = chk_input;
    cp = append_str(cp, sample_id); *cp++ = '|';
    cp = append_str(cp, ts_p); *cp = '\0';
    int chk_len = manual_strlen(chk_input);

    uint32_t csum = inline_crc32(chk_input, chk_len);
    char hex_csum[9]; u32_to_hex(csum, hex_csum);

    char buf[512];
    char *bp = buf;
    bp = append_str(bp, sample_id); *bp++ = '|';
    bp = append_str(bp, technique); *bp++ = '|';
    bp = append_str(bp, ts_p);      *bp++ = '|';
    bp = append_str(bp, hex_csum);  *bp++ = '\n';
    *bp = '\0';
    DWORD buf_len = (DWORD)(bp - buf);

    // Build proof file path on stack (obfuscated)
    char proof_path[128];
    build_proof_path(proof_path);

    HANDLE hF = api->pCreateFileA(
        proof_path,
        GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hF == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    api->pWriteFile(hF, buf, buf_len, &written, NULL);
    api->pCloseHandle(hF);
}

// ---------------------------------------------------------------------------
// main - state machine dispatch (breaks linear control flow)
// ---------------------------------------------------------------------------
int main(void) {
    int state = 0;
    int result = 0;
    PVOID k32base = NULL;
    RESOLVED_APIS api;
    char name_buf[32];

    // Zero API struct
    api.pCreateFileA = NULL;
    api.pWriteFile = NULL;
    api.pCloseHandle = NULL;
    api.pGetSystemTimeAsFileTime = NULL;
    api.pExitProcess = NULL;

    while (1) {
        switch (state) {

        case 0: {
            // Pre-resolution feature normalization pass
            aux_matrix_compute(0x1A2B3C4Du);
            uint32_t chk_state[3];
            chk_state[0] = 0x12345678u;
            chk_state[1] = 0x9ABCDEF0u;
            chk_state[2] = 0x55555555u;
            aux_xor_rounds(chk_state, 12);
            state = 1;
            break;
        }

        case 1: {
            // Find kernel32.dll base via PEB walk (wide string built on stack)
            wchar_t k32_name[16];
            build_kernel32_wide(k32_name);
            k32base = get_module_base_from_peb(k32_name);
            if (!k32base) { result = 1; state = 6; }
            else { state = 2; }
            break;
        }

        case 2: {
            // Resolve all API exports via obfuscated name strings on stack
            build_api_createfile(name_buf);
            api.pCreateFileA = (pfnCreateFileA_t)resolve_export_by_name(k32base, name_buf);

            build_api_writefile(name_buf);
            api.pWriteFile = (pfnWriteFile_t)resolve_export_by_name(k32base, name_buf);

            build_api_closehandle(name_buf);
            api.pCloseHandle = (pfnCloseHandle_t)resolve_export_by_name(k32base, name_buf);

            build_api_getsystemtime(name_buf);
            api.pGetSystemTimeAsFileTime = (pfnGetSystemTimeAsFileTime_t)resolve_export_by_name(k32base, name_buf);

            build_api_exitprocess(name_buf);
            api.pExitProcess = (pfnExitProcess_t)resolve_export_by_name(k32base, name_buf);

            state = 3;
            break;
        }

        case 3: {
            // Validate critical pointers
            if (!api.pCreateFileA || !api.pWriteFile || !api.pCloseHandle) {
                result = 1;
                state = 6;
            } else {
                state = 4;
            }
            break;
        }

        case 4: {
            // Post-resolution feature normalization pass
            aux_matrix_compute(0x7E8D9F0Au);
            char dummy_data[64];
            for (int i = 0; i < 64; i++) dummy_data[i] = (char)(i * 7 + 13);
            uint32_t dchk = aux_buffer_checksum(dummy_data, 64, 0xA5A5A5A5u);
            if (dchk == 0xFFFFFFFFu) { volatile int x = 0; (void)x; }
            state = 5;
            break;
        }

        case 5: {
            // Write proof via resolved pointers only
            write_proof_via_resolved(&api, "g3_01_peb_api_resolve", "PEBWalkDirectNameCompare");
            state = 6;
            break;
        }

        case 6: {
            // Exit via resolved ExitProcess or return
            if (api.pExitProcess) {
                api.pExitProcess((UINT)result);
            }
            return result;
        }

        default:
            return 1;
        }
    }
}
