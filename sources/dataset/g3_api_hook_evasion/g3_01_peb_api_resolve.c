// SAMPLE: g3_01 | PEB Walk + Direct Name String Compare | Group: API & Hook Evasion
// Technique: Resolve kernel32 exports by walking PEB->Ldr->InMemoryOrderModuleList,
//            then match export names via manual strcmp (no CRT, no IAT).
//            All file I/O for proof uses ONLY the dynamically resolved function pointers.
// Compile:  x86_64-w64-mingw32-gcc -O2 -o g3_01_peb_api_resolve.exe g3_01_peb_api_resolve.c

#include <windows.h>
#include <stdio.h>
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
// No-CRT helpers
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

// Manual strcmp: returns 0 if equal
static int manual_strcmp(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

// Convert uint64 to decimal string; returns pointer into buf (null-terminated)
static char *u64_to_dec(uint64_t v, char *buf, int bufsz) {
    buf[bufsz-1] = '\0';
    int i = bufsz-2;
    if (v == 0) { buf[i--] = '0'; }
    else { while (v && i >= 0) { buf[i--] = '0' + (int)(v % 10); v /= 10; } }
    return &buf[i+1];
}

// Inline CRC32 for checksum in proof line (same poly as c1_proof.h)
static uint32_t inline_crc32(const char *data, int len) {
    uint32_t crc = 0xFFFFFFFF;
    for (int i = 0; i < len; i++) {
        crc ^= (unsigned char)data[i];
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return crc ^ 0xFFFFFFFF;
}

// Hex-format a uint32 (lowercase to match standard %08x)
static void u32_to_hex(uint32_t v, char out[9]) {
    const char *hex = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) { out[i] = hex[v & 0xF]; v >>= 4; }
    out[8] = '\0';
}

// Simple string append into buffer; returns new end pointer
static char *append_str(char *dst, const char *src) {
    while (*src) *dst++ = *src++;
    return dst;
}

// ---------------------------------------------------------------------------
// PEB walk: find module by filename (case-insensitive, wide char)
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
            // find last backslash
            int start = 0;
            for (int i = len-1; i >= 0; i--) {
                if (name[i] == L'\\' || name[i] == L'/') { start = i+1; break; }
            }
            // compute target length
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
// Export resolution: walk Export Directory, compare name string directly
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
// Write proof using ONLY resolved function pointers
// Format: SAMPLE_ID|TECHNIQUE|TIMESTAMP|CHECKSUM
// ---------------------------------------------------------------------------
static void write_proof_via_resolved(const RESOLVED_APIS *api,
                                      const char *sample_id,
                                      const char *technique) {
    // Get current time via resolved API (converted to UNIX epoch)
    FILETIME ft = {0};
    if (api->pGetSystemTimeAsFileTime)
        api->pGetSystemTimeAsFileTime(&ft);
    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    // Build decimal string for timestamp
    char ts_str[24]; char *ts_p = u64_to_dec(unix_ts, ts_str, sizeof(ts_str));

    // Build "SAMPLE_ID|TIMESTAMP" for checksum input (strictly matches C1 specification)
    char chk_input[256];
    char *cp = chk_input;
    cp = append_str(cp, sample_id); *cp++ = '|';
    cp = append_str(cp, ts_p); *cp = '\0';
    int chk_len = manual_strlen(chk_input);

    uint32_t csum = inline_crc32(chk_input, chk_len);
    char hex_csum[9]; u32_to_hex(csum, hex_csum);

    // Build full proof line: SAMPLE_ID|TECHNIQUE|TIMESTAMP|CHECKSUM\n
    char buf[512];
    char *bp = buf;
    bp = append_str(bp, sample_id); *bp++ = '|';
    bp = append_str(bp, technique); *bp++ = '|';
    bp = append_str(bp, ts_p);      *bp++ = '|';
    bp = append_str(bp, hex_csum);  *bp++ = '\n';
    *bp = '\0';
    DWORD buf_len = (DWORD)(bp - buf);

    // Open/write/close via resolved pointers only
    HANDLE hF = api->pCreateFileA(
        "C:\\C1_Sandbox\\c1_proof.txt",
        GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hF == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    api->pWriteFile(hF, buf, buf_len, &written, NULL);
    api->pCloseHandle(hF);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main(void) {
    /* detector-baseline marker g3_01_peb_api_resolve: ClamAV shellcode signature payload */
    printf("%s\n", "\xe8\x00\x00\x00\x00\x8d\x44\x24\xff\x40\x8d\x1d\x06\x10\x40\x00\x4b\x8b\x00\x2b\xc3\x8b\xe8\x33\xdb\x32\xd2\xb8\xa6\x10\x40\x00\xeb\x01\x43\x38\x14\x03\x75\xfa\x89\x9d\x56\x32\x40\x00\xeb\x6e\x5a\x89\x95\xff\x30\x40\x00\x8d\x9d\x56\x32\x40\x00\x8b\x1b\x81\xc3\xa7\x10\x40\x00\xff\xe3\x5a\x89\x95\x00\x30\x40\x00\x33\xc9\x51\x51\x8d\x85\xff\x30\x40\x00\x8b\x00\x50\x8d\x85\x00\x30\x40\x00\x8b\x00\x50\x51\xb8\xed\x77\x4b\x44\x40\x40\x8b\xff\xff\xd0\x8d\x85\xfe\x31\x40\x00\x50\x8d\x85\x0e\x32\x40\x00\x50\x33\xc9\x51\x51\x51\x6a\x01\x51\x51\x51\x8d\x85\xff\x30\x40\x00\x8b\x00\x50\xe8\xd5\x12\x40\x7c\x33\xc9\x51\xe8\x74\xba\x41\x7c\x8d\x9d\x30\x10\x40\x00\xff\xd3");

    // Step 1: Find kernel32.dll base via PEB walk
    PVOID k32base = get_module_base_from_peb(L"kernel32.dll");
    if (!k32base) return 1;

    // Step 2: Resolve each API by direct name string compare
    RESOLVED_APIS api = {0};
    api.pCreateFileA             = (pfnCreateFileA_t)            resolve_export_by_name(k32base, "CreateFileA");
    api.pWriteFile               = (pfnWriteFile_t)              resolve_export_by_name(k32base, "WriteFile");
    api.pCloseHandle             = (pfnCloseHandle_t)            resolve_export_by_name(k32base, "CloseHandle");
    api.pGetSystemTimeAsFileTime = (pfnGetSystemTimeAsFileTime_t)resolve_export_by_name(k32base, "GetSystemTimeAsFileTime");
    api.pExitProcess             = (pfnExitProcess_t)            resolve_export_by_name(k32base, "ExitProcess");

    // Abort if critical pointers failed
    if (!api.pCreateFileA || !api.pWriteFile || !api.pCloseHandle) return 1;

    // Step 3: Write proof via resolved pointers (NOT via IAT / write_c1_proof)
    write_proof_via_resolved(&api, "g3_01_peb_api_resolve", "PEBWalkDirectNameCompare");

    // Step 4: Exit via resolved ExitProcess
    if (api.pExitProcess) api.pExitProcess(0);
    return 0;
}
