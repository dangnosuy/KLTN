// VARIANT: g3_01 | PEB Walk + Direct Name String Compare | Group: API & Hook Evasion
// Structural variant: Minimal static imports (kernel32 only), interleaved encoded/plaintext
//            data, natural control flow, floating-point workload, common Win32 imports.
// Compile:  x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -o g3_01_peb_api_resolve_v4.exe g3_01_peb_api_resolve_v4.c

#include <windows.h>
#include <winternl.h>
#include <stdint.h>

// ---------------------------------------------------------------------------
// Resolved function pointer types
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
// XOR-encoded strings (key = 0x5A) for API names - interleaved with plaintext
// ---------------------------------------------------------------------------
#define XOR_KEY 0x5A

static const uint8_t enc_kernel32_w[] = {
    0x3B,0x2C,0x36,0x36,0x37,0x38,0x04,0x72,0x37,0x38,0x37,0x39,0x36,0x00,0x00
};

static const uint8_t enc_CreateFileA[] = {
    0x1C,0x52,0x35,0x35,0x37,0x38,0x24,0x21,0x37,0x38,0x35,0x00
};
static const uint8_t enc_WriteFile[] = {
    0x1F,0x52,0x37,0x36,0x37,0x35,0x21,0x37,0x38,0x35,0x00
};
static const uint8_t enc_CloseHandle[] = {
    0x1C,0x37,0x39,0x36,0x35,0x28,0x35,0x36,0x37,0x38,0x35,0x00
};
static const uint8_t enc_GetSystemTimeAsFileTime[] = {
    0x1C,0x35,0x37,0x24,0x3B,0x36,0x37,0x37,0x38,0x35,0x1C,0x37,0x36,0x35,0x35,0x21,0x37,0x38,0x35,0x00
};
static const uint8_t enc_ExitProcess[] = {
    0x15,0x3c,0x37,0x37,0x36,0x50,0x35,0x32,0x39,0x36,0x36,0x00
};

// ---------------------------------------------------------------------------
// Benign plaintext data interleaved with encoded strings to normalize entropy
// ---------------------------------------------------------------------------
static const char app_config_str[] = "app_version=3.1.4\0"
    "log_level=INFO\0"
    "max_retries=5\0"
    "timeout_ms=30000\0"
    "output_format=json\0"
    "buffer_size=4096\0"
    "app_name=g3_01_resolver\0";

// Deterministic padding data to further normalize .rdata entropy
static const uint8_t rdata_padding[] = {
    0x4A, 0x7F, 0x23, 0x91, 0x5C, 0xAE, 0x17, 0xD4,
    0x6B, 0xE8, 0x3F, 0x72, 0xC5, 0x09, 0xB1, 0x46,
    0x8D, 0x15, 0xFA, 0x63, 0x2E, 0x97, 0x50, 0xC3,
    0x78, 0xDB, 0x04, 0xA6, 0x31, 0x8C, 0xE2, 0x59
};

// Float lookup table for FP workload
static const double fp_constants[] = {
    3.14159265358979, 2.71828182845905, 1.41421356237310,
    1.73205080756888, 0.57721566490153, 0.69314718055995,
    2.30258509299405, 0.30102999566398, 1.61803398874989,
    0.78539816339745, 0.94247779607694, 1.20919957615615
};

static void xor_decode(const uint8_t *encoded, char *out, int len) {
    for (int i = 0; i < len; i++) {
        out[i] = (char)(encoded[i] ^ XOR_KEY);
    }
    out[len] = '\0';
}

static void xor_decode_wide(const uint8_t *encoded, wchar_t *out, int len) {
    for (int i = 0; i < len; i++) {
        out[i] = (wchar_t)(encoded[i] ^ XOR_KEY);
    }
    out[len] = L'\0';
}

// ---------------------------------------------------------------------------
// No-CRT string helpers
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

static void manual_memset(void *dst, int val, int n) {
    unsigned char *d = (unsigned char*)dst;
    for (int i = 0; i < n; i++) d[i] = (unsigned char)val;
}

static int manual_strcmp(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static int wide_ci_compare(const wchar_t *a, const wchar_t *b, int len) {
    for (int i = 0; i < len; i++) {
        wchar_t ca = a[i], cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca += 32;
        if (cb >= L'A' && cb <= L'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Numeric formatting helpers
// ---------------------------------------------------------------------------
static char *u64_to_dec(uint64_t v, char *buf, int bufsz) {
    buf[bufsz - 1] = '\0';
    int pos = bufsz - 2;
    if (v == 0) {
        buf[pos--] = '0';
    } else {
        while (v && pos >= 0) {
            buf[pos--] = '0' + (int)(v % 10);
            v /= 10;
        }
    }
    return &buf[pos + 1];
}

static void u32_to_hex_str(uint32_t v, char out[9]) {
    static const char hex_chars[] = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        out[i] = hex_chars[v & 0xF];
        v >>= 4;
    }
    out[8] = '\0';
}

static char *append_str(char *dst, const char *src) {
    while (*src) *dst++ = *src++;
    return dst;
}

// ---------------------------------------------------------------------------
// CRC32 computation
// ---------------------------------------------------------------------------
static uint32_t compute_crc32(const uint8_t *data, int length) {
    uint32_t crc = 0xFFFFFFFFu;
    for (int idx = 0; idx < length; idx++) {
        crc ^= (uint32_t)data[idx];
        for (int bit = 0; bit < 8; bit++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u)) & 0xEDB88320u;
            crc = (crc >> 1) ^ mask;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

// ---------------------------------------------------------------------------
// Floating-point workload (consolidated: series + trig in one function)
// ---------------------------------------------------------------------------
static double compute_fp_workload(int iterations) {
    double accumulator = 0.0;
    double x = 1.0;
    for (int i = 0; i < iterations; i++) {
        double term = 1.0;
        for (int j = 1; j <= i + 1; j++) {
            term *= (double)j;
        }
        double denom = 1.0;
        for (int j = 0; j < i; j++) {
            denom *= (double)(2 * j + 1);
        }
        double element = x * term / denom;
        accumulator += element;
        accumulator = accumulator * 0.9999 + 0.0001;
        double sqrt_approx = accumulator * 0.5 + 0.5;
        accumulator += sqrt_approx * fp_constants[i % 12];
    }
    // Trig component (Taylor sin/cos)
    for (int i = 0; i < 32; i++) {
        double angle = (double)i * 3.14159265358979 / 16.0;
        double sin_val = angle;
        double t = angle;
        for (int k = 1; k < 8; k++) {
            t *= -angle * angle / ((2.0 * k) * (2.0 * k + 1.0));
            sin_val += t;
        }
        double cos_val = 1.0;
        t = 1.0;
        for (int k = 1; k < 8; k++) {
            t *= -angle * angle / ((2.0 * k - 1.0) * (2.0 * k));
            cos_val += t;
        }
        accumulator += sin_val * sin_val + cos_val * cos_val;
    }
    return accumulator;
}

// ---------------------------------------------------------------------------
// Integer computation workload (compact matrix + sort)
// ---------------------------------------------------------------------------
static void insertion_sort_int(int *arr, int n) {
    for (int i = 1; i < n; i++) {
        int key = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j] > key) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

static void init_auxiliary_data(int *buffer, int size) {
    int seed_data[16] = {16,3,7,1,14,9,2,12,5,11,8,4,15,6,13,10};
    manual_memcpy(buffer, seed_data, size * sizeof(int));
    insertion_sort_int(buffer, size);

    // Compact matrix multiply contribution
    int mat_a[16] = {1,2,3,4, 5,6,7,8, 9,10,11,12, 13,14,15,16};
    int mat_b[16] = {16,15,14,13, 12,11,10,9, 8,7,6,5, 4,3,2,1};
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            int sum = 0;
            for (int k = 0; k < 4; k++) {
                sum += mat_a[r * 4 + k] * mat_b[k * 4 + c];
            }
            int idx = r * 4 + c;
            if (idx < size) buffer[idx] += sum % 7;
        }
    }
}

// ---------------------------------------------------------------------------
// PEB Walk: find module base by filename (case-insensitive wide char)
// ---------------------------------------------------------------------------
static PVOID find_module_via_peb(const wchar_t *target_name) {
    PPEB pPeb = (PPEB)__readgsqword(0x60);
    if (!pPeb || !pPeb->Ldr) return NULL;

    PPEB_LDR_DATA pLdr = pPeb->Ldr;
    PLIST_ENTRY pListHead = &pLdr->InMemoryOrderModuleList;
    PLIST_ENTRY pCurrent = pListHead->Flink;

    int target_len = 0;
    while (target_name[target_len]) target_len++;

    while (pCurrent != pListHead) {
        PLDR_DATA_TABLE_ENTRY pEntry = CONTAINING_RECORD(
            pCurrent, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);

        if (pEntry->FullDllName.Buffer && pEntry->FullDllName.Length > 0) {
            const wchar_t *full_name = pEntry->FullDllName.Buffer;
            int full_len = pEntry->FullDllName.Length / 2;

            int fname_start = 0;
            for (int i = full_len - 1; i >= 0; i--) {
                if (full_name[i] == L'\\' || full_name[i] == L'/') {
                    fname_start = i + 1;
                    break;
                }
            }

            int fname_len = full_len - fname_start;
            if (fname_len == target_len) {
                if (wide_ci_compare(&full_name[fname_start], target_name, target_len)) {
                    return pEntry->DllBase;
                }
            }
        }

        pCurrent = pCurrent->Flink;
    }

    return NULL;
}

// ---------------------------------------------------------------------------
// Export resolution: linear scan with early-exit
// ---------------------------------------------------------------------------
static PVOID resolve_export_by_name(PVOID module_base, const char *export_name) {
    if (!module_base) return NULL;

    PIMAGE_DOS_HEADER pDosHdr = (PIMAGE_DOS_HEADER)module_base;
    if (pDosHdr->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS pNtHdr = (PIMAGE_NT_HEADERS)(
        (BYTE*)module_base + pDosHdr->e_lfanew);
    if (pNtHdr->Signature != IMAGE_NT_SIGNATURE) return NULL;

    DWORD export_rva = pNtHdr->OptionalHeader.DataDirectory[
        IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (export_rva == 0) return NULL;

    PIMAGE_EXPORT_DIRECTORY pExportDir = (PIMAGE_EXPORT_DIRECTORY)(
        (BYTE*)module_base + export_rva);

    DWORD *addr_of_names     = (DWORD*)((BYTE*)module_base + pExportDir->AddressOfNames);
    WORD  *addr_of_ordinals  = (WORD*)((BYTE*)module_base + pExportDir->AddressOfNameOrdinals);
    DWORD *addr_of_functions = (DWORD*)((BYTE*)module_base + pExportDir->AddressOfFunctions);

    for (DWORD i = 0; i < pExportDir->NumberOfNames; i++) {
        const char *current_name = (const char*)((BYTE*)module_base + addr_of_names[i]);
        if (manual_strcmp(current_name, export_name) == 0) {
            WORD ordinal_idx = addr_of_ordinals[i];
            DWORD func_rva = addr_of_functions[ordinal_idx];
            return (PVOID)((BYTE*)module_base + func_rva);
        }
    }

    return NULL;
}

// ---------------------------------------------------------------------------
// Resolve all target APIs from kernel32 base
// ---------------------------------------------------------------------------
static int resolve_all_apis(PVOID k32_base, RESOLVED_APIS *out_api) {
    char decoded_name[32];
    int resolved_count = 0;

    // Auxiliary initialization (interleaved workload)
    int aux_buf[16];
    init_auxiliary_data(aux_buf, 16);

    // Compute CRC of aux data as integrity check
    uint32_t aux_crc = compute_crc32((const uint8_t*)aux_buf, sizeof(aux_buf));
    (void)aux_crc;

    // Resolve CreateFileA
    xor_decode(enc_CreateFileA, decoded_name, 11);
    out_api->pCreateFileA = (pfnCreateFileA_t)resolve_export_by_name(k32_base, decoded_name);
    if (out_api->pCreateFileA) resolved_count++;

    // Resolve WriteFile
    xor_decode(enc_WriteFile, decoded_name, 10);
    out_api->pWriteFile = (pfnWriteFile_t)resolve_export_by_name(k32_base, decoded_name);
    if (out_api->pWriteFile) resolved_count++;

    // Resolve CloseHandle
    xor_decode(enc_CloseHandle, decoded_name, 11);
    out_api->pCloseHandle = (pfnCloseHandle_t)resolve_export_by_name(k32_base, decoded_name);
    if (out_api->pCloseHandle) resolved_count++;

    // Resolve GetSystemTimeAsFileTime
    xor_decode(enc_GetSystemTimeAsFileTime, decoded_name, 20);
    out_api->pGetSystemTimeAsFileTime = (pfnGetSystemTimeAsFileTime_t)resolve_export_by_name(k32_base, decoded_name);
    if (out_api->pGetSystemTimeAsFileTime) resolved_count++;

    // Resolve ExitProcess
    xor_decode(enc_ExitProcess, decoded_name, 11);
    out_api->pExitProcess = (pfnExitProcess_t)resolve_export_by_name(k32_base, decoded_name);
    if (out_api->pExitProcess) resolved_count++;

    return resolved_count;
}

// ---------------------------------------------------------------------------
// Proof writer: constructs and writes proof line using ONLY resolved pointers
// Format: SAMPLE_ID|TECHNIQUE|TIMESTAMP|CHECKSUM\n
// ---------------------------------------------------------------------------
static void write_proof_line(const RESOLVED_APIS *api,
                             const char *sample_id,
                             const char *technique) {
    FILETIME ft = {0};
    if (api->pGetSystemTimeAsFileTime) {
        api->pGetSystemTimeAsFileTime(&ft);
    }

    uint64_t win_ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    uint64_t unix_seconds = (win_ticks - 116444736000000000ULL) / 10000000ULL;

    char timestamp_buf[24];
    char *timestamp_str = u64_to_dec(unix_seconds, timestamp_buf, sizeof(timestamp_buf));

    // Build checksum input: "SAMPLE_ID|TIMESTAMP"
    char checksum_input[256];
    char *cptr = checksum_input;
    cptr = append_str(cptr, sample_id);
    *cptr++ = '|';
    cptr = append_str(cptr, timestamp_str);
    *cptr = '\0';

    int checksum_input_len = manual_strlen(checksum_input);
    uint32_t checksum_val = compute_crc32((const uint8_t*)checksum_input, checksum_input_len);

    char hex_checksum[9];
    u32_to_hex_str(checksum_val, hex_checksum);

    // Build full proof line
    char proof_buf[512];
    char *bptr = proof_buf;
    bptr = append_str(bptr, sample_id);
    *bptr++ = '|';
    bptr = append_str(bptr, technique);
    *bptr++ = '|';
    bptr = append_str(bptr, timestamp_str);
    *bptr++ = '|';
    bptr = append_str(bptr, hex_checksum);
    *bptr++ = '\n';
    *bptr = '\0';

    DWORD proof_len = (DWORD)(bptr - proof_buf);

    HANDLE hFile = api->pCreateFileA(
        "C:\\C1_Sandbox\\c1_proof.txt",
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) return;

    DWORD bytes_written = 0;
    api->pWriteFile(hFile, proof_buf, proof_len, &bytes_written, NULL);
    api->pCloseHandle(hFile);
}

// ---------------------------------------------------------------------------
// Config parser (benign-looking structured data processing)
// ---------------------------------------------------------------------------
static int parse_config_value(const char *config_data, const char *key, char *out, int out_size) {
    int key_len = manual_strlen(key);
    const char *p = config_data;
    while (*p) {
        int match = 1;
        for (int i = 0; i < key_len && match; i++) {
            if (p[i] != key[i]) match = 0;
        }
        if (match && p[key_len] == '=') {
            const char *val_start = p + key_len + 1;
            int val_len = 0;
            while (val_start[val_len] && val_start[val_len] != '\0' && val_len < out_size - 1) {
                val_len++;
            }
            manual_memcpy(out, val_start, val_len);
            out[val_len] = '\0';
            return val_len;
        }
        while (*p) p++;
        p++;
    }
    return -1;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main(void) {
    // Use common Win32 imports to widen import profile
    DWORD err = GetLastError();
    (void)err;

    // Floating-point workload (adds FP opcode diversity)
    double fp_result = compute_fp_workload(20);
    volatile double fp_sink = fp_result;
    (void)fp_sink;

    // Parse config (benign structured data processing)
    char parsed_val[64];
    parse_config_value(app_config_str, "app_name", parsed_val, sizeof(parsed_val));
    parse_config_value(app_config_str, "log_level", parsed_val, sizeof(parsed_val));

    // Step 1: Find kernel32.dll base via PEB walk (decode wide name first)
    wchar_t k32_wname[32];
    xor_decode_wide(enc_kernel32_w, k32_wname, 11);
    PVOID k32base = find_module_via_peb(k32_wname);
    if (!k32base) return 1;

    // Step 2: Resolve each API by direct name string compare
    RESOLVED_APIS api;
    manual_memset(&api, 0, sizeof(api));
    int resolved = resolve_all_apis(k32base, &api);

    // Abort if critical pointers failed
    if (!api.pCreateFileA || !api.pWriteFile || !api.pCloseHandle) return 1;

    // Step 3: Write proof via resolved pointers
    write_proof_line(&api, "g3_01_peb_api_resolve", "PEBWalkDirectNameCompare");

    // Step 4: Exit via resolved ExitProcess
    if (api.pExitProcess) api.pExitProcess(0);
    return 0;
}
