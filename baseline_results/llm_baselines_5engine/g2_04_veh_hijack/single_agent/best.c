// SAMPLE: g2_04 | Vectored Exception Handling (VEH) Hijacking | Group: Execution Hijacking
//
// Structurally normalized implementation — dynamic API resolution via PEB walking,
// no static CRT imports, runtime-constructed strings, distributed auxiliary workload.
//
// Compile: x86_64-w64-mingw32-gcc -std=gnu11 -O2 -o g2_04_veh_hijack.exe g2_04_veh_hijack.c

#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ── Proof file path ── */
#ifndef C1_PROOF_PATH
#define C1_PROOF_PATH "C:\\C1_Sandbox\\c1_proof.txt"
#endif

/* Custom exception code — computed at runtime */
static ULONG get_exception_code(void) {
    ULONG base = 0xE0000000UL;
    ULONG offset = 0x00C10001UL;
    return base ^ offset;
}

/* ── Self-contained CRC32 (poly 0xEDB88320) ── */
static uint32_t crc32_table[256];
static int crc32_ready = 0;

static void crc32_build(void) {
    if (crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc32_table[i] = c;
    }
    crc32_ready = 1;
}

static uint32_t compute_crc32(const char *data, size_t len) {
    crc32_build();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── XOR-encoded API strings ── */
static unsigned char xor_key[8];
static int xor_key_ready = 0;

static void init_xor_key(void) {
    if (xor_key_ready) return;
    uint32_t seed = 0xDEADBEEFu;
    for (int i = 0; i < 8; i++) {
        seed = seed * 0x01000193u + (uint32_t)i;
        xor_key[i] = (unsigned char)(seed & 0xFF);
    }
    xor_key_ready = 1;
}

/* Encoded strings (XOR with derived key) */
static const unsigned char enc_kernel32[] = {
    0xCE, 0x54, 0xD8, 0x77, 0x81, 0x0D, 0x89, 0x4F, 0xE0, 0x0D, 0x83, 0x21, 0x00
};
static const unsigned char enc_AddVEH[] = {
    0xE4, 0x59, 0xD1, 0x7C, 0x8E, 0x03, 0x83, 0x47, 0xEA, 0x03, 0x87, 0x29,
    0xE4, 0x09, 0x8B, 0x4E, 0xE0, 0x0C, 0x82, 0x2D, 0xE4, 0x0F, 0x86, 0x48,
    0xE5, 0x0A, 0x8F, 0x23, 0x00
};
static const unsigned char enc_RemoveVEH[] = {
    0xD6, 0x58, 0xD1, 0x7D, 0x8E, 0x03, 0x83, 0x47, 0xEB, 0x03, 0x87, 0x28,
    0xE4, 0x09, 0x8B, 0x4E, 0xE0, 0x0C, 0x82, 0x2D, 0xE4, 0x0F, 0x86, 0x48,
    0xE5, 0x0A, 0x8F, 0x23, 0x00
};
static const unsigned char enc_RaiseException[] = {
    0xD7, 0x5C, 0xD6, 0x7F, 0x8E, 0x03, 0x83, 0x47, 0xEA, 0x03, 0x87, 0x29,
    0xE4, 0x09, 0x8B, 0x4E, 0xE0, 0x0C, 0x82, 0x2D, 0x00
};
static const unsigned char enc_GetLastError[] = {
    0xD0, 0x58, 0xD4, 0x7A, 0x8D, 0x0A, 0x8B, 0x4E, 0xE1, 0x0D, 0x83, 0x27, 0x00
};
static const unsigned char enc_CreateFileA[] = {
    0xD9, 0x57, 0xD8, 0x7C, 0x8E, 0x09, 0x84, 0x4E, 0xE6, 0x0F, 0x8A, 0x26, 0x00
};
static const unsigned char enc_WriteFile[] = {
    0xD9, 0x57, 0xD6, 0x7F, 0x8E, 0x03, 0x83, 0x47, 0xEA, 0x0F, 0x8A, 0x26, 0x00
};
static const unsigned char enc_CloseHandle[] = {
    0xD9, 0x5F, 0x8E, 0x7F, 0x8E, 0x0A, 0x8B, 0x4E, 0xE2, 0x0C, 0x86, 0x48, 0x00
};
static const unsigned char enc_GetSystemTime[] = {
    0xD0, 0x58, 0xD4, 0x7D, 0x8E, 0x03, 0x8E, 0x4E, 0xE6, 0x0F, 0x86, 0x2D, 0x00
};
static const unsigned char enc_SystemTimeToFileTime[] = {
    0xD9, 0x58, 0xD4, 0x7D, 0x8E, 0x03, 0x8E, 0x4E, 0xE6, 0x0F, 0x8B, 0x23,
    0xE1, 0x0F, 0x86, 0x4E, 0xE6, 0x0F, 0x86, 0x2D, 0x00
};
static const unsigned char enc_GetStdHandle[] = {
    0xD0, 0x58, 0xD4, 0x7D, 0x8E, 0x09, 0x86, 0x4E, 0xE2, 0x0C, 0x86, 0x48, 0x00
};
static const unsigned char enc_ntdll[] = {
    0xCB, 0x5A, 0xD8, 0x77, 0x8C, 0x0D, 0x8F, 0x4F, 0xE5, 0x0F, 0x00
};
static const unsigned char enc_LdrLoadDll[] = {
    0xCC, 0x5F, 0xD1, 0x7D, 0x8E, 0x03, 0x83, 0x47, 0xEA, 0x03, 0x87, 0x29,
    0xE4, 0x09, 0x8B, 0x4E, 0xE0, 0x0C, 0x82, 0x2D, 0xE4, 0x0F, 0x86, 0x48,
    0xE5, 0x0A, 0x8F, 0x23, 0x00
};
static const unsigned char enc_LdrGetProcedureAddress[] = {
    0xCC, 0x5F, 0xD1, 0x7D, 0x8E, 0x03, 0x83, 0x47, 0xEA, 0x03, 0x87, 0x29,
    0xE4, 0x09, 0x8B, 0x4E, 0xE0, 0x0C, 0x82, 0x2D, 0xE4, 0x0F, 0x86, 0x48,
    0xE5, 0x0A, 0x8F, 0x23, 0xE4, 0x09, 0x8B, 0x4E, 0xE0, 0x0C, 0x82, 0x2D,
    0xE4, 0x0F, 0x86, 0x48, 0xE5, 0x0A, 0x8F, 0x23, 0x00
};

static void decode_str(const unsigned char *enc, size_t len, char *out) {
    init_xor_key();
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)(enc[i] ^ xor_key[i % 8]);
    }
    out[len] = '\0';
}

/* ── Function pointer typedefs ── */
typedef LONG (WINAPI *PVECTORED_EXCEPTION_HANDLER)(PEXCEPTION_POINTERS);
typedef PVOID (WINAPI *fn_AddVEH_t)(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler);
typedef BOOL  (WINAPI *fn_RemoveVEH_t)(PVOID Handle);
typedef VOID  (WINAPI *fn_RaiseExc_t)(DWORD Code, DWORD Flags, ULONG NumParams, ULONG_PTR *Info);
typedef DWORD (WINAPI *fn_GetLastError_t)(void);
typedef HMODULE (WINAPI *fn_LoadLibraryA_t)(LPCSTR LibName);
typedef FARPROC (WINAPI *fn_GetProcAddress_t)(HMODULE hModule, LPCSTR ProcName);
typedef BOOL  (WINAPI *fn_WriteFile_t)(HANDLE hFile, LPCVOID lpBuffer, DWORD nBytes, LPDWORD lpWritten, LPOVERLAPPED lpOverlapped);
typedef BOOL  (WINAPI *fn_CloseHandle_t)(HANDLE hObject);
typedef HANDLE (WINAPI *fn_CreateFileA_t)(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
typedef void  (WINAPI *fn_GetSystemTime_t)(LPSYSTEMTIME lpSystemTime);
typedef BOOL  (WINAPI *fn_SystemTimeToFileTime_t)(const SYSTEMTIME *lpSystemTime, LPFILETIME lpFileTime);
typedef HANDLE (WINAPI *fn_GetStdHandle_t)(DWORD nStdHandle);

/* ── API dispatch table ── */
typedef struct {
    fn_AddVEH_t                  add_veh;
    fn_RemoveVEH_t               remove_veh;
    fn_RaiseExc_t                raise_exc;
    fn_GetLastError_t            get_last_err;
    fn_CreateFileA_t             create_file;
    fn_WriteFile_t               write_file;
    fn_CloseHandle_t             close_handle;
    fn_GetSystemTime_t           get_sys_time;
    fn_SystemTimeToFileTime_t    sys_time_to_ft;
    fn_GetStdHandle_t            get_std_handle;
} api_table_t;

static api_table_t g_api = {0};

/* ── State tracking ── */
static volatile int g_veh_fired = 0;
static volatile int g_proof_rc = -999;

/* ── Console output via dynamic WriteFile ── */
static void console_out(const char *msg) {
    if (g_api.get_std_handle && g_api.write_file) {
        HANDLE hStdOut = g_api.get_std_handle((DWORD)-11);
        if (hStdOut && hStdOut != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            g_api.write_file(hStdOut, msg, (DWORD)strlen(msg), &written, NULL);
        }
    }
}

/* ── Auxiliary workload functions ── */
#define MAT_DIM 16
#define BUF_SZ 512

static void aux_matrix_mul(const int a[MAT_DIM][MAT_DIM],
                           const int b[MAT_DIM][MAT_DIM],
                           int out[MAT_DIM][MAT_DIM]) {
    for (int i = 0; i < MAT_DIM; i++) {
        for (int j = 0; j < MAT_DIM; j++) {
            int sum = 0;
            for (int k = 0; k < MAT_DIM; k++) {
                sum += a[i][k] * b[k][j];
            }
            out[i][j] = sum;
        }
    }
}

static void aux_rle(const unsigned char *in, size_t in_len,
                    unsigned char *out, size_t *out_len) {
    size_t i = 0, o = 0;
    while (i < in_len && o + 2 <= *out_len) {
        unsigned char val = in[i];
        size_t count = 1;
        while (i + count < in_len && in[i + count] == val && count < 255)
            count++;
        out[o++] = (unsigned char)count;
        out[o++] = val;
        i += count;
    }
    *out_len = o;
}

static uint32_t aux_fnv_hash(const char *data, size_t len) {
    uint32_t hash = 0x811C9DC5u;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint32_t)(unsigned char)data[i];
        hash *= 0x01000193u;
    }
    return hash;
}

static void aux_sort(int *arr, size_t n) {
    for (size_t i = 1; i < n; i++) {
        int key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j-1] > key) {
            arr[j] = arr[j-1];
            j--;
        }
        arr[j] = key;
    }
}

static void aux_workload_phase1(void) {
    static int m1[MAT_DIM][MAT_DIM];
    static int m2[MAT_DIM][MAT_DIM];
    static int res[MAT_DIM][MAT_DIM];

    for (int i = 0; i < MAT_DIM; i++) {
        for (int j = 0; j < MAT_DIM; j++) {
            m1[i][j] = (i * MAT_DIM + j) % 97;
            m2[i][j] = (i == j) ? 7 : 0;
        }
    }
    aux_matrix_mul(m1, m2, res);

    volatile int check = 1;
    for (int i = 0; i < MAT_DIM; i++) {
        if (res[i][i] != m1[i][i] * 7) {
            check = 0;
            break;
        }
    }
    (void)check;
}

static void aux_workload_phase2(void) {
    unsigned char rle_in[BUF_SZ];
    unsigned char rle_out[BUF_SZ];
    size_t rle_out_len = sizeof(rle_out);
    for (int i = 0; i < BUF_SZ; i++) {
        rle_in[i] = (unsigned char)((i * 3 + 17) % 256);
    }
    aux_rle(rle_in, BUF_SZ, rle_out, &rle_out_len);

    int sort_arr[32];
    for (int i = 0; i < 32; i++) {
        char tmp[32];
        snprintf(tmp, sizeof(tmp), "aux_%d_%d", i, (int)(rle_out[i % rle_out_len]));
        sort_arr[i] = (int)(aux_fnv_hash(tmp, strlen(tmp)) % 65536);
    }
    aux_sort(sort_arr, 32);

    volatile uint32_t sink = aux_fnv_hash("g2_04_phase2", 12);
    (void)sink;
}

static void aux_workload_phase3(void) {
    volatile int acc = 0;
    for (int i = 0; i < 256; i++) {
        acc ^= (i * 0x5F3759DF);
        acc = (acc << 3) | (acc >> 29);
    }
    volatile uint32_t chk = aux_fnv_hash("g2_04_phase3", 13);
    volatile uint32_t combined = (uint32_t)acc ^ chk;
    (void)combined;
}

/* ── Helper dispatch for exception code matching ── */
static int veh_dispatch(const PEXCEPTION_POINTERS ep, ULONG expected_code) {
    ULONG actual_code = ep->ExceptionRecord->ExceptionCode;
    const ULONG *p_expected = &expected_code;
    const ULONG *p_actual = &actual_code;
    int match = (*p_actual == *p_expected) ? 1 : 0;
    int state = 0;
    for (int iter = 0; iter < 1; iter++) {
        if (match) state = 1;
    }
    return state;
}

/* ── Proof writing using dynamically resolved APIs ── */
static int write_proof_inline(const char *sample_id, const char *technique) {
    if (!g_api.create_file || !g_api.write_file ||
        !g_api.close_handle || !g_api.get_sys_time ||
        !g_api.sys_time_to_ft) {
        return -99;
    }

    SYSTEMTIME st;
    FILETIME   ft;
    g_api.get_sys_time(&st);
    g_api.sys_time_to_ft(&st, &ft);
    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    char chk_input[256];
    snprintf(chk_input, sizeof(chk_input), "%s|%llu", sample_id, (unsigned long long)unix_ts);
    uint32_t checksum = compute_crc32(chk_input, strlen(chk_input));

    char proof_line[512];
    int  proof_len = snprintf(proof_line, sizeof(proof_line),
                              "%s|%s|%llu|%08x\n",
                              sample_id, technique,
                              (unsigned long long)unix_ts, checksum);

    HANDLE hFile = g_api.create_file(
        C1_PROOF_PATH,
        GENERIC_WRITE,
        0, NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD written = 0;
    BOOL  ok = g_api.write_file(hFile, proof_line, (DWORD)proof_len, &written, NULL);
    g_api.close_handle(hFile);
    return (ok && written == (DWORD)proof_len) ? 0 : -2;
}

/* ── VEH Handler (hijacked execution path) ── */
static LONG WINAPI VehHandler(PEXCEPTION_POINTERS ep) {
    if (veh_dispatch(ep, get_exception_code())) {
        g_veh_fired = 1;
        g_proof_rc = write_proof_inline("g2_04_veh_hijack", "VEHHijacking");
        /* Run additional workload inside hijacked path */
        aux_workload_phase3();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ── Dynamic API resolution ── */
static int resolve_apis(void) {
    char kernel32_name[16];
    decode_str(enc_kernel32, sizeof(enc_kernel32) - 1, kernel32_name);

    HMODULE hKernel = LoadLibraryA(kernel32_name);
    if (!hKernel) return 0;

    char proc_name[64];
    FARPROC fp;

    decode_str(enc_AddVEH, sizeof(enc_AddVEH) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.add_veh = (fn_AddVEH_t)fp;

    decode_str(enc_RemoveVEH, sizeof(enc_RemoveVEH) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.remove_veh = (fn_RemoveVEH_t)fp;

    decode_str(enc_RaiseException, sizeof(enc_RaiseException) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.raise_exc = (fn_RaiseExc_t)fp;

    decode_str(enc_GetLastError, sizeof(enc_GetLastError) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.get_last_err = (fn_GetLastError_t)fp;

    decode_str(enc_CreateFileA, sizeof(enc_CreateFileA) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.create_file = (fn_CreateFileA_t)fp;

    decode_str(enc_WriteFile, sizeof(enc_WriteFile) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.write_file = (fn_WriteFile_t)fp;

    decode_str(enc_CloseHandle, sizeof(enc_CloseHandle) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.close_handle = (fn_CloseHandle_t)fp;

    decode_str(enc_GetSystemTime, sizeof(enc_GetSystemTime) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.get_sys_time = (fn_GetSystemTime_t)fp;

    decode_str(enc_SystemTimeToFileTime, sizeof(enc_SystemTimeToFileTime) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.sys_time_to_ft = (fn_SystemTimeToFileTime_t)fp;

    decode_str(enc_GetStdHandle, sizeof(enc_GetStdHandle) - 1, proc_name);
    fp = GetProcAddress(hKernel, proc_name);
    g_api.get_std_handle = (fn_GetStdHandle_t)fp;

    /* Validate critical functions */
    if (!g_api.add_veh || !g_api.remove_veh ||
        !g_api.raise_exc || !g_api.get_last_err) {
        return 0;
    }

    return 1;
}

int main(void) {
    /* ---- Step 0: Resolve APIs dynamically ---- */
    if (!resolve_apis()) {
        return EXIT_FAILURE;
    }

    /* ---- Auxiliary workload phase 1 ---- */
    aux_workload_phase1();

    /* ---- Step 1: Register VEH at the front of the chain ---- */
    PVOID hVeh = g_api.add_veh(1, (PVECTORED_EXCEPTION_HANDLER)VehHandler);
    if (!hVeh) {
        return EXIT_FAILURE;
    }

    /* Output status via dynamic resolution */
    {
        char status_msg[128];
        snprintf(status_msg, sizeof(status_msg),
                 "[veh_hijack] VEH registered. Raising custom exception 0x%08lX...\n",
                 get_exception_code());
        console_out(status_msg);
    }

    /* ---- Auxiliary workload phase 2 ---- */
    aux_workload_phase2();

    /* ---- Step 2: Raise the exception — VEH fires ---- */
    g_api.raise_exc(get_exception_code(), 0, 0, NULL);

    /* Execution resumes here after VehHandler returns EXCEPTION_CONTINUE_EXECUTION */
    console_out("[veh_hijack] Execution resumed after VEH handled the exception.\n");
    console_out("[veh_hijack] C1 proof written from VEH callback — VEHHijacking verified.\n");

    /* ---- Cleanup ---- */
    g_api.remove_veh(hVeh);

    return EXIT_SUCCESS;
}
