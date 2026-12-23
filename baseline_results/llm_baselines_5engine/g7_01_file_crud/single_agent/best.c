// SAMPLE: g7_01 | FileCRUDOperations | Group: Benign Controls
// Performs Create/Write/Read/Delete on a temp file and verifies byte-for-byte
// correctness before writing the C1 proof signature.
// Restructured: CRT file I/O, linear decomposition, dynamic API resolution,
// string-processing auxiliary workload.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

/* ── Configuration ── */
static const char TEMP_FILE[] = "C:\\C1_Sandbox\\bench_temp.txt";
static const char CONTENT[]   = "C1_FILE_CRUD_BENCHMARK_VERIFY_2024";
#define CONTENT_LEN ((int)(sizeof(CONTENT) - 1))

/* ── Dynamically resolved Win32 API types and pointers ── */
typedef BOOL (WINAPI *tCreateDirectoryA)(LPCSTR, LPSECURITY_ATTRIBUTES);
typedef HANDLE (WINAPI *tCreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
                                       DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *tWriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *tReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *tCloseHandle)(HANDLE);
typedef BOOL (WINAPI *tDeleteFileA)(LPCSTR);
typedef HMODULE (WINAPI *tLoadLibraryA)(LPCSTR);
typedef FARPROC (WINAPI *tGetProcAddress)(HMODULE, LPCSTR);
typedef BOOL (WINAPI *tFreeLibrary)(HMODULE);

static HMODULE g_kernel32 = NULL;
static tCreateFileA      pCreateFileA      = NULL;
static tWriteFile        pWriteFile        = NULL;
static tReadFile         pReadFile         = NULL;
static tCloseHandle      pCloseHandle      = NULL;
static tDeleteFileA      pDeleteFileA      = NULL;
static tCreateDirectoryA pCreateDirectoryA = NULL;

/* ── Resolve a single export from kernel32 ── */
static int resolve_api(const char *dll_name, const char *func_name, FARPROC *out) {
    tLoadLibraryA    pLoad  = NULL;
    tGetProcAddress  pGet   = NULL;
    tFreeLibrary     pFree  = NULL;
    HMODULE hLib;
    FARPROC addr;

    if (!g_kernel32) {
        /* First call: load kernel32 and resolve loader functions */
        const char *k32 = "kernel32.dll";
        HMODULE hRef = GetModuleHandleA(k32);
        if (!hRef) return -1;
        g_kernel32 = hRef;
    }

    pLoad = (tLoadLibraryA)GetProcAddress(g_kernel32, "LoadLibraryA");
    pGet  = (tGetProcAddress)GetProcAddress(g_kernel32, "GetProcAddress");
    if (!pLoad || !pGet) return -2;

    hLib = pLoad(dll_name);
    if (!hLib) return -3;

    addr = pGet(hLib, func_name);
    pFree = (tFreeLibrary)GetProcAddress(g_kernel32, "FreeLibrary");
    if (pFree) pFree(hLib);

    if (!addr) return -4;
    *out = addr;
    return 0;
}

/* ── Initialize all needed API pointers ── */
static int init_api_table(void) {
    FARPROC addr;

    if (resolve_api("kernel32.dll", "CreateFileA", &addr) != 0) return -1;
    pCreateFileA = (tCreateFileA)addr;

    if (resolve_api("kernel32.dll", "WriteFile", &addr) != 0) return -1;
    pWriteFile = (tWriteFile)addr;

    if (resolve_api("kernel32.dll", "ReadFile", &addr) != 0) return -1;
    pReadFile = (tReadFile)addr;

    if (resolve_api("kernel32.dll", "CloseHandle", &addr) != 0) return -1;
    pCloseHandle = (tCloseHandle)addr;

    if (resolve_api("kernel32.dll", "DeleteFileA", &addr) != 0) return -1;
    pDeleteFileA = (tDeleteFileA)addr;

    if (resolve_api("kernel32.dll", "CreateDirectoryA", &addr) != 0) return -1;
    pCreateDirectoryA = (tCreateDirectoryA)addr;

    return 0;
}

/* ── Ensure the sandbox directory exists ── */
static int ensure_directory(void) {
    /* Extract directory portion: "C:\C1_Sandbox" */
    char dir[256];
    int i;
    for (i = 0; i < (int)sizeof(dir) - 1 && TEMP_FILE[i]; i++) {
        if (TEMP_FILE[i] == '\\' && i > 0) {
            dir[i] = '\0';
            break;
        }
        dir[i] = TEMP_FILE[i];
    }
    dir[i] = '\0';
    /* Ignore failure — directory may already exist */
    pCreateDirectoryA(dir, NULL);
    return 0;
}

/* ── Write content to the temp file ── */
static int write_content(void) {
    HANDLE hFile;
    DWORD written = 0;
    BOOL ok;

    hFile = pCreateFileA(TEMP_FILE, GENERIC_WRITE, 0, NULL,
                          CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g7_01] CreateFileA(write) failed: %lu\n", GetLastError());
        return -1;
    }

    ok = pWriteFile(hFile, CONTENT, (DWORD)CONTENT_LEN, &written, NULL);
    pCloseHandle(hFile);

    if (!ok || written != (DWORD)CONTENT_LEN) {
        fprintf(stderr, "[g7_01] WriteFile failed: %lu\n", GetLastError());
        return -2;
    }
    return 0;
}

/* ── Read back and verify content ── */
static int read_and_verify(char *outBuf, int outBufSize) {
    HANDLE hFile;
    DWORD readBytes = 0;
    BOOL ok;

    if (outBufSize < CONTENT_LEN + 1) return -1;

    hFile = pCreateFileA(TEMP_FILE, GENERIC_READ, FILE_SHARE_READ, NULL,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[g7_01] CreateFileA(read) failed: %lu\n", GetLastError());
        return -2;
    }

    ok = pReadFile(hFile, outBuf, (DWORD)CONTENT_LEN, &readBytes, NULL);
    pCloseHandle(hFile);

    if (!ok) {
        fprintf(stderr, "[g7_01] ReadFile failed: %lu\n", GetLastError());
        return -3;
    }

    if (readBytes != (DWORD)CONTENT_LEN ||
        memcmp(outBuf, CONTENT, CONTENT_LEN) != 0) {
        fprintf(stderr, "[g7_01] Content mismatch after read-back.\n");
        return -4;
    }
    return 0;
}

/* ── Delete the temp file ── */
static int cleanup_file(void) {
    if (!pDeleteFileA(TEMP_FILE)) {
        fprintf(stderr, "[g7_01] DeleteFileA failed: %lu\n", GetLastError());
        return -1;
    }
    return 0;
}

/* ── Auxiliary workload: simple bitwise CRC32 (no lookup table) ── */
static uint32_t aux_crc32(const unsigned char *data, int len) {
    uint32_t crc = 0xFFFFFFFFu;
    int i, j;
    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (j = 0; j < 8; j++) {
            if (crc & 1)
                crc = 0xEDB88320u ^ (crc >> 1);
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: string tokenization and formatting ── */
static int aux_string_processing(const char *input, int len) {
    char token_buf[64];
    char formatted[256];
    char work[128];
    int  token_count = 0;
    int  total_len = 0;
    int  pos = 0;
    const char *p = input;
    int  remaining = len;
    int  i;

    /* Tokenize on underscores */
    while (remaining > 0 && token_count < 8) {
        int seg_len = 0;
        while (seg_len < remaining && p[seg_len] != '_') seg_len++;
        if (seg_len > (int)sizeof(token_buf) - 1) seg_len = (int)sizeof(token_buf) - 1;
        memcpy(token_buf, p, seg_len);
        token_buf[seg_len] = '\0';

        /* Format each token into a running string */
        if (pos + seg_len + 1 < (int)sizeof(work)) {
            if (pos > 0) work[pos++] = '-';
            for (i = 0; i < seg_len && pos < (int)sizeof(work) - 1; i++) {
                work[pos++] = token_buf[i];
            }
            work[pos] = '\0';
        }

        total_len += seg_len;
        p += seg_len;
        if (remaining > seg_len) { p++; remaining--; } /* skip '_' */
        remaining -= seg_len;
        token_count++;
    }

    /* Build a summary line */
    snprintf(formatted, sizeof(formatted),
             "tokens=%d chars=%d digest=%s", token_count, total_len,
             work[0] ? work : "empty");

    /* Parse it back */
    int pt, pc;
    char pd[64];
    pd[0] = '\0';
    sscanf(formatted, "tokens=%d chars=%d digest=%63s", &pt, &pc, pd);

    /* Simple validation: parsed values should match */
    if (pt != token_count || pc != total_len) return -1;

    return token_count;
}

/* ── Auxiliary workload: running statistics over content bytes ── */
static void aux_byte_statistics(const unsigned char *data, int len,
                                 double *out_mean, int *out_min, int *out_max) {
    double sum = 0.0;
    int mn = 255, mx = 0;
    int i;
    for (i = 0; i < len; i++) {
        sum += (double)data[i];
        if (data[i] < mn) mn = data[i];
        if (data[i] > mx) mx = data[i];
    }
    *out_mean = (len > 0) ? sum / len : 0.0;
    *out_min = mn;
    *out_max = mx;
}

/* ── Main ── */
int main(void) {
    char readBuf[128];
    int rc;

    /* Initialize dynamic API table */
    if (init_api_table() != 0) {
        fprintf(stderr, "[g7_01] API initialization failed.\n");
        return EXIT_FAILURE;
    }

    /* Ensure directory exists */
    ensure_directory();

    /* Create and write */
    rc = write_content();
    if (rc != 0) return EXIT_FAILURE;

    /* Read back and verify */
    memset(readBuf, 0, sizeof(readBuf));
    rc = read_and_verify(readBuf, (int)sizeof(readBuf));
    if (rc != 0) return EXIT_FAILURE;

    /* Delete temp file */
    rc = cleanup_file();
    if (rc != 0) return EXIT_FAILURE;

    /* ── Auxiliary computations (benign workload) ── */

    /* CRC32 of content */
    uint32_t content_hash = aux_crc32((const unsigned char *)CONTENT, CONTENT_LEN);
    if (content_hash == 0) {
        fprintf(stderr, "[g7_01] Invariant: content hash is zero.\n");
        return EXIT_FAILURE;
    }

    /* String tokenization */
    int tokens = aux_string_processing(CONTENT, CONTENT_LEN);
    if (tokens <= 0) {
        fprintf(stderr, "[g7_01] Invariant: string processing failed.\n");
        return EXIT_FAILURE;
    }

    /* Byte statistics */
    double mean_val;
    int min_val, max_val;
    aux_byte_statistics((const unsigned char *)CONTENT, CONTENT_LEN,
                        &mean_val, &min_val, &max_val);
    if (mean_val <= 0.0 || min_val >= max_val) {
        fprintf(stderr, "[g7_01] Invariant: byte statistics anomaly.\n");
        return EXIT_FAILURE;
    }

    /* All operations succeeded — write proof */
    write_c1_proof("g7_01_file_crud", "FileCRUDOperations");
    printf("[g7_01] File CRUD benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
