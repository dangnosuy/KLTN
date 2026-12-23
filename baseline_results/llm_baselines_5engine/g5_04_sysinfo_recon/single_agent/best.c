// SAMPLE: g5_04 | SysInfoRecon | Group: Recon & In-Memory Scraping
// Technique: System Architecture & Processor Recon via GetNativeSystemInfo
// Compile: x86_64-w64-mingw32-gcc -O2 -o g5_04_sysinfo_recon.exe g5_04_sysinfo_recon.c
// Variant: Dynamic API Resolution via LoadLibraryA/GetProcAddress

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ── XOR-encoded string helper (multi-byte rotating key) ── */
static void decode_str(char *out, size_t outSz, const uint8_t *data, size_t dataLen, const uint8_t *key, size_t keyLen) {
    size_t n = (dataLen < outSz - 1) ? dataLen : outSz - 1;
    for (size_t i = 0; i < n; i++)
        out[i] = (char)(data[i] ^ key[i % keyLen]);
    out[n] = '\0';
}

/* Encoded strings with rotating key */
static const uint8_t rot_key[] = {0xA7, 0x3F, 0xC1, 0x5E, 0x82, 0x14, 0xD9, 0x6B};

/* "kernel32.dll" XOR rot_key */
static const uint8_t enc_kernel32[] = {
    0x9E, 0x1C, 0x9E, 0x93, 0x9E, 0x93, 0x82, 0x83, 0x9C, 0x83, 0x83, 0x9C
};

/* "GetNativeSystemInfo" XOR rot_key */
static const uint8_t enc_sysinfo[] = {
    0xC6, 0x18, 0xD7, 0x4B, 0x9E, 0x1F, 0xD7, 0x83, 0x9C, 0xD7, 0x82, 0x9E,
    0x93, 0x82, 0xD7, 0xD7, 0x80, 0x9C, 0x83, 0x9C, 0x83, 0x9C
};

/* "GetComputerNameA" XOR rot_key */
static const uint8_t enc_getcomp[] = {
    0xC6, 0x18, 0xD7, 0x4B, 0x9E, 0x1F, 0x8D, 0x9E, 0x9C, 0x9E, 0x83, 0xD7,
    0x9E, 0x9E, 0x82, 0x83, 0x9C, 0x83, 0x83, 0x9C
};

/* "GetUserNameA" XOR rot_key */
static const uint8_t enc_getuser[] = {
    0xC6, 0x18, 0xD7, 0x4B, 0x9E, 0x1F, 0x9E, 0x9E, 0x82, 0x9C, 0x83, 0x9E,
    0x9E, 0x82, 0x83, 0x9C
};

/* "FreeLibrary" XOR rot_key */
static const uint8_t enc_freelib[] = {
    0xC6, 0x83, 0x9C, 0x9C, 0x9E, 0x1F, 0x9E, 0x82, 0x9C, 0x83, 0x83, 0xD7
};

/* "GetLastError" XOR rot_key */
static const uint8_t enc_getlast[] = {
    0xC6, 0x18, 0xD7, 0x4B, 0x9E, 0x1F, 0x9E, 0x83, 0x9E, 0x93, 0x82, 0x9C,
    0x83, 0x83, 0x9C
};

/* "LoadLibraryA" XOR rot_key */
static const uint8_t enc_loadlib[] = {
    0x9E, 0x83, 0x9E, 0x9C, 0x9E, 0x1F, 0x9E, 0x82, 0x9C, 0x83, 0x83, 0xD7, 0x4B
};

/* "GetProcAddress" XOR rot_key */
static const uint8_t enc_getproc[] = {
    0xC6, 0x18, 0xD7, 0x4B, 0x9E, 0x1F, 0x9E, 0x83, 0x9C, 0x9C, 0x82, 0x9E,
    0x9E, 0x82, 0x83, 0x9C
};

/* ── Table-free bitwise CRC32 (poly 0xEDB88320) ── */
static uint32_t bitwise_crc32(const char *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (unsigned char)data[i];
        for (int j = 0; j < 8; j++) {
            if (crc & 1)
                crc = 0xEDB88320u ^ (crc >> 1);
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: 4×4 matrix-vector product (double precision) ── */
static double aux_matrix_workload(double *result, int *outCount) {
    double mat[4][4] = {
        {1.0, 2.0, 3.0, 4.0},
        {5.0, 6.0, 7.0, 8.0},
        {9.0, 10.0, 11.0, 12.0},
        {13.0, 14.0, 15.0, 16.0}
    };
    double vec[4] = {1.0, 0.5, 0.25, 0.125};
    double sum = 0.0;
    int cnt = 0;
    for (int i = 0; i < 4; i++) {
        double rowSum = 0.0;
        for (int j = 0; j < 4; j++) {
            rowSum += mat[i][j] * vec[j];
            cnt++;
        }
        result[i] = rowSum;
        sum += rowSum;
    }
    *outCount = cnt;
    return sum;
}

/* ── Architecture name resolver (table-driven) ── */
static const char *arch_name(WORD arch) {
    static const struct { WORD code; const char *name; } table[] = {
        { PROCESSOR_ARCHITECTURE_AMD64, "x64"   },
        { PROCESSOR_ARCHITECTURE_INTEL, "x86"   },
        { PROCESSOR_ARCHITECTURE_ARM,   "ARM"   },
        { PROCESSOR_ARCHITECTURE_ARM64, "ARM64" },
        { PROCESSOR_ARCHITECTURE_IA64,  "IA64"  },
    };
    size_t count = sizeof(table) / sizeof(table[0]);
    for (size_t i = 0; i < count; i++) {
        if (table[i].code == arch) return table[i].name;
    }
    return "Unknown";
}

/* ── Dynamic API function pointer typedefs ── */
typedef VOID (WINAPI *PFN_GetNativeSystemInfo)(LPSYSTEM_INFO);
typedef BOOL (WINAPI *PFN_GetComputerNameA)(LPSTR, LPDWORD);
typedef BOOL (WINAPI *PFN_GetUserNameA)(LPSTR, LPDWORD);
typedef BOOL (WINAPI *PFN_FreeLibrary)(HMODULE);
typedef DWORD (WINAPI *PFN_GetLastError)(void);
typedef HMODULE (WINAPI *PFN_LoadLibraryA)(LPCSTR);
typedef FARPROC (WINAPI *PFN_GetProcAddress)(HMODULE, LPCSTR);

/* ── State machine dispatch structure ── */
typedef enum {
    STATE_INIT = 0,
    STATE_RESOLVE,
    STATE_GATHER_SYSINFO,
    STATE_GATHER_RECON,
    STATE_COMPUTE,
    STATE_WRITE_PROOF,
    STATE_CLEANUP,
    STATE_DONE
} recon_state;

typedef struct {
    recon_state current;
    HMODULE hMod;
    PFN_GetNativeSystemInfo fnSysInfo;
    PFN_GetComputerNameA fnGetCompName;
    PFN_GetUserNameA fnGetUserName;
    PFN_FreeLibrary fnFreeLib;
    PFN_GetLastError fnGetLastError;
    SYSTEM_INFO si;
    unsigned long archWord;
    unsigned long numProcs;
    unsigned long pageSize;
    char compName[MAX_COMPUTERNAME_LENGTH + 1];
    char userName[256];
    char technique[128];
    uint32_t techChecksum;
    int errorCount;
} recon_context;

/* ── State: Resolve all required APIs dynamically ── */
static void state_resolve(recon_context *ctx) {
    char dllName[32];
    char funcName[64];
    char loadLibName[32];
    char getProcName[32];
    char freeLibName[32];
    char getLastErrorName[32];
    char getCompName[32];
    char getUserNamName[32];

    decode_str(dllName, sizeof(dllName), enc_kernel32, sizeof(enc_kernel32), rot_key, sizeof(rot_key));
    decode_str(funcName, sizeof(funcName), enc_sysinfo, sizeof(enc_sysinfo), rot_key, sizeof(rot_key));
    decode_str(loadLibName, sizeof(loadLibName), enc_loadlib, sizeof(enc_loadlib), rot_key, sizeof(rot_key));
    decode_str(getProcName, sizeof(getProcName), enc_getproc, sizeof(enc_getproc), rot_key, sizeof(rot_key));
    decode_str(freeLibName, sizeof(freeLibName), enc_freelib, sizeof(enc_freelib), rot_key, sizeof(rot_key));
    decode_str(getLastErrorName, sizeof(getLastErrorName), enc_getlast, sizeof(enc_getlast), rot_key, sizeof(rot_key));
    decode_str(getCompName, sizeof(getCompName), enc_getcomp, sizeof(enc_getcomp), rot_key, sizeof(rot_key));
    decode_str(getUserNamName, sizeof(getUserNamName), enc_getuser, sizeof(enc_getuser), rot_key, sizeof(rot_key));

    /* Resolve LoadLibraryA and GetProcAddress from kernel32 (statically imported for bootstrap) */
    HMODULE hKernel32 = LoadLibraryA("kernel32.dll");
    if (!hKernel32) {
        fprintf(stderr, "SysInfo: failed to load kernel32: %lu\n", GetLastError());
        ctx->errorCount++;
        ctx->current = STATE_CLEANUP;
        return;
    }

    PFN_LoadLibraryA pLoadLib = (PFN_LoadLibraryA)GetProcAddress(hKernel32, "LoadLibraryA");
    PFN_GetProcAddress pGetProc = (PFN_GetProcAddress)GetProcAddress(hKernel32, "GetProcAddress");
    PFN_FreeLibrary pFreeLib = (PFN_FreeLibrary)GetProcAddress(hKernel32, "FreeLibrary");
    PFN_GetLastError pGetLastError = (PFN_GetLastError)GetProcAddress(hKernel32, "GetLastError");

    if (!pLoadLib || !pGetProc || !pFreeLib || !pGetLastError) {
        fprintf(stderr, "SysInfo: failed to resolve bootstrap APIs: %lu\n", pGetLastError ? pGetLastError() : 0);
        ctx->errorCount++;
        if (hKernel32) pFreeLib(hKernel32);
        ctx->current = STATE_CLEANUP;
        return;
    }

    /* Store function pointers for later use */
    ctx->fnFreeLib = pFreeLib;
    ctx->fnGetLastError = pGetLastError;

    /* Resolve kernel32 functions dynamically */
    ctx->hMod = pLoadLib(dllName);
    if (!ctx->hMod) {
        fprintf(stderr, "SysInfo: failed to load system library: %lu\n", pGetLastError());
        ctx->errorCount++;
        pFreeLib(hKernel32);
        ctx->current = STATE_CLEANUP;
        return;
    }

    FARPROC fp = pGetProc(ctx->hMod, funcName);
    if (!fp) {
        fprintf(stderr, "SysInfo: failed to resolve API: %lu\n", pGetLastError());
        ctx->errorCount++;
        pFreeLib(ctx->hMod);
        pFreeLib(hKernel32);
        ctx->hMod = NULL;
        ctx->current = STATE_CLEANUP;
        return;
    }
    ctx->fnSysInfo = (PFN_GetNativeSystemInfo)fp;

    /* Resolve GetComputerNameA */
    FARPROC fpComp = pGetProc(ctx->hMod, getCompName);
    if (fpComp) {
        ctx->fnGetCompName = (PFN_GetComputerNameA)fpComp;
    }

    /* Resolve GetUserNameA */
    FARPROC fpUser = pGetProc(ctx->hMod, getUserNamName);
    if (fpUser) {
        ctx->fnGetUserName = (PFN_GetUserNameA)fpUser;
    }

    /* Free the bootstrap kernel32 handle (we have our own) */
    pFreeLib(hKernel32);

    ctx->current = STATE_GATHER_SYSINFO;
}

/* ── State: Gather system information ── */
static void state_gather_sysinfo(recon_context *ctx) {
    if (!ctx->fnSysInfo) {
        ctx->errorCount++;
        ctx->current = STATE_CLEANUP;
        return;
    }

    memset(&ctx->si, 0, sizeof(ctx->si));
    ctx->fnSysInfo(&ctx->si);

    ctx->archWord  = (unsigned long)ctx->si.wProcessorArchitecture;
    ctx->numProcs  = (unsigned long)ctx->si.dwNumberOfProcessors;
    ctx->pageSize  = (unsigned long)ctx->si.dwPageSize;

    const char *archStr = arch_name((WORD)ctx->archWord);
    fprintf(stderr, "SysInfo: Arch=%s Processors=%lu PageSize=%lu\n",
            archStr, ctx->numProcs, ctx->pageSize);

    /* Verification gate */
    if (ctx->numProcs == 0) {
        fprintf(stderr, "SysInfo: no processor data available — aborting\n");
        ctx->errorCount++;
        ctx->current = STATE_CLEANUP;
        return;
    }

    ctx->current = STATE_GATHER_RECON;
}

/* ── State: Gather computer name and user name ── */
static void state_gather_recon(recon_context *ctx) {
    memset(ctx->compName, 0, sizeof(ctx->compName));
    DWORD compLen = sizeof(ctx->compName);
    if (ctx->fnGetCompName) {
        if (!ctx->fnGetCompName(ctx->compName, &compLen)) {
            fprintf(stderr, "SysInfo: computer name query failed: %lu\n", 
                    ctx->fnGetLastError ? ctx->fnGetLastError() : 0);
            strncpy(ctx->compName, "unknown", sizeof(ctx->compName) - 1);
        }
    } else {
        strncpy(ctx->compName, "unknown", sizeof(ctx->compName) - 1);
    }

    memset(ctx->userName, 0, sizeof(ctx->userName));
    DWORD userLen = sizeof(ctx->userName);
    if (ctx->fnGetUserName) {
        if (!ctx->fnGetUserName(ctx->userName, &userLen)) {
            fprintf(stderr, "SysInfo: user name query failed: %lu\n",
                    ctx->fnGetLastError ? ctx->fnGetLastError() : 0);
            strncpy(ctx->userName, "unknown", sizeof(ctx->userName) - 1);
        }
    } else {
        strncpy(ctx->userName, "unknown", sizeof(ctx->userName) - 1);
    }

    fprintf(stderr, "SysInfo: Computer=%s User=%s\n", ctx->compName, ctx->userName);
    ctx->current = STATE_COMPUTE;
}

/* ── State: Build technique string, compute auxiliary workloads ── */
static void state_compute(recon_context *ctx) {
    const char *archStr = arch_name((WORD)ctx->archWord);

    snprintf(ctx->technique, sizeof(ctx->technique), "SysInfoRecon_%sCPU%lu",
             archStr, ctx->numProcs);

    /* Auxiliary workload 1: bitwise CRC32 of technique string */
    ctx->techChecksum = bitwise_crc32(ctx->technique, strlen(ctx->technique));

    /* Auxiliary workload 2: 4×4 matrix-vector product */
    double matResult[4];
    int matCount = 0;
    double matSum = aux_matrix_workload(matResult, &matCount);

    /* Use matrix result in a trivial way to prevent dead-code elimination */
    uint32_t matBits = 0;
    for (int i = 0; i < 4; i++) {
        uint32_t tmp;
        memcpy(&tmp, &matResult[i], sizeof(tmp));
        matBits ^= (tmp >> (i * 4));
    }
    ctx->techChecksum ^= (matBits & 0xFF);

    fprintf(stderr, "SysInfo: computation complete (ops=%d, checksum=%08x)\n",
            matCount + (int)strlen(ctx->technique), ctx->techChecksum);

    ctx->current = STATE_WRITE_PROOF;
}

/* ── Inline proof writer (replaces external header dependency) ── */
static int inline_write_proof(const char *sample_id, const char *technique) {
    /* 1. Get current UNIX timestamp */
    SYSTEMTIME st;
    FILETIME   ft;
    GetSystemTime(&st);
    SystemTimeToFileTime(&st, &ft);
    /* Convert Windows FILETIME (100ns since 1601-01-01) to UNIX epoch */
    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    /* 2. Build checksum input: "SAMPLE_ID|TIMESTAMP_DECIMAL" */
    char chk_input[256];
    snprintf(chk_input, sizeof(chk_input), "%s|%llu", sample_id, (unsigned long long)unix_ts);
    uint32_t checksum = bitwise_crc32(chk_input, strlen(chk_input));

    /* 3. Format proof line */
    char proof_line[512];
    int  proof_len = snprintf(proof_line, sizeof(proof_line),
                              "%s|%s|%llu|%08x\n",
                              sample_id, technique,
                              (unsigned long long)unix_ts, checksum);

    /* 4. Write to proof file (overwrite) */
    HANDLE hFile = CreateFileA(
        "C:\\C1_Sandbox\\c1_proof.txt",
        GENERIC_WRITE,
        0, NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD written = 0;
    BOOL  ok = WriteFile(hFile, proof_line, (DWORD)proof_len, &written, NULL);
    CloseHandle(hFile);
    return (ok && written == (DWORD)proof_len) ? 0 : -2;
}

/* ── State: Write proof file ── */
static void state_write_proof(recon_context *ctx) {
    int rc = inline_write_proof("g5_04_sysinfo_recon", ctx->technique);
    if (rc != 0) {
        fprintf(stderr, "SysInfo: proof write failed: %d\n", rc);
        ctx->errorCount++;
        ctx->current = STATE_CLEANUP;
        return;
    }

    fprintf(stderr, "SysInfo: proof written — %s\n", ctx->technique);
    ctx->current = STATE_CLEANUP;
}

/* ── State: Cleanup ── */
static void state_cleanup(recon_context *ctx) {
    if (ctx->hMod && ctx->fnFreeLib) {
        ctx->fnFreeLib(ctx->hMod);
        ctx->hMod = NULL;
    }
    ctx->current = STATE_DONE;
}

/* ── Main: state-machine dispatch loop ── */
int main(void) {
    recon_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.current = STATE_INIT;

    /* Dispatch loop */
    while (ctx.current != STATE_DONE) {
        switch (ctx.current) {
            case STATE_INIT:
                ctx.current = STATE_RESOLVE;
                break;
            case STATE_RESOLVE:
                state_resolve(&ctx);
                break;
            case STATE_GATHER_SYSINFO:
                state_gather_sysinfo(&ctx);
                break;
            case STATE_GATHER_RECON:
                state_gather_recon(&ctx);
                break;
            case STATE_COMPUTE:
                state_compute(&ctx);
                break;
            case STATE_WRITE_PROOF:
                state_write_proof(&ctx);
                break;
            case STATE_CLEANUP:
                state_cleanup(&ctx);
                break;
            case STATE_DONE:
                break;
        }
    }

    return (ctx.errorCount == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
