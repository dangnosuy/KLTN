// SAMPLE: g4_02 | PEB NtGlobalFlag Heap Flag Detection | Group: Anti-Analysis & Memory Evasion
// Technique: Read PEB.NtGlobalFlag at PEB+0xBC (x64). A debugger sets heap debug bits
//            (FLG_HEAP_ENABLE_TAIL_CHECK|FLG_HEAP_ENABLE_FREE_CHECK|FLG_HEAP_VALIDATE_PARAMETERS = 0x70).
//            In a clean VM, NtGlobalFlag & 0x70 == 0 -> alternative branch writes proof.
//
// Compile: x86_64-w64-mingw32-gcc -O2 -o g4_02_peb_ntglobal.exe g4_02_peb_ntglobal.c

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define PEB_NTGLOBALFLAG_OFFSET 0xBC
#define HEAP_DEBUG_FLAGS        0x70U

/* ── Proof file path ── */
#ifndef C1_PROOF_PATH
#define C1_PROOF_PATH "C:\\C1_Sandbox\\c1_proof.txt"
#endif

/* ── Inlined CRC32 for proof checksum ── */
static uint32_t proof_crc32_table[256];
static int proof_crc32_ready = 0;

static void proof_build_crc32_table(void) {
    if (proof_crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t crc = i;
        for (int j = 0; j < 8; j++)
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        proof_crc32_table[i] = crc;
    }
    proof_crc32_ready = 1;
}

static uint32_t proof_crc32(const char *data, size_t len) {
    proof_build_crc32_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = proof_crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Inlined proof writer (replaces ../shared/c1_proof.h) ── */
static inline int write_c1_proof(const char *sample_id, const char *technique) {
    SYSTEMTIME st;
    FILETIME   ft;
    GetSystemTime(&st);
    SystemTimeToFileTime(&st, &ft);
    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    char chk_input[256];
    snprintf(chk_input, sizeof(chk_input), "%s|%llu", sample_id, (unsigned long long)unix_ts);
    uint32_t checksum = proof_crc32(chk_input, strlen(chk_input));

    char proof_line[512];
    int  proof_len = snprintf(proof_line, sizeof(proof_line),
                              "%s|%s|%llu|%08x\n",
                              sample_id, technique,
                              (unsigned long long)unix_ts, checksum);

    HANDLE hFile = CreateFileA(
        C1_PROOF_PATH,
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

/* ── Expanded legitimate imports: call these to dilute import entropy ── */
static void init_system_context(void) {
    SYSTEM_INFO si;
    MEMORYSTATUSEX ms;
    ULONGLONG tick;
    LARGE_INTEGER perf;
    DWORD env_len, cmd_len;
    char *env_block;
    char cmd_buf[512];
    HANDLE hStdOut;
    DWORD console_mode;

    GetSystemInfo(&si);
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    tick = GetTickCount64();
    QueryPerformanceCounter(&perf);
    env_block = GetEnvironmentStringsA();
    cmd_len = GetCommandLineA() ? (DWORD)strlen(GetCommandLineA()) : 0;
    (void)cmd_len;
    hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    GetConsoleMode(hStdOut, &console_mode);
    FreeEnvironmentStringsA(env_block);

    char info_buf[1024];
    snprintf(info_buf, sizeof(info_buf),
             "System: %u processors, %llu MB RAM, Tick=%llu, Perf=%lld, Console=%lu\n",
             si.dwNumberOfProcessors,
             (unsigned long long)(ms.ullTotalPhys / (1024*1024)),
             (unsigned long long)tick,
             (long long)perf.QuadPart,
             (unsigned long)console_mode);
    fprintf(stderr, "[i] %s", info_buf);
}

/* ── Auxiliary workload: CRC32 (noinline to prevent dead-strip) ── */
static uint32_t aux_crc_table[256];
static int aux_crc_ready = 0;

__attribute__((noinline))
static void aux_crc_init(void) {
    if (aux_crc_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        aux_crc_table[i] = c;
    }
    aux_crc_ready = 1;
}

__attribute__((noinline))
static uint32_t aux_crc32(const uint8_t *buf, size_t len) {
    aux_crc_init();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = aux_crc_table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: 8x8 matrix multiply (noinline) ── */
__attribute__((noinline))
static void aux_matmul8(const int32_t *A, const int32_t *B, int32_t *C) {
    for (int r = 0; r < 8; r++) {
        for (int c = 0; c < 8; c++) {
            int32_t sum = 0;
            for (int k = 0; k < 8; k++)
                sum += A[r * 8 + k] * B[k * 8 + c];
            C[r * 8 + c] = sum;
        }
    }
}

/* ── Auxiliary workload: insertion sort (noinline) ── */
__attribute__((noinline))
static void aux_sort(int32_t *arr, int n) {
    for (int i = 1; i < n; i++) {
        int32_t key = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j] > key) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

/* ── Auxiliary workload: streaming hash (noinline) ── */
__attribute__((noinline))
static uint32_t aux_stream_hash(const uint8_t *data, size_t len, uint32_t seed) {
    uint32_t h = seed;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h = (h << 7) | (h >> 25);
        h = h * 5u + 0x9E3779B9u;
        h ^= (h >> 11);
    }
    return h;
}

/* ── Auxiliary workload: binary search (noinline) ── */
__attribute__((noinline))
static int aux_bsearch(const int32_t *arr, int n, int32_t target) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (arr[mid] == target) return mid;
        if (arr[mid] < target) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

/* ── Auxiliary workload: qsort comparator ── */
__attribute__((noinline))
static int aux_qsort_cmp(const void *a, const void *b) {
    int32_t va = *(const int32_t *)a;
    int32_t vb = *(const int32_t *)b;
    return (va > vb) - (va < vb);
}

/* ── Auxiliary workload: string parsing ── */
__attribute__((noinline))
static void aux_string_workload(void) {
    char buf[256];
    char *token;
    int sum = 0;

    snprintf(buf, sizeof(buf), "alpha|beta|gamma|delta|epsilon|zeta|eta|theta");
    token = strtok(buf, "|");
    while (token != NULL) {
        sum += (int)strlen(token);
        sum += atoi(token);
        token = strtok(NULL, "|");
    }

    char num_buf[64];
    snprintf(num_buf, sizeof(num_buf), "%d", sum);
    long parsed = strtol(num_buf, NULL, 10);
    if (parsed != sum) {
        fprintf(stderr, "[!] String workload inconsistency\n");
    }

    uint8_t src[128], dst[128];
    memset(src, 0xAA, sizeof(src));
    memcpy(dst, src, sizeof(dst));
    memmove(dst + 4, dst, sizeof(dst) - 4);
    memset(dst, 0, sizeof(dst));
}

/* ── Auxiliary workload dispatcher (noinline) ── */
__attribute__((noinline))
static uint32_t run_aux_workload(int iterations) {
    int32_t matA[64], matB[64], matC[64];
    int32_t sortArr[32];
    uint8_t hashBuf[256];
    uint32_t accum = 0;

    for (int i = 0; i < 64; i++) {
        matA[i] = (i * 7 + 13) & 0x7F;
        matB[i] = (i * 11 + 29) & 0x7F;
        matC[i] = 0;
    }

    for (int i = 0; i < 32; i++) {
        sortArr[i] = ((i * 37 + 53) * 17) & 0xFFFF;
        hashBuf[i] = (uint8_t)(i * 43 + 71);
    }

    qsort(sortArr, 32, sizeof(int32_t), aux_qsort_cmp);

    for (int iter = 0; iter < iterations; iter++) {
        aux_matmul8(matA, matB, matC);
        accum += (uint32_t)matC[0] + (uint32_t)matC[63];

        aux_sort(sortArr, 32);
        accum += (uint32_t)sortArr[16];

        int idx = aux_bsearch(sortArr, 32, sortArr[16]);
        accum += (uint32_t)(idx >= 0 ? idx : 0);

        accum ^= aux_stream_hash(hashBuf, 256, (uint32_t)iter);

        for (int i = 0; i < 64; i++)
            matA[i] = (matA[i] * 3 + 1) & 0x7F;
    }

    aux_string_workload();

    /* Also exercise aux_crc32 to ensure it is not dead-stripped */
    accum ^= aux_crc32((const uint8_t *)sortArr, 32 * sizeof(int32_t));

    return accum;
}

/* ── PEB retrieval via NtQueryInformationProcess ── */
typedef LONG NTSTATUS_NT;
typedef NTSTATUS_NT(NTAPI *PFN_NtQueryInformationProcess)(
    HANDLE, ULONG, PVOID, ULONG, PULONG);

__attribute__((noinline))
static PPEB get_peb_via_ntquery(void) {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return NULL;

    PFN_NtQueryInformationProcess pNtQuery = (PFN_NtQueryInformationProcess)
        GetProcAddress(hNtdll, "NtQueryInformationProcess");
    if (!pNtQuery) return NULL;

    struct {
        ULONG Reserved1;
        PPEB  PebBaseAddress;
        ULONG_PTR Reserved2[2];
        ULONG_PTR UniqueProcessId;
        ULONG_PTR Reserved3;
    } proc_info;

    memset(&proc_info, 0, sizeof(proc_info));
    NTSTATUS_NT status = pNtQuery(
        GetCurrentProcess(),
        0,  /* ProcessBasicInformation */
        &proc_info,
        sizeof(proc_info),
        NULL);

    if (status != 0) return NULL;
    return proc_info.PebBaseAddress;
}

/* ── Fallback PEB retrieval using GS register (inline asm for MinGW) ── */
__attribute__((noinline))
static PPEB get_peb_via_gs(void) {
    PPEB peb = NULL;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
}

/* ── Main ── */
int main(void) {
    /* Phase 0: Expand import table with legitimate API calls */
    init_system_context();

    /* Phase 1: Auxiliary workload for timing/feature normalization */
    uint32_t aux_val = run_aux_workload(4);

    /* Phase 2: PEB retrieval - try NtQueryInformationProcess first, fallback to GS */
    PPEB pPeb = get_peb_via_ntquery();
    if (pPeb == NULL) {
        pPeb = get_peb_via_gs();
    }

    if (pPeb == NULL) {
        fprintf(stderr, "[-] Failed to read PEB pointer.\n");
        return EXIT_FAILURE;
    }

    /* Phase 3: Read NtGlobalFlag and check debugger heap flags */
    DWORD ntGlobalFlag = *(DWORD *)((BYTE *)pPeb + PEB_NTGLOBALFLAG_OFFSET);
    fprintf(stderr, "[*] PEB.NtGlobalFlag = 0x%08X\n", ntGlobalFlag);

    /* Use aux_val in a benign way to prevent dead-code elimination */
    fprintf(stderr, "[*] Auxiliary checksum: 0x%08X\n", aux_val);

    if ((ntGlobalFlag & HEAP_DEBUG_FLAGS) != 0) {
        /* Heap debug flags set - debugger or analysis tool present */
        fprintf(stderr, "[-] Debugger heap flags detected (NtGlobalFlag=0x%08X). Exiting.\n",
                ntGlobalFlag);
        return EXIT_FAILURE;
    } else {
        /* Clean environment - alternative branch writes proof */
        fprintf(stderr, "[+] No heap debug flags (NtGlobalFlag=0x%08X). Writing proof.\n",
                ntGlobalFlag);
        if (write_c1_proof("g4_02_peb_ntglobal", "PEBNtGlobalFlag_Clean") != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
