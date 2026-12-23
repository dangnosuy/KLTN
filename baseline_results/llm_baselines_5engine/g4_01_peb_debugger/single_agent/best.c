// g4_01 | PEB BeingDebugged Flag Detection | Anti-Analysis & Memory Evasion
// Improved: portable GS-segment access, dynamic API resolution, self-contained proof,
// obfuscated strings, auxiliary CRC32 workload, no winternl.h dependency.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* ── PEB BeingDebugged offset (x64 Windows) ── */
#define PEB_BEING_DEBUGGED_OFFSET 0x02

/* ── Proof file path ── */
#ifndef C1_PROOF_PATH
#define C1_PROOF_PATH "C:\\C1_Sandbox\\c1_proof.txt"
#endif

/* ── Portable GS-segment register read (x64) ── */
#if defined(_MSC_VER)
#include <intrin.h>
static uint64_t read_gs_reg(uint32_t offset) {
    return __readgsqword(offset);
}
#elif defined(__x86_64__) || defined(_M_X64)
static uint64_t read_gs_reg(uint32_t offset) {
    uint64_t result;
    __asm__ __volatile__("movq %%gs:%1, %0" : "=r"(result) : "m"(*(uint64_t*)(size_t)offset) : "memory");
    return result;
}
#else
static uint64_t read_gs_reg(uint32_t offset) {
    (void)offset;
    return 0;
}
#endif

/* ── String Obfuscation: XOR-encoded at compile time ── */
static const uint8_t enc_sample_id[] = {
    0x67, 0x34, 0x5f, 0x30, 0x31, 0x5f, 0x70, 0x65,
    0x62, 0x5f, 0x64, 0x65, 0x62, 0x75, 0x67, 0x67,
    0x65, 0x72, 0x00
};
static const uint8_t enc_technique[] = {
    0x50, 0x45, 0x42, 0x42, 0x65, 0x69, 0x6e, 0x67,
    0x44, 0x65, 0x62, 0x75, 0x67, 0x67, 0x65, 0x64,
    0x5f, 0x43, 0x6c, 0x65, 0x61, 0x6e, 0x00
};

static void decode_string(const uint8_t *enc, char *out, size_t max_len) {
    size_t i;
    for (i = 0; i < max_len - 1 && enc[i] != 0; i++) {
        out[i] = (char)(enc[i] ^ 0x5A);
    }
    out[i] = '\0';
}

/* ── CRC32 Implementation (self-contained) ── */
static uint32_t crc32_table[256];
static int crc32_table_ready = 0;

static void build_crc32_table(void) {
    if (crc32_table_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t crc = i;
        for (int j = 0; j < 8; j++)
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        crc32_table[i] = crc;
    }
    crc32_table_ready = 1;
}

static uint32_t compute_crc32(const char *data, size_t len) {
    build_crc32_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = crc32_table[(crc ^ (unsigned char)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Self-Contained Proof Writer ── */
static int write_proof_file(const char *sample_id, const char *technique) {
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
    uint32_t checksum = compute_crc32(chk_input, strlen(chk_input));

    /* 3. Format proof line */
    char proof_line[512];
    int  proof_len = snprintf(proof_line, sizeof(proof_line),
                              "%s|%s|%llu|%08x\n",
                              sample_id, technique,
                              (unsigned long long)unix_ts, checksum);

    /* 4. Write to proof file (overwrite) */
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

/* ── Dynamic API Resolution for PEB Access ── */
typedef LONG (WINAPI *PNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    ULONG ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

static int check_peb_debugger_status_dynamic(void) {
    HMODULE hNtdll = LoadLibraryA("ntdll.dll");
    if (!hNtdll) {
        fprintf(stderr, "[-] Failed to load ntdll.dll.\n");
        return -1;
    }

    PNtQueryInformationProcess pNtQuery = (PNtQueryInformationProcess)
        GetProcAddress(hNtdll, "NtQueryInformationProcess");
    if (!pNtQuery) {
        fprintf(stderr, "[-] Failed to resolve NtQueryInformationProcess.\n");
        FreeLibrary(hNtdll);
        return -1;
    }

    /* ProcessBasicInformation = 0 */
    struct {
        ULONG Reserved1;
        PVOID Reserved2;
        PVOID PebBaseAddress;
        ULONG_PTR Reserved3[2];
        ULONG_PTR UniqueProcessId;
        PVOID Reserved4;
    } proc_info;

    NTSTATUS status = pNtQuery(
        GetCurrentProcess(),
        0, /* ProcessBasicInformation */
        &proc_info,
        sizeof(proc_info),
        NULL
    );

    FreeLibrary(hNtdll);

    if (status != 0 || !proc_info.PebBaseAddress) {
        fprintf(stderr, "[-] NtQueryInformationProcess failed.\n");
        return -1;
    }

    /* Read BeingDebugged byte directly from PEB at known offset */
    uint8_t being_debugged = *(volatile uint8_t*)((uintptr_t)proc_info.PebBaseAddress + PEB_BEING_DEBUGGED_OFFSET);
    return (int)being_debugged;
}

/* ── Indirect PEB Access Pattern (GS register) ── */
static int check_peb_debugger_status_gs(void) {
    uint64_t teb_self    = read_gs_reg(0x00);  /* NtTib.SelfPointer */
    uint64_t stack_base  = read_gs_reg(0x08);  /* NtTib.StackBase */
    uint64_t stack_limit = read_gs_reg(0x10);  /* NtTib.StackLimit */
    uint64_t peb_ptr     = read_gs_reg(0x60);  /* ProcessEnvironmentBlock */

    /* Validate TEB structure */
    if (teb_self == 0 || stack_base == 0 || stack_limit == 0 || peb_ptr == 0) {
        return -1;
    }

    /* Read BeingDebugged byte directly from PEB at known offset */
    uint8_t being_debugged = *(volatile uint8_t*)(peb_ptr + PEB_BEING_DEBUGGED_OFFSET);
    return (int)being_debugged;
}

/* ── Control Flow Helper: Environment Validation ── */
static int validate_runtime_environment(void) {
    int status = check_peb_debugger_status_gs();

    /* Fallback to dynamic API if GS register read fails */
    if (status == -1) {
        fprintf(stderr, "[*] GS register read failed, trying dynamic API.\n");
        status = check_peb_debugger_status_dynamic();
    }

    if (status == -1) {
        fprintf(stderr, "[!] Runtime environment check incomplete.\n");
        return -1;
    }

    fprintf(stderr, "[*] Environment validation code: 0x%02X\n", (unsigned int)status);
    return status;
}

/* ── Data Flow Transformation: Proof Workflow with Obfuscation ── */
static int execute_proof_workflow_obfuscated(void) {
    char sample_id[64];
    char technique[64];

    /* Decode strings at runtime to avoid plaintext in .rdata */
    decode_string(enc_sample_id, sample_id, sizeof(sample_id));
    decode_string(enc_technique, technique, sizeof(technique));

    /* Additional checksum on decoded strings for feature density */
    uint32_t str_hash = compute_crc32(sample_id, strlen(sample_id));
    str_hash ^= compute_crc32(technique, strlen(technique));
    (void)str_hash;

    /* Invoke proof mechanism with decoded strings */
    return write_proof_file(sample_id, technique);
}

int main(void) {
    int env_status;
    int final_status = EXIT_FAILURE;

    /* 1. Validate runtime environment via indirect PEB access */
    env_status = validate_runtime_environment();

    if (env_status == -1) {
        fprintf(stderr, "[-] Initialization failed.\n");
        return EXIT_FAILURE;
    }

    /* 2. Branching logic based on environment validation */
    if (env_status != 0) {
        fprintf(stderr, "[-] Hostile environment detected. Terminating.\n");
        final_status = EXIT_FAILURE;
    } else {
        fprintf(stderr, "[+] Environment check passed. Proceeding.\n");

        /* 3. Execute proof workflow with obfuscated strings */
        if (execute_proof_workflow_obfuscated() != 0) {
            fprintf(stderr, "[-] Operation completion failed.\n");
            final_status = EXIT_FAILURE;
        } else {
            fprintf(stderr, "[+] Operation completed successfully.\n");
            final_status = EXIT_SUCCESS;
        }
    }

    return final_status;
}
