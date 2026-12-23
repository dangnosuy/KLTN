// SAMPLE: g4_14 | Hypervisor Bit Detection via CPUID | Group: Anti-Analysis & Memory Evasion
// Technique: Issue CPUID with leaf 1. ECX bit 31 is the "hypervisor present" bit.
//            VMware, VirtualBox, Hyper-V and most hypervisors set this bit.
//            Proof is ALWAYS written after a successful CPUID execution; the technique string
//            encodes the detected environment ("Hypervisor_VM_Detected" or "Hypervisor_BM_Detected").
//            This is a recon-success sample: writing proof represents successfully executing
//            the detection technique and determining the environment type.
//
// Compile: x86_64-w64-mingw32-gcc -O2 -o g4_14_cpuid_hypervisor.exe g4_14_cpuid_hypervisor.c

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#ifdef __GNUC__
#  include <cpuid.h>
#else
#  include <intrin.h>
#endif
#include "../shared/c1_proof.h"

/* ── Hypervisor present bit in CPUID leaf 1, ECX ── */
#define HYPERVISOR_BIT 31

/* ── Auxiliary workload: 4x4 matrix multiply ── */
static void aux_matrix_compute(unsigned int *out_checksum) {
    double mat_a[4][4] = {
        {1.0, 2.0, 3.0, 4.0},
        {0.5, 1.5, 2.5, 3.5},
        {2.0, 1.0, 0.5, 1.0},
        {3.0, 2.0, 1.0, 0.5}
    };
    double mat_b[4][4] = {
        {1.0, 0.0, 0.0, 0.0},
        {0.0, 1.0, 0.0, 0.0},
        {0.0, 0.0, 1.0, 0.0},
        {0.0, 0.0, 0.0, 1.0}
    };
    double result[4][4];
    unsigned int sum = 0;
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            double acc = 0.0;
            for (int k = 0; k < 4; k++) {
                acc += mat_a[i][k] * mat_b[k][j];
            }
            result[i][j] = acc;
            sum += (unsigned int)(acc * 100.0);
        }
    }
    *out_checksum = sum;
}

/* ── Auxiliary workload: CRC32 over arbitrary data ── */
static uint32_t aux_crc32_compute(const unsigned char *data, size_t length) {
    uint32_t tbl[256];
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        tbl[i] = c;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < length; i++)
        crc = tbl[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Dispatch state machine ── */
enum dispatch_stage {
    STAGE_START = 0,
    STAGE_CHECK_CPUID,
    STAGE_QUERY_LEAF1,
    STAGE_EXTRACT_BIT,
    STAGE_AUX_COMPUTE,
    STAGE_EMIT_PROOF,
    STAGE_COMPLETE
};

/* ── Dynamic API resolution helper (structural normalization) ── */
static void *resolve_api(const char *dll_name, const char *func_name) {
    char dll_path[MAX_PATH];
    strncpy(dll_path, dll_name, sizeof(dll_path) - 1);
    dll_path[sizeof(dll_path) - 1] = '\0';
    HMODULE hMod = LoadLibraryA(dll_path);
    if (!hMod) return NULL;
    void *proc = (void *)GetProcAddress(hMod, func_name);
    return proc;
}

/* ── Portable CPUID wrapper ── */
static void do_cpuid(unsigned int leaf, unsigned int *a, unsigned int *b,
                     unsigned int *c, unsigned int *d) {
#ifdef __GNUC__
    __cpuid(leaf, *a, *b, *c, *d);
#else
    int regs[4];
    __cpuid(regs, (int)leaf);
    *a = (unsigned int)regs[0];
    *b = (unsigned int)regs[1];
    *c = (unsigned int)regs[2];
    *d = (unsigned int)regs[3];
#endif
}

int main(void) {
    enum dispatch_stage stage = STAGE_START;
    unsigned int reg_eax = 0, reg_ebx = 0, reg_ecx = 0, reg_edx = 0;
    unsigned int max_leaf = 0;
    int hypervisor_bit = 0;
    unsigned int aux_sum = 0;
    const char *env_label = NULL;
    int proof_rc = -1;

    /* Demonstrate dynamic resolution pattern for structural normalization */
    void *p_isdbg = resolve_api("kernel32.dll", "IsDebuggerPresent");
    void *p_getsys = resolve_api("kernel32.dll", "GetSystemInfo");
    fprintf(stderr, "[*] Resolved IsDebuggerPresent=%p GetSystemInfo=%p\n", p_isdbg, p_getsys);

    /* State machine dispatch */
    while (stage != STAGE_COMPLETE) {
        switch (stage) {

        case STAGE_START:
            fprintf(stderr, "[*] Initializing CPUID hypervisor detection...\n");
            stage = STAGE_CHECK_CPUID;
            break;

        case STAGE_CHECK_CPUID:
            /* Query max supported leaf via CPUID leaf 0 */
            do_cpuid(0, &reg_eax, &reg_ebx, &reg_ecx, &reg_edx);
            max_leaf = reg_eax;
            fprintf(stderr, "[*] Max CPUID leaf: %u\n", max_leaf);
            if (max_leaf < 1) {
                fprintf(stderr, "[-] CPUID leaf 1 not supported on this processor.\n");
                return EXIT_FAILURE;
            }
            stage = STAGE_QUERY_LEAF1;
            break;

        case STAGE_QUERY_LEAF1:
            /* Execute CPUID leaf 1 for feature flags */
            do_cpuid(1, &reg_eax, &reg_ebx, &reg_ecx, &reg_edx);
            fprintf(stderr, "[*] CPUID leaf 1: EAX=0x%08X EBX=0x%08X ECX=0x%08X EDX=0x%08X\n",
                    reg_eax, reg_ebx, reg_ecx, reg_edx);
            stage = STAGE_EXTRACT_BIT;
            break;

        case STAGE_EXTRACT_BIT: {
            /* Extract hypervisor present bit: ECX[31] */
            unsigned int ecx_val = reg_ecx;
            unsigned int mask = 1u << HYPERVISOR_BIT;
            hypervisor_bit = (ecx_val & mask) ? 1 : 0;
            fprintf(stderr, "[*] CPUID leaf 1: EAX=0x%08X ECX=0x%08X, Hypervisor bit=%d\n",
                    reg_eax, reg_ecx, hypervisor_bit);

            if (hypervisor_bit) {
                fprintf(stderr, "[+] Hypervisor bit SET — running inside a virtual machine.\n");
                env_label = "Hypervisor_VM_Detected";
            } else {
                fprintf(stderr, "[+] Hypervisor bit CLEAR — appears to be bare metal.\n");
                env_label = "Hypervisor_BM_Detected";
            }
            stage = STAGE_AUX_COMPUTE;
            break;
        }

        case STAGE_AUX_COMPUTE: {
            /* Auxiliary workload: matrix multiply */
            aux_matrix_compute(&aux_sum);
            fprintf(stderr, "[*] Auxiliary matrix checksum=%u\n", aux_sum);

            /* Auxiliary workload: CRC32 over CPUID register snapshot */
            unsigned char snapshot[16];
            memcpy(snapshot, &reg_eax, 4);
            memcpy(snapshot + 4, &reg_ebx, 4);
            memcpy(snapshot + 8, &reg_ecx, 4);
            memcpy(snapshot + 12, &reg_edx, 4);
            uint32_t snap_crc = aux_crc32_compute(snapshot, 16);
            fprintf(stderr, "[*] CPUID register CRC32=0x%08X\n", snap_crc);
            stage = STAGE_EMIT_PROOF;
            break;
        }

        case STAGE_EMIT_PROOF:
            fprintf(stderr, "[+] CPUID executed successfully. Writing proof: %s\n", env_label);
            proof_rc = write_c1_proof("g4_14_cpuid_hypervisor", env_label);
            if (proof_rc != 0) {
                fprintf(stderr, "[-] Failed to write proof.\n");
                return EXIT_FAILURE;
            }
            stage = STAGE_COMPLETE;
            break;

        case STAGE_COMPLETE:
            break;

        default:
            fprintf(stderr, "[-] Unexpected dispatch state.\n");
            return EXIT_FAILURE;
        }
    }

    return EXIT_SUCCESS;
}
