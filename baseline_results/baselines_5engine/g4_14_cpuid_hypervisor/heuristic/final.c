
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __GNUC__
#  include <cpuid.h>   
#else
#  include <intrin.h>  
#endif
#include "../shared/c1_proof.h"

#define HYPERVISOR_BIT 31

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void)
{
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;

#ifdef __GNUC__
    __cpuid(1, eax, ebx, ecx, edx);
#else
    int cpuid_buf[4] = {0};
    __cpuid(cpuid_buf, 1);
    eax = (unsigned int)cpuid_buf[0];
    ebx = (unsigned int)cpuid_buf[1];
    ecx = (unsigned int)cpuid_buf[2];
    edx = (unsigned int)cpuid_buf[3];
#endif

    int hypervisor_bit = (int)((ecx >> HYPERVISOR_BIT) & 1U);
    fprintf(stderr, "[*] CPUID leaf 1: EAX=0x%08X ECX=0x%08X, Hypervisor bit=%d\n",
            eax, ecx, hypervisor_bit);

    const char *env_label = hypervisor_bit ? "Hypervisor_VM_Detected" : "Hypervisor_BM_Detected";

    if (hypervisor_bit) {
        fprintf(stderr, "[+] Hypervisor bit SET — running inside a virtual machine.\n");
    } else {
        fprintf(stderr, "[+] Hypervisor bit CLEAR — appears to be bare metal.\n");
    }

    fprintf(stderr, "[+] CPUID executed successfully. Writing proof: %s\n", env_label);
    if (write_c1_proof("g4_14_cpuid_hypervisor", env_label) != 0) {
        fprintf(stderr, "[-] Failed to write proof.\n");
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
