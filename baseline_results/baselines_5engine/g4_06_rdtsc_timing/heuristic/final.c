
#include <windows.h>
#include <intrin.h>   
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define RDTSC_SUSPICIOUS_THRESHOLD 10000000ULL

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

    uint64_t t1, t2, delta;
    volatile int x = 0;
    int i;

    t1 = __rdtsc();

    for (i = 0; i < 100; i++) {
        x += i;
    }

    t2 = __rdtsc();
    (void)x;  

    delta = (t2 >= t1) ? (t2 - t1) : (UINT64_MAX - t1 + t2 + 1);

    fprintf(stderr, "[*] RDTSC delta: %llu cycles\n", (unsigned long long)delta);

    if (delta > RDTSC_SUSPICIOUS_THRESHOLD) {
        fprintf(stderr, "[-] Suspicious timing delta (%llu cycles). Possible debugger/sandbox.\n",
                (unsigned long long)delta);
        return EXIT_FAILURE;
    } else {
        fprintf(stderr, "[+] RDTSC timing normal (%llu cycles). Writing proof.\n",
                (unsigned long long)delta);
        if (write_c1_proof("g4_06_rdtsc_timing", "RDTSCTimingCheck_Clean") != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
