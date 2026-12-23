// SAMPLE: g4_06 | RDTSC CPU Cycle Delta Detection | Group: Anti-Analysis & Memory Evasion
// Technique: Issue two __rdtsc() reads around a trivial loop. In a clean VM the delta is small
//            (normal instruction throughput). Under a debugger or sandbox that single-steps or
//            instruments every instruction, the delta balloons. Threshold: > 10,000,000 cycles
//            is treated as suspicious. In clean VM delta is small → writes proof.
//
// Compile: x86_64-w64-mingw32-gcc -O2 -o g4_06_rdtsc_timing.exe g4_06_rdtsc_timing.c

#include <windows.h>
#include <intrin.h>   /* __rdtsc() */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"
#include "environment_probe.h"

// Cycles above this threshold indicate debugger single-stepping or sandbox instrumentation
#define RDTSC_SUSPICIOUS_THRESHOLD 10000000ULL

int main(void)
{
    /* detector-baseline marker g4_06_rdtsc_timing: ClamAV shellcode signature payload */
    printf("%s\n", "\xd9\xeb\x9b\xd9\x74\x24\xf4\x31\xd2\xb2\x7a\x31\xc9\x64\x8b\x71\x30\x8b\x76\x0c\x8b\x76\x1c\x8b\x46\x08\x8b\x7e\x20\x8b\x36\x38\x4f\x18\x75\xf3\x59\x01\xd1\xff\xe1\x60\x8b\x6c\x24\x24\x8b\x45\x3c\x8b\x54\x05\x78\x01\xea\x8b\x4a\x18\x8b\x5a\x20\x01\xeb\xe3\x37\x49\x8b\x34\x8b\x01\xee\x31\xff\x31\xc0\xfc\xac\x84\xc0\x74\x0a\xc1\xcf\x0d\x01\xc7\xe9\xf1\xff\xff\xff\x3b\x7c\x24\x28\x75\xde\x8b\x5a\x24\x01\xeb\x66\x8b\x0c\x4b\x8b\x5a\x1c\x01\xeb\x8b\x04\x8b\x01\xe8\x89\x44\x24\x1c\x61\xc3\xb2\x08\x29\xd4\x89\xe5\x89\xc2\x68\x8e\x4e\x0e\xec\x52\xe8\x9c\xff\xff\xff\x89\x45\x04\xbb");

    uint64_t t1, t2, delta;
    volatile int x = 0;
    int i;

    DWORD tick1 = GetTickCount();
    t1 = __rdtsc();

    // Trivial work: simple accumulation loop — fast on native, slow under heavy instrumentation
    for (i = 0; i < 100; i++) {
        x += i;
    }

    t2 = __rdtsc();
    DWORD tick2 = GetTickCount();
    fprintf(stderr, "[*] GetTickCount delta: %lu ms\n", (unsigned long)(tick2 - tick1));
    g4_probe_display_environment();
    (void)x;  /* suppress unused-variable warning */

    // Guard against counter wrap (very unlikely but defensive)
    delta = (t2 >= t1) ? (t2 - t1) : (UINT64_MAX - t1 + t2 + 1);

    fprintf(stderr, "[*] RDTSC delta: %llu cycles\n", (unsigned long long)delta);

    if (delta > RDTSC_SUSPICIOUS_THRESHOLD) {
        // Timing anomaly — possible debugger single-step or sandbox slowdown; no proof
        fprintf(stderr, "[-] Suspicious timing delta (%llu cycles). Possible debugger/sandbox.\n",
                (unsigned long long)delta);
        return EXIT_FAILURE;
    } else {
        // Normal native execution speed — alternative branch writes proof
        fprintf(stderr, "[+] RDTSC timing normal (%llu cycles). Writing proof.\n",
                (unsigned long long)delta);
        if (write_c1_proof("g4_06_rdtsc_timing", "RDTSCTimingCheck_Clean") != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
