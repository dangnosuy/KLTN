
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define SLEEP_DURATION_MS       1000UL
#define SLEEP_MIN_EXPECTED_MS   500ULL

typedef VOID (WINAPI *pfn_Sleep_t)(DWORD);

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

    /* NATIVE_DYNAMIC_API_RESOLVED */
    char s_k32[] = {0x6b, 0x65, 0x72, 0x6e, 0x65, 0x6c, 0x33, 0x32, 0x2e, 0x64, 0x6c, 0x6c, 0x00};
    HMODULE h_k32 = LoadLibraryA(s_k32);
    if (!h_k32) return 1;
    char s_Sleep[] = {0x53, 0x6c, 0x65, 0x65, 0x70, 0x00};
    pfn_Sleep_t pfn_Sleep = (pfn_Sleep_t)GetProcAddress(h_k32, s_Sleep);
    if (!pfn_Sleep) return 1;

    ULONGLONG t1, t2, elapsed;

    t1 = GetTickCount64();
    pfn_Sleep(SLEEP_DURATION_MS);
    t2 = GetTickCount64();

    elapsed = (t2 >= t1) ? (t2 - t1) : 0ULL;
    fprintf(stderr, "[*] pfn_Sleep(%lu) elapsed: %llu ms\n",
            SLEEP_DURATION_MS, (unsigned long long)elapsed);

    if (elapsed < SLEEP_MIN_EXPECTED_MS) {
        fprintf(stderr,
                "[-] Sleep acceleration detected (elapsed=%llums < %llums). Sandbox likely.\n",
                (unsigned long long)elapsed,
                (unsigned long long)SLEEP_MIN_EXPECTED_MS);
        return EXIT_FAILURE;
    } else {
        fprintf(stderr, "[+] Sleep timing normal (%llums). Writing proof.\n",
                (unsigned long long)elapsed);
        if (write_c1_proof("g4_07_sleep_accel", "SleepAccelCheck_Clean") != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
