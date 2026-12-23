
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define PEB_NTGLOBALFLAG_OFFSET 0xBC

#define HEAP_DEBUG_FLAGS 0x70U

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

    PPEB pPeb = (PPEB)__readgsqword(0x60);
    if (pPeb == NULL) {
        fprintf(stderr, "[-] Failed to read PEB pointer.\n");
        return EXIT_FAILURE;
    }

    DWORD ntGlobalFlag = *(DWORD *)((BYTE *)pPeb + PEB_NTGLOBALFLAG_OFFSET);
    fprintf(stderr, "[*] PEB.NtGlobalFlag = 0x%08X\n", ntGlobalFlag);

    if ((ntGlobalFlag & HEAP_DEBUG_FLAGS) != 0) {
        fprintf(stderr, "[-] Debugger heap flags detected (NtGlobalFlag=0x%08X). Exiting.\n",
                ntGlobalFlag);
        return EXIT_FAILURE;
    } else {
        fprintf(stderr, "[+] No heap debug flags (NtGlobalFlag=0x%08X). Writing proof.\n",
                ntGlobalFlag);
        if (write_c1_proof("g4_02_peb_ntglobal", "PEBNtGlobalFlag_Clean") != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
