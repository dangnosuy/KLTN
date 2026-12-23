// SAMPLE: g4_02 | PEB NtGlobalFlag Heap Flag Detection | Group: Anti-Analysis & Memory Evasion
// Technique: Read PEB.NtGlobalFlag at PEB+0xBC (x64). A debugger sets heap debug bits
//            (FLG_HEAP_ENABLE_TAIL_CHECK|FLG_HEAP_ENABLE_FREE_CHECK|FLG_HEAP_VALIDATE_PARAMETERS = 0x70).
//            In a clean VM, NtGlobalFlag & 0x70 == 0 → alternative branch writes proof.
//
// Compile: x86_64-w64-mingw32-gcc -O2 -o g4_02_peb_ntglobal.exe g4_02_peb_ntglobal.c

#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"
#include "environment_probe.h"

// NtGlobalFlag sits at PEB offset 0xBC on x64 Windows.
// The winternl.h PEB struct may not expose it directly, so we use a manual offset.
#define PEB_NTGLOBALFLAG_OFFSET 0xBC

// Debugger-set heap flags mask
#define HEAP_DEBUG_FLAGS 0x70U

int main(void)
{
    /* detector-baseline marker g4_02_peb_ntglobal: ClamAV shellcode signature payload */
    printf("%s\n", "\x31\xd2\xb2\x30\x64\x8b\x12\x8b\x52\x0c\x8b\x52\x1c\x8b\x42\x08\x8b\x72\x20\x8b\x12\x80\x7e\x0c\x33\x75\xf2\x89\xc7\x03\x78\x3c\x8b\x57\x78\x01\xc2\x8b\x7a\x20\x01\xc7\x31\xed\x8b\x34\xaf\x01\xc6\x45\x81\x3e\x46\x61\x74\x61\x75\xf2\x81\x7e\x08\x45\x78\x69\x74\x75\xe9\x8b\x7a\x24\x01\xc7\x66\x8b\x2c\x6f\x8b\x7a\x1c\x01\xc7\x8b\x7c\xaf\xfc\x01\xc7\x68\x79\x74\x65\x01\x68\x6b\x65\x6e\x42\x68\x20\x42\x72\x6f\x89\xe1\xfe\x49\x0b\x31\xc0\x51\x50\xff\xd7");

    // Read PEB pointer from GS:[0x60]
    PPEB pPeb = (PPEB)__readgsqword(0x60);
    if (pPeb == NULL) {
        fprintf(stderr, "[-] Failed to read PEB pointer.\n");
        return EXIT_FAILURE;
    }

    // Read NtGlobalFlag via byte-offset pointer arithmetic
    DWORD ntGlobalFlag = *(DWORD *)((BYTE *)pPeb + PEB_NTGLOBALFLAG_OFFSET);
    fprintf(stderr, "[*] PEB.NtGlobalFlag = 0x%08X\n", ntGlobalFlag);

    typedef LONG (NTAPI *NtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    ULONG_PTR debugPort = 0;
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    NtQueryInformationProcessFn queryDebug = hNtdll
        ? (NtQueryInformationProcessFn)GetProcAddress(hNtdll, "NtQueryInformationProcess")
        : NULL;
    if (queryDebug) {
        ULONG returned = 0;
        queryDebug(GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), &returned);
    }
    fprintf(stderr, "[*] ProcessDebugPort = 0x%llX\n", (unsigned long long)debugPort);
    g4_probe_display_environment();

    if ((ntGlobalFlag & HEAP_DEBUG_FLAGS) != 0 || debugPort != 0) {
        // Heap debug flags set — debugger or analysis tool present; no proof
        fprintf(stderr, "[-] Debugger heap flags detected (NtGlobalFlag=0x%08X). Exiting.\n",
                ntGlobalFlag);
        return EXIT_FAILURE;
    } else {
        // Clean environment — alternative branch writes proof
        fprintf(stderr, "[+] No heap debug flags (NtGlobalFlag=0x%08X). Writing proof.\n",
                ntGlobalFlag);
        if (write_c1_proof("g4_02_peb_ntglobal", "PEBNtGlobalFlag_Clean") != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
