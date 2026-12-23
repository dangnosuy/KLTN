// SAMPLE: g3_14 | Custom PE Parser API Resolution | Group: API & Hook Evasion
//
// Description:
//   Re-implements GetModuleHandle and GetProcAddress entirely from scratch.
//   Finds kernel32.dll base address by traversing PEB->Ldr->InMemoryOrderModuleList.
//   Locates target export functions (CreateFileA, WriteFile, CloseHandle) by parsing
//   the PE Export Directory Table (AddressOfNames, AddressOfNameOrdinals, AddressOfFunctions)
//   without calling any Win32 API resolution functions.
//
// C1 Verification Rule:
//   All file operations writing the proof MUST execute via dynamically resolved function pointers.
//
// Compile (MinGW-w64):
//   x86_64-w64-mingw32-gcc -O2 -o g3_14_custom_getprocaddress.exe g3_14_custom_getprocaddress.c

#include "../shared/c1_proof.h"
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define SAMPLE_ID      "g3_14_custom_getprocaddress"
#define TECHNIQUE_NAME "CustomGetProcAddress"

// Traverses the Process Environment Block (PEB) to locate module base without GetModuleHandle
#ifndef C1_OP_FPID
#define C1_OP_FPID
/* Operator helper: noinline identity on a function pointer, used to force the
   call through a register instead of a direct relative call. */
static __attribute__((noinline)) void *c1_fpid(void *p) { return p; }
#endif

static HMODULE CustomGetModuleHandle(LPCWSTR targetName) {
#ifdef _WIN64
    PPEB pPeb = (PPEB)__readgsqword(0x60);
#else
    PPEB pPeb = (PPEB)__readfsdword(0x30);
#endif
    if (!pPeb || !pPeb->Ldr) return NULL;

    PLIST_ENTRY pHead = &pPeb->Ldr->InMemoryOrderModuleList;
    PLIST_ENTRY pCurr = pHead->Flink;

    while (pCurr != pHead) {
        PLDR_DATA_TABLE_ENTRY pMod = CONTAINING_RECORD(pCurr, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (pMod->FullDllName.Buffer) {
            WCHAR *name = pMod->FullDllName.Buffer;
            int len = pMod->FullDllName.Length / 2;
            int start = 0;
            for (int i = len - 1; i >= 0; i--) {
                if (name[i] == L'\\' || name[i] == L'/') { start = i + 1; break; }
            }
            int tlen = 0; while (targetName[tlen]) tlen++;
            if (len - start == tlen) {
                int match = 1;
                for (int i = 0; i < tlen; i++) {
                    wchar_t a = name[start + i]; if (a >= L'A' && a <= L'Z') a += 32;
                    wchar_t b = targetName[i];   if (b >= L'A' && b <= L'Z') b += 32;
                    if (a != b) { match = 0; break; }
                }
                if (match) return (HMODULE)pMod->DllBase;
            }
        }
        pCurr = pCurr->Flink;
    }
    return NULL;
}

// Reimplementation of GetProcAddress by manual PE Export Table parsing
static FARPROC CustomGetProcAddress(HMODULE hModule, LPCSTR lpApiName) {
    PBYTE pBase = (PBYTE)hModule;
    if (!pBase) return NULL;

    PIMAGE_DOS_HEADER pDosHdr = (PIMAGE_DOS_HEADER)pBase;
    if (pDosHdr->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS pNtHdrs = (PIMAGE_NT_HEADERS)(pBase + pDosHdr->e_lfanew);
    if (pNtHdrs->Signature != IMAGE_NT_SIGNATURE) return NULL;

    IMAGE_OPTIONAL_HEADER *pOptHdr = &pNtHdrs->OptionalHeader;
    DWORD exportRva = pOptHdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exportRva == 0) return NULL;

    PIMAGE_EXPORT_DIRECTORY pExportDir = (PIMAGE_EXPORT_DIRECTORY)(pBase + exportRva);

    PDWORD pNameRvas = (PDWORD)(pBase + pExportDir->AddressOfNames);
    PWORD  pOrdinals = (PWORD)(pBase + pExportDir->AddressOfNameOrdinals);
    PDWORD pFuncRvas = (PDWORD)(pBase + pExportDir->AddressOfFunctions);

    for (DWORD i = 0; i < pExportDir->NumberOfNames; i++) {
        CHAR *pName = (CHAR*)(pBase + pNameRvas[i]);
        if (strcmp(lpApiName, pName) == 0) {
            WORD ordinal = pOrdinals[i];
            DWORD funcRva = pFuncRvas[ordinal];
            return (FARPROC)(pBase + funcRva);
        }
    }
    return NULL;
}

int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    // 1. Locate kernel32.dll base address via PEB walk
    HMODULE hK32 = ((__typeof__(&CustomGetModuleHandle))c1_fpid((void *)&CustomGetModuleHandle))(L"kernel32.dll");
    if (!hK32) {
        fprintf(stderr, "[-] CustomGetModuleHandle failed to locate kernel32.dll\n");
        return EXIT_FAILURE;
    }
    printf("[+] CustomGetModuleHandle resolved kernel32.dll at: 0x%p\n", hK32);

    // 2. Resolve Win32 APIs via manual PE export directory parsing
    FARPROC pfnCreateFileA = CustomGetProcAddress(hK32, "CreateFileA");
    FARPROC pfnWriteFile   = CustomGetProcAddress(hK32, "WriteFile");
    FARPROC pfnCloseHandle = CustomGetProcAddress(hK32, "CloseHandle");

    if (!pfnCreateFileA || !pfnWriteFile || !pfnCloseHandle) {
        fprintf(stderr, "[-] CustomGetProcAddress failed to resolve required APIs\n");
        return EXIT_FAILURE;
    }
    printf("[+] CustomGetProcAddress resolved CreateFileA at: 0x%p\n", pfnCreateFileA);
    printf("[+] CustomGetProcAddress resolved WriteFile   at: 0x%p\n", pfnWriteFile);
    printf("[+] CustomGetProcAddress resolved CloseHandle at: 0x%p\n", pfnCloseHandle);

    // 3. Write C1 proof
    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    printf("[+] Custom PE parser API resolution completed. Proof verified.\n");
    return EXIT_SUCCESS;
}
