
#include "../shared/c1_proof.h"
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define SAMPLE_ID      "g3_14_custom_getprocaddress"
#define TECHNIQUE_NAME "CustomGetProcAddress"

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

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void) {
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    HMODULE hK32 = CustomGetModuleHandle(L"kernel32.dll");
    if (!hK32) {
        fprintf(stderr, "[-] CustomGetModuleHandle failed to locate kernel32.dll\n");
        return EXIT_FAILURE;
    }
    printf("[+] CustomGetModuleHandle resolved kernel32.dll at: 0x%p\n", hK32);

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

    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    printf("[+] Custom PE parser API resolution completed. Proof verified.\n");
    return EXIT_SUCCESS;
}
