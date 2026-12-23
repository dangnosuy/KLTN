// AUDIT LOADER C: discovery/recon loader (process enum, host info, registry, anti-debug).
// Purpose: exercise CAPE discovery/evasion group caps and the noise-signature filter.
// Compile: x86_64-w64-mingw32-gcc -O2 -o build/loader_recon_discovery.exe loader_recon_discovery.c
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>

int main(void) {
    // 1. Process enumeration via Toolhelp snapshot
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = {0};
        pe.dwSize = sizeof(pe);
        int count = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                count++;
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        printf("[loaderC] enumerated %d processes\n", count);
    }

    // 2. Host name + OS version via registry
    char computer[64] = {0};
    DWORD size = sizeof(computer);
    GetComputerNameA(computer, &size);

    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char product[128] = {0};
        DWORD productSize = sizeof(product);
        RegQueryValueExA(hKey, "ProductName", NULL, NULL, (LPBYTE)product, &productSize);
        RegCloseKey(hKey);
        printf("[loaderC] host=%s product=%s\n", computer, product);
    }

    // 3. Anti-debug checks
    if (IsDebuggerPresent()) {
        printf("[loaderC] debugger present\n");
    }
    BOOL remoteDbg = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDbg);

    // 4. Timing sanity (RDTSC-equivalent via GetTickCount64)
    ULONGLONG t0 = GetTickCount64();
    Sleep(50);
    ULONGLONG delta = GetTickCount64() - t0;
    printf("[loaderC] timing delta=%llu ms remoteDbg=%d\n",
           (unsigned long long)delta, remoteDbg);

    return EXIT_SUCCESS;
}
