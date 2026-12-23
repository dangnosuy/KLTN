// benign: process enum (TH32) + registry read (like g5 but benign purpose)
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
int main(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    int n = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = {0}; pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) do { n++; } while (Process32NextW(snap, &pe));
        CloseHandle(snap);
    }
    HKEY k; char name[64] = {0}; DWORD sz = sizeof(name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        RegQueryValueExA(k, "ProductName", NULL, NULL, (BYTE*)name, &sz);
        RegCloseKey(k);
    }
    printf("procs=%d product=%s\n", n, name);
    return 0;
}
