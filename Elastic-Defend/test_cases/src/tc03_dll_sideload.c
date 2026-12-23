#include <windows.h>
#include <stdio.h>

// Dummy app that loads version.dll from local working directory first
int main() {
    printf("[*] TC03: DLL Side-Loading Simulation\n");
    printf("[*] Attempting to resolve version.dll from current working directory...\n");

    // Explicitly load local DLL (simulating vulnerable signed binary searching local dir)
    HMODULE hMod = LoadLibraryA("version.dll");
    if (hMod) {
        printf("[+] Successfully loaded version.dll from local dir! Handle: %p\n", hMod);
        FARPROC pFunc = GetProcAddress(hMod, "GetFileVersionInfoA");
        if (pFunc) {
            pFunc();
        }
        Sleep(3000);
        FreeLibrary(hMod);
    } else {
        printf("[-] Failed to load local version.dll: %lu\n", GetLastError());
    }
    return 0;
}
