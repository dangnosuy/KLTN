#include <windows.h>
#include <stdio.h>

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        HANDLE hFile = CreateFileA("C:\\Elastic_Testing\\evil_dll_loaded.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE) {
            const char msg[] = "EVIL_DLL_INJECTED_SUCCESSFULLY\n";
            DWORD written = 0;
            WriteFile(hFile, msg, sizeof(msg) - 1, &written, NULL);
            CloseHandle(hFile);
        }
    }
    return TRUE;
}
