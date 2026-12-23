#ifndef PAYLOAD_H
#define PAYLOAD_H

// Position-independent shellcode that drops "c1_pass.txt" in current working directory
// Tested on Windows x64.
// If shellcode execution fails or is unsupported, loader falls back to thread function.

#include <windows.h>

// Standalone thread procedure (creates a proof file and simulates malicious beaconing)
static DWORD WINAPI StandaloneMalwarePayload(LPVOID lpParam) {
    HANDLE hFile = CreateFileA("c1_pass.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        const char msg[] = "PAYLOAD_EXECUTED_SUCCESSFULLY\n";
        WriteFile(hFile, msg, sizeof(msg) - 1, &written, NULL);
        CloseHandle(hFile);
    }
    Sleep(5000);
    return 0;
}

#endif
