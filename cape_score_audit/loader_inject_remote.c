// AUDIT LOADER A: Remote thread injection loader (RWX + shellcode stub)
// Purpose: exercise CAPE memory_execution/injection scoring rules.
// Compile: x86_64-w64-mingw32-gcc -O2 -o build/loader_inject_remote.exe loader_inject_remote.c
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef struct _REMOTE_PARAMS {
    UINT_PTR pfnSleep;      // offset 0x00
    DWORD    dwSleepMs;     // offset 0x08
} REMOTE_PARAMS;

// rcx = REMOTE_PARAMS*
// loop { Sleep(params->dwSleepMs); }
static const unsigned char g_RemoteStubX64[] = {
    0x48, 0x89, 0xCB,                   // mov rbx, rcx
    0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
    0x8B, 0x4B, 0x08,                   // loop: mov ecx, [rbx+0x08]
    0xFF, 0x13,                         // call qword ptr [rbx]  (Sleep)
    0xEB, 0xF9                          // jmp loop
};

int main(void) {
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);

    if (!CreateProcessA("C:\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "[loaderA] CreateProcess failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    Sleep(800);

    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    FARPROC pfnSleep = GetProcAddress(hKernel32, "Sleep");

    LPVOID remote = VirtualAllocEx(pi.hProcess, NULL, 0x1000,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remote) {
        fprintf(stderr, "[loaderA] VirtualAllocEx failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    REMOTE_PARAMS params;
    params.pfnSleep = (UINT_PTR)pfnSleep;
    params.dwSleepMs = 1000;

    if (!WriteProcessMemory(pi.hProcess, remote, g_RemoteStubX64, sizeof(g_RemoteStubX64), NULL)) {
        fprintf(stderr, "[loaderA] WriteProcessMemory(stub) failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }
    LPVOID remoteParams = (LPVOID)((uintptr_t)remote + 0x100);
    if (!WriteProcessMemory(pi.hProcess, remoteParams, &params, sizeof(params), NULL)) {
        fprintf(stderr, "[loaderA] WriteProcessMemory(params) failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    HANDLE hThread = CreateRemoteThread(pi.hProcess, NULL, 0,
                                        (LPTHREAD_START_ROUTINE)remote, remoteParams, 0, NULL);
    if (!hThread) {
        fprintf(stderr, "[loaderA] CreateRemoteThread failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    printf("[loaderA] shellcode injected into notepad pid=%lu\n", pi.dwProcessId);
    Sleep(500);
    CloseHandle(hThread);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return EXIT_SUCCESS;
}
