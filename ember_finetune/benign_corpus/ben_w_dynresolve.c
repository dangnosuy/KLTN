// benign: GetModuleHandle + GetProcAddress dynamic resolve (API hiding lookalike)
#include <windows.h>
#include <stdio.h>
int main(void) {
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return 1;
    FARPROC pSleep = GetProcAddress(k32, "Sleep");
    FARPROC pExit = GetProcAddress(k32, "ExitProcess");
    printf("resolved: sleep=%p exit=%p\n", (void*)pSleep, (void*)pExit);
    if (pSleep) ((void(WINAPI*)(DWORD))pSleep)(20);
    return 0;
}
