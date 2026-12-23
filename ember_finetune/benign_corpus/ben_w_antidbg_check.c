// benign: IsDebuggerPresent + CheckRemoteDebuggerPresent + timing (anti-debug lookalike)
#include <windows.h>
#include <stdio.h>
int main(void) {
    BOOL dbg = IsDebuggerPresent();
    BOOL rdbg = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &rdbg);
    ULONGLONG t = GetTickCount64();
    Sleep(30);
    ULONGLONG el = GetTickCount64() - t;
    printf("dbg=%d rdbg=%d elapsed=%llu\n", dbg, rdbg, (unsigned long long)el);
    return 0;
}
