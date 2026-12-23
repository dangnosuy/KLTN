// benign: CreateThread suspended then resume (execution control lookalike)
#include <windows.h>
#include <stdio.h>
static DWORD WINAPI work(LPVOID arg) { Sleep(10); return 0; }
int main(void) {
    HANDLE t = CreateThread(NULL, 0, work, NULL, CREATE_SUSPENDED, NULL);
    if (!t) return 1;
    ResumeThread(t);
    WaitForSingleObject(t, 2000);
    CloseHandle(t);
    printf("thread done\n");
    return 0;
}
