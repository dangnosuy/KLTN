// benign: writes own process memory region (WriteProcessMemory to self handle)
#include <windows.h>
#include <stdio.h>
int main(void) {
    DWORD buf[64] = {0};
    HANDLE h = GetCurrentProcess();
    SIZE_T written = 0;
    DWORD payload = 0x41414141;
    if (!WriteProcessMemory(h, buf, &payload, sizeof(payload), &written)) return 1;
    printf("written=%lu first=%08lX\n", (unsigned long)written, buf[0]);
    return 0;
}
