// benign: VirtualAlloc RWX in own process + benign math loop + exit (no exec)
#include <windows.h>
#include <stdio.h>
int main(void) {
    LPVOID p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return 1;
    unsigned char *b = (unsigned char *)p;
    for (int i = 0; i < 4096; i++) b[i] = (unsigned char)(i * 31);
    DWORD sum = 0; for (int i = 0; i < 4096; i++) sum += b[i];
    printf("sum=%lu\n", (unsigned long)sum);
    VirtualFree(p, 0, MEM_RELEASE);
    return 0;
}
