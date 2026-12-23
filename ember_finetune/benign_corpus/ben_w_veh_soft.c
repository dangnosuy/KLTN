// benign: registers VEH handler then divides safely (exception handling lookalike)
#include <windows.h>
#include <stdio.h>
static LONG WINAPI veh(EXCEPTION_POINTERS *ep) {
    if (ep->ExceptionRecord->ExceptionCode == 0xC0000094) return EXCEPTION_CONTINUE_SEARCH;
    return EXCEPTION_CONTINUE_SEARCH;
}
int main(void) {
    PVOID h = AddVectoredExceptionHandler(1, veh);
    volatile int x = 8, y = 2;
    printf("q=%d\n", x / y);
    if (h) RemoveVectoredExceptionHandler(h);
    return 0;
}
