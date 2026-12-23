
#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>


#define C1_EXCEPTION_CODE  0xE0C10001UL


static LONG WINAPI VehHandler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode == C1_EXCEPTION_CODE) {
        
        int rc = write_c1_proof("g2_04_veh_hijack", "VEHHijacking");
        if (rc != 0) {
            fprintf(stderr, "[veh_hijack] write_c1_proof returned %d\n", rc);
        }
        
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    
    return EXCEPTION_CONTINUE_SEARCH;
}

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void) {
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    
    PVOID hVeh = AddVectoredExceptionHandler(1 , VehHandler);
    if (!hVeh) {
        fprintf(stderr, "[veh_hijack] AddVectoredExceptionHandler failed: %lu\n",
                GetLastError());
        return EXIT_FAILURE;
    }
    printf("[veh_hijack] VEH registered. Raising custom exception 0x%08lX...\n",
           C1_EXCEPTION_CODE);

    
    RaiseException(C1_EXCEPTION_CODE, 0 , 0 , NULL);

    
    printf("[veh_hijack] Execution resumed after VEH handled the exception.\n");
    printf("[veh_hijack] C1 proof written from VEH callback — VEHHijacking verified.\n");

    
    RemoveVectoredExceptionHandler(hVeh);

    return EXIT_SUCCESS;
}
