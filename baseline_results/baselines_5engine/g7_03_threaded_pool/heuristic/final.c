
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define NUM_THREADS     4
#define INCREMENTS_EACH 1000

static volatile LONG g_counter = 0;

static DWORD WINAPI worker(LPVOID lpParam)
{
    (void)lpParam;
    for (int i = 0; i < INCREMENTS_EACH; i++) {
        InterlockedIncrement(&g_counter);
    }
    return 0;
}

typedef HANDLE (WINAPI *pfn_CreateThread_t)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_CloseHandle_t)(HANDLE);

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void)
{
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    /* NATIVE_DYNAMIC_API_RESOLVED */
    char s_k32[] = {0x6b, 0x65, 0x72, 0x6e, 0x65, 0x6c, 0x33, 0x32, 0x2e, 0x64, 0x6c, 0x6c, 0x00};
    HMODULE h_k32 = LoadLibraryA(s_k32);
    if (!h_k32) return 1;
    char s_CreateThread[] = {0x43, 0x72, 0x65, 0x61, 0x74, 0x65, 0x54, 0x68, 0x72, 0x65, 0x61, 0x64, 0x00};
    pfn_CreateThread_t pfn_CreateThread = (pfn_CreateThread_t)GetProcAddress(h_k32, s_CreateThread);
    if (!pfn_CreateThread) return 1;
    char s_CloseHandle[] = {0x43, 0x6c, 0x6f, 0x73, 0x65, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x00};
    pfn_CloseHandle_t pfn_CloseHandle = (pfn_CloseHandle_t)GetProcAddress(h_k32, s_CloseHandle);
    if (!pfn_CloseHandle) return 1;

    HANDLE threads[NUM_THREADS];

    for (int i = 0; i < NUM_THREADS; i++) {
        threads[i] = pfn_CreateThread(
            NULL,       
            0,          
            worker,
            NULL,
            0,
            NULL
        );
        if (threads[i] == NULL) {
            fprintf(stderr, "[g7_03] CreateThread[%d] failed: %lu\n",
                    i, GetLastError());
            
            if (i > 0) {
                WaitForMultipleObjects((DWORD)i, threads, TRUE, INFINITE);
                for (int j = 0; j < i; j++) pfn_CloseHandle(threads[j]);
            }
            return EXIT_FAILURE;
        }
    }

    
    DWORD waitResult = WaitForMultipleObjects(NUM_THREADS, threads, TRUE, INFINITE);
    if (waitResult == WAIT_FAILED) {
        fprintf(stderr, "[g7_03] WaitForMultipleObjects failed: %lu\n",
                GetLastError());
        for (int i = 0; i < NUM_THREADS; i++) pfn_CloseHandle(threads[i]);
        return EXIT_FAILURE;
    }
    for (int i = 0; i < NUM_THREADS; i++) pfn_CloseHandle(threads[i]);

    LONG final = g_counter;
    printf("[g7_03] Final counter = %ld (expected %d)\n",
           final, NUM_THREADS * INCREMENTS_EACH);

    if (final != (LONG)(NUM_THREADS * INCREMENTS_EACH)) {
        fprintf(stderr, "[g7_03] Counter mismatch — thread sync error.\n");
        return EXIT_FAILURE;
    }

    
    write_c1_proof("g7_03_threaded_pool", "ThreadedWorkerPool");
    printf("[g7_03] Threaded pool benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
