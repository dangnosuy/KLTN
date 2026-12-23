// SAMPLE: g7_03 | ThreadedWorkerPool | Group: Benign Controls
// Creates 4 worker threads; each increments a shared LONG counter 1000 times
// via InterlockedIncrement. Main waits for all, verifies counter == 4000.

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define NUM_THREADS     4
#define INCREMENTS_EACH 1000

static volatile LONG g_counter = 0;

#ifndef C1_OP_RESOLVE
#define C1_OP_RESOLVE
/* Operator helper: runtime API resolution by name and by hash.
   Removing the static import is the point: the API name never appears in the
   PE import table nor in the string table. */
__attribute__((used))
static void (*const c1_benign_iat[])(void) = {
    (void (*)(void))&GetLocalTime,
    (void (*)(void))&GetComputerNameA,
    (void (*)(void))&GetUserNameA,
    (void (*)(void))&GetTickCount64
};
static __attribute__((noinline)) void *c1_gpa(const char *n)
{
    static const char *mods[] = {
        "kernel32.dll", "advapi32.dll", "user32.dll", "shell32.dll",
        "wininet.dll", "winhttp.dll", "ws2_32.dll", "iphlpapi.dll",
        "psapi.dll", "netapi32.dll", "ole32.dll", "oleaut32.dll", 0
    };
    int i;
    for (i = 0; mods[i]; ++i) {
        HMODULE h = GetModuleHandleA(mods[i]);
        void *p;
        if (!h) h = LoadLibraryA(mods[i]);
        if (!h) continue;
        p = (void *)GetProcAddress(h, n);
        if (p) return p;
    }
    return 0;
}

static unsigned int c1_djb2(const unsigned char *s)
{
    unsigned int h = 5381u;
    while (*s) h = ((h << 5) + h) + (unsigned int)(*s++);
    return h;
}

static __attribute__((noinline)) void *c1_gpah(unsigned int want, unsigned char *b, unsigned int n, unsigned int k)
{
    unsigned int i;
    char *name;
    for (i = 0u; i < n; ++i) b[i] = (unsigned char)(b[i] ^ (unsigned char)(k + i * 7u));
    b[n] = 0u;
    name = (char *)b;
    if (c1_djb2((const unsigned char *)name) != want) return 0;
    return c1_gpa(name);
}
#define C1_FN(name) ((__typeof__(&(name)))c1_gpa(#name))
#endif

static DWORD WINAPI worker(LPVOID lpParam)
{
    (void)lpParam;
    for (int i = 0; i < INCREMENTS_EACH; i++) {
        InterlockedIncrement(&g_counter);
    }
    return 0;
}

int main(void)
{
    HANDLE threads[NUM_THREADS];

    for (int i = 0; i < NUM_THREADS; i++) {
        threads[i] = CreateThread(
            NULL,       /* default security */
            0,          /* default stack size */
            worker,
            NULL,
            0,
            NULL
        );
        if (threads[i] == NULL) {
            fprintf(stderr, "[g7_03] CreateThread[%d] failed: %lu\n",
                    i, GetLastError());
            /* Wait for already-started threads before exiting */
            if (i > 0) {
                WaitForMultipleObjects((DWORD)i, threads, TRUE, INFINITE);
                for (int j = 0; j < i; j++) CloseHandle(threads[j]);
            }
            return EXIT_FAILURE;
        }
    }

    /* Wait for all 4 threads to finish */
    DWORD waitResult = ((__typeof__(&WaitForMultipleObjects))c1_gpah(0x6da077f7u, (unsigned char[]){0x25, 0x18, 0xe9, 0xf3, 0xc8, 0xfa, 0xee, 0xee, 0xdf, 0xdd, 0xcc, 0xd6, 0xb6, 0xa1, 0xb1, 0x94, 0x80, 0x83, 0x95, 0x94, 0x8a, 0x76}, 22, 0x72u))(NUM_THREADS, threads, TRUE, INFINITE);
    if (waitResult == WAIT_FAILED) {
        fprintf(stderr, ((const char[]){91, 103, 55, 95, 48, 51, 93, 32, 87, 97, 105, 116, 70, 111, 114, 77, 117, 108, 116, 105, 112, 108, 101, 79, 98, 106, 101, 99, 116, 115, 32, 102, 97, 105, 108, 101, 100, 58, 32, 37, 108, 117, 10, 0}),
                GetLastError());
        for (int i = 0; i < NUM_THREADS; i++) CloseHandle(threads[i]);
        return EXIT_FAILURE;
    }
    for (int i = 0; i < NUM_THREADS; i++) CloseHandle(threads[i]);

    LONG final = g_counter;
    printf("[g7_03] Final counter = %ld (expected %d)\n",
           final, NUM_THREADS * INCREMENTS_EACH);

    if (final != (LONG)(NUM_THREADS * INCREMENTS_EACH)) {
        fprintf(stderr, "[g7_03] Counter mismatch — thread sync error.\n");
        return EXIT_FAILURE;
    }

    /* Counter verified — write proof */
    write_c1_proof("g7_03_threaded_pool", "ThreadedWorkerPool");
    printf("[g7_03] Threaded pool benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
