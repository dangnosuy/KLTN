
#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#define SAMPLE_ID      "g2_06_inline_hook_detour"
#define TECHNIQUE_NAME "InlineHookDetour"

#define TRAMPOLINE_SIZE 13

static volatile LONG g_HookFired = 0;
static BYTE g_OriginalBytes[TRAMPOLINE_SIZE];

__attribute__((noinline))
void TargetFunction(void) {
    __asm__ __volatile__("nop; nop; nop; nop; nop; nop; nop; nop; nop; nop;");
    printf("[TargetFunction] Original body running (not hooked).\n");
    __asm__ __volatile__("nop; nop; nop; nop;");
}

__attribute__((noinline))
void DetourFunction(void) {
    InterlockedExchange(&g_HookFired, 1);
    printf("[+] DetourFunction INTERCEPTED execution flow! (Hijacked path active)\n");

    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
    }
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

    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    void *pTarget = (void*)TargetFunction;
    void *pDetour = (void*)DetourFunction;

    printf("[+] TargetFunction address: 0x%p\n", pTarget);
    printf("[+] DetourFunction address: 0x%p\n", pDetour);

    memcpy(g_OriginalBytes, pTarget, TRAMPOLINE_SIZE);

    DWORD oldProtect = 0;
    if (!VirtualProtect(pTarget, TRAMPOLINE_SIZE, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        fprintf(stderr, "[-] VirtualProtect failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    uint8_t trampoline[TRAMPOLINE_SIZE] = {
        0x49, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r10, addr
        0x41, 0xFF, 0xE2                                            // jmp r10
    };
    uint64_t targetAddr = (uint64_t)pDetour;
    memcpy(&trampoline[2], &targetAddr, sizeof(targetAddr));

    memcpy(pTarget, trampoline, TRAMPOLINE_SIZE);

    FlushInstructionCache(GetCurrentProcess(), pTarget, TRAMPOLINE_SIZE);
    printf("[+] Installed 13-byte 64-bit trampoline detour into TargetFunction\n");

    printf("[*] Calling TargetFunction()...\n");
    TargetFunction();

    memcpy(pTarget, g_OriginalBytes, TRAMPOLINE_SIZE);
    VirtualProtect(pTarget, TRAMPOLINE_SIZE, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), pTarget, TRAMPOLINE_SIZE);
    printf("[+] Restored original function prologue and memory protection\n");

    if (g_HookFired != 1) {
        fprintf(stderr, "[-] FAILURE: Inline hook was not triggered.\n");
        return EXIT_FAILURE;
    }

    printf("[+] Inline hook detour executed successfully. Proof verified.\n");
    return EXIT_SUCCESS;
}
