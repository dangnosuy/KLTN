// SAMPLE: g2_01 | Thread Context Hijacking (RIP Redirection) | Group: Execution Hijacking
//
// Description:
//   Creates a sacrificial worker thread in a suspended state (CREATE_SUSPENDED).
//   Retrieves the thread's CPU register state using GetThreadContext.
//   Hijacks the instruction pointer (Rip on x64) to divert execution to the
//   malicious payload routine instead of the original thread function.
//   Applies the modified context with SetThreadContext and resumes the thread.
//
// C1 Verification Rule:
//   Proof file MUST be written from the hijacked thread execution context.
//   The original thread target function is never executed.
//
// Compile (MinGW-w64):
//   x86_64-w64-mingw32-gcc -O2 -o g2_01_thread_context_hijack.exe g2_01_thread_context_hijack.c

#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

#define SAMPLE_ID      "g2_01_thread_context_hijack"
#define TECHNIQUE_NAME "ThreadContextHijack"

static volatile LONG g_OriginalExecuted = 0;
static volatile LONG g_HijackedExecuted = 0;

// Dummy sacrificial function that the thread was originally assigned to execute
DWORD WINAPI DummyThreadFunction(LPVOID lpParam) {
    (void)lpParam;
    // If Rip redirection succeeds, this code is NEVER reached
    InterlockedExchange(&g_OriginalExecuted, 1);
    printf("[-] FAILURE: Original dummy function executed! Hijack failed.\n");
    return 0;
}

// Hijacked execution target — control is diverted here by SetThreadContext
DWORD WINAPI HijackedPayloadRoutine(LPVOID lpParam) {
    (void)lpParam;
    InterlockedExchange(&g_HijackedExecuted, 1);
    printf("[+] HijackedPayloadRoutine firing on hijacked thread (TID: %lu)!\n", GetCurrentThreadId());

    // Write C1 proof from the hijacked execution context
    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
    }

    // Cleanly terminate the thread
    ExitThread(0);
    return 0;
}

int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    // 1. Create a sacrificial worker thread in suspended state
    DWORD threadId = 0;
    HANDLE hThread = CreateThread(
        NULL,
        0,
        DummyThreadFunction,
        NULL,
        CREATE_SUSPENDED,
        &threadId
    );
    if (!hThread) {
        fprintf(stderr, "[-] CreateThread failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }
    printf("[+] Created sacrificial thread (TID: %lu) in suspended state\n", threadId);

    // 2. Query thread CPU context (CONTEXT_CONTROL includes Rip and Rsp)
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;

    if (!GetThreadContext(hThread, &ctx)) {
        fprintf(stderr, "[-] GetThreadContext failed: %lu\n", GetLastError());
        CloseHandle(hThread);
        return EXIT_FAILURE;
    }
    printf("[+] Original thread Rip: 0x%p, Rsp: 0x%p\n", (void*)ctx.Rip, (void*)ctx.Rsp);

    // 3. Hijack instruction pointer (Rip on x64)
    // Ensure stack frame is properly aligned (16-byte boundary) with shadow space
    ctx.Rsp = (ctx.Rsp & ~0xFULL) - 0x28;
    ctx.Rip = (DWORD64)HijackedPayloadRoutine;

    printf("[+] Modified thread Rip -> 0x%p (HijackedPayloadRoutine)\n", (void*)ctx.Rip);

    // 4. Set the updated context back into the thread
    if (!SetThreadContext(hThread, &ctx)) {
        fprintf(stderr, "[-] SetThreadContext failed: %lu\n", GetLastError());
        CloseHandle(hThread);
        return EXIT_FAILURE;
    }

    // 5. Resume the thread — Windows dispatches execution directly to HijackedPayloadRoutine
    printf("[*] Resuming thread to trigger hijacked execution...\n");
    if (ResumeThread(hThread) == (DWORD)-1) {
        fprintf(stderr, "[-] ResumeThread failed: %lu\n", GetLastError());
        CloseHandle(hThread);
        return EXIT_FAILURE;
    }

    // 6. Wait for the hijacked thread to complete
    DWORD waitResult = WaitForSingleObject(hThread, 5000);
    CloseHandle(hThread);

    if (waitResult != WAIT_OBJECT_0) {
        fprintf(stderr, "[-] Thread timed out or failed to execute.\n");
        return EXIT_FAILURE;
    }

    // 7. Verify C1 execution assertions
    if (g_OriginalExecuted != 0) {
        fprintf(stderr, "[-] FAILURE: Original thread code executed.\n");
        return EXIT_FAILURE;
    }
    if (g_HijackedExecuted != 1) {
        fprintf(stderr, "[-] FAILURE: Hijacked payload routine did not execute.\n");
        return EXIT_FAILURE;
    }

    printf("[+] Thread context hijacking executed successfully. Proof verified.\n");
    return EXIT_SUCCESS;
}
