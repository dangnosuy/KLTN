/*
 * g1_01_classic_msgbox.c  [PAYLOAD-CLASSIC TEST — third-party sandbox]
 *
 * Loader: GIỐNG HỆT g1_01_local_thread (VirtualAlloc RWX + memcpy stub +
 * CreateThread). Payload: stub x64 gọi MessageBoxA — payload "classic"
 * công khai, vô hại, dùng làm positive control cho third-party sandbox.
 *
 * KHÔNG dùng cho benchmark — chỉ upload test.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define OFFSET_STUB     0x000
#define OFFSET_PARAMS   0x100
#define OFFSET_TEXT     0x200
#define OFFSET_CAPTION  0x300

typedef struct _MSGBOX_PARAMS {
    UINT_PTR pfnMessageBoxA;   // 0x00
    UINT_PTR pText;            // 0x08
    UINT_PTR pCaption;         // 0x10
} MSGBOX_PARAMS;

/*
 * x64 stub: RCX = MSGBOX_PARAMS*
 *   push rbx; mov rbx, rcx
 *   xor ecx, ecx; mov rdx,[rbx+8]; mov r8,[rbx+0x10]; xor r9d,r9d
 *   call [rbx]            ; MessageBoxA(NULL, text, caption, 0)
 *   xor eax, eax; add rsp,0x28... ret
 */
static const unsigned char g_StubMsgBoxX64[] = {
    0x53,                               // push rbx
    0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
    0x48, 0x89, 0xCB,                   // mov rbx, rcx
    0x31, 0xC9,                         // xor ecx, ecx
    0x48, 0x8B, 0x53, 0x08,             // mov rdx, [rbx+8]
    0x4C, 0x8B, 0x43, 0x10,             // mov r8, [rbx+0x10]
    0x45, 0x31, 0xC9,                   // xor r9d, r9d
    0xFF, 0x13,                         // call qword ptr [rbx] (pfnMessageBoxA)
    0x31, 0xC0,                         // xor eax, eax
    0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28
    0x5B,                               // pop rbx
    0xC3                                // ret
};

int main(void) {
    HMODULE hUser32 = LoadLibraryA("user32.dll");
    if (!hUser32) return EXIT_FAILURE;
    UINT_PTR pfnMessageBoxA = (UINT_PTR)GetProcAddress(hUser32, "MessageBoxA");
    if (!pfnMessageBoxA) return EXIT_FAILURE;

    LPVOID pAlloc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                                 PAGE_EXECUTE_READWRITE);
    if (!pAlloc) return EXIT_FAILURE;

    MSGBOX_PARAMS params;
    params.pfnMessageBoxA = pfnMessageBoxA;
    params.pText    = (UINT_PTR)((BYTE *)pAlloc + OFFSET_TEXT);
    params.pCaption = (UINT_PTR)((BYTE *)pAlloc + OFFSET_CAPTION);

    memcpy((BYTE *)pAlloc + OFFSET_STUB, g_StubMsgBoxX64, sizeof(g_StubMsgBoxX64));
    memcpy((BYTE *)pAlloc + OFFSET_PARAMS, &params, sizeof(params));
    memcpy((BYTE *)pAlloc + OFFSET_TEXT, "payload-classic msgbox executed", 31);
    memcpy((BYTE *)pAlloc + OFFSET_CAPTION, "G1_01_CLASSIC", 14);
    FlushInstructionCache(GetCurrentProcess(), pAlloc, 4096);

    HANDLE hThread = CreateThread(NULL, 0,
        (LPTHREAD_START_ROUTINE)((BYTE *)pAlloc + OFFSET_STUB),
        (LPVOID)((BYTE *)pAlloc + OFFSET_PARAMS), 0, NULL);
    if (!hThread) return EXIT_FAILURE;

    /* MessageBoxA chờ click — sandbox không click: tự thoát sau 8s */
    WaitForSingleObject(hThread, 8000);
    ExitProcess(0);
}
