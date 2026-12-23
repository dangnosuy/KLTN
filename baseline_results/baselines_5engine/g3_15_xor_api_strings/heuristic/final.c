
#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SAMPLE_ID      "g3_15_xor_api_strings"
#define TECHNIQUE_NAME "XORStringObfuscation"

#define KEY_KERNEL32    0x23
#define KEY_CREATEFILEA 0x5A
#define KEY_WRITEFILE   0x3C
#define KEY_CLOSEHANDLE 0x7E

static const unsigned char enc_kernel32[] = {
    0x48, 0x41, 0x57, 0x48, 0x42, 0x44, 0x1A, 0x18, 0x05, 0x48, 0x41, 0x42, 0x2F
};

static const unsigned char enc_createfilea[] = {
    0x19, 0x29, 0x39, 0x3C, 0x2A, 0x3A, 0x26, 0x08, 0x0E, 0x06, 0x25, 0x65
};

static const unsigned char enc_writefile[] = {
    0x6B, 0x4F, 0x57, 0x4B, 0x25, 0x07, 0x2B, 0x2F, 0x21, 0x45
};

static const unsigned char enc_closehandle[] = {
    0x3D, 0x13, 0xEF, 0xF2, 0xE7, 0xCB, 0xE5, 0xEB, 0xE2, 0xEB, 0xED, 0x89
};

static void XorDecrypt(char *dst, const unsigned char *src, size_t len, unsigned char key) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (char)(src[i] ^ (unsigned char)(key + i));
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

    char strKernel32[32];
    char strCreateFileA[32];
    char strWriteFile[32];
    char strCloseHandle[32];

    XorDecrypt(strKernel32, enc_kernel32, sizeof(enc_kernel32), KEY_KERNEL32);
    XorDecrypt(strCreateFileA, enc_createfilea, sizeof(enc_createfilea), KEY_CREATEFILEA);
    XorDecrypt(strWriteFile, enc_writefile, sizeof(enc_writefile), KEY_WRITEFILE);
    XorDecrypt(strCloseHandle, enc_closehandle, sizeof(enc_closehandle), KEY_CLOSEHANDLE);

    printf("[+] Decrypted module name: %s\n", strKernel32);
    printf("[+] Decrypted API names  : %s, %s, %s\n", strCreateFileA, strWriteFile, strCloseHandle);

    HMODULE hK32 = GetModuleHandleA(strKernel32);
    if (!hK32) {
        hK32 = LoadLibraryA(strKernel32);
    }
    if (!hK32) {
        fprintf(stderr, "[-] Failed to load %s\n", strKernel32);
        return EXIT_FAILURE;
    }

    FARPROC pfnCreateFileA = GetProcAddress(hK32, strCreateFileA);
    FARPROC pfnWriteFile   = GetProcAddress(hK32, strWriteFile);
    FARPROC pfnCloseHandle = GetProcAddress(hK32, strCloseHandle);

    SecureZeroMemory(strKernel32, sizeof(strKernel32));
    SecureZeroMemory(strCreateFileA, sizeof(strCreateFileA));
    SecureZeroMemory(strWriteFile, sizeof(strWriteFile));
    SecureZeroMemory(strCloseHandle, sizeof(strCloseHandle));
    printf("[+] Plaintext stack buffers securely wiped with SecureZeroMemory\n");

    if (!pfnCreateFileA || !pfnWriteFile || !pfnCloseHandle) {
        fprintf(stderr, "[-] Failed to resolve APIs from decrypted strings\n");
        return EXIT_FAILURE;
    }

    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    printf("[+] Rolling XOR string obfuscation API resolution completed. Proof verified.\n");
    return EXIT_SUCCESS;
}
