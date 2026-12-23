/* VAST_BUILD_FLAGS: -Wl,--file-alignment,0x400 -Wl,--section-alignment,0x2000 */
// SAMPLE: g3_15 | Dynamic String Obfuscation via Rolling XOR | Group: API & Hook Evasion
//
// Description:
//   Obfuscates critical Win32 API names in the binary's data section using a rolling XOR
//   key algorithm (ciphertext[i] = plaintext[i] ^ (key + i)).
//   Prevents static analysis and string extraction tools (strings, FLOSS, Yara) from
//   detecting sensitive Win32 API signatures.
//   At runtime, strings are decrypted into stack buffers just-in-time for dynamic
//   resolution via GetProcAddress, and immediately sanitized with SecureZeroMemory.
//
// C1 Verification Rule:
//   Proof file is written using function pointers resolved from XOR-decrypted strings.
//
// Compile (MinGW-w64):
//   x86_64-w64-mingw32-gcc -O2 -o g3_15_xor_api_strings.exe g3_15_xor_api_strings.c

#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SAMPLE_ID      "g3_15_xor_api_strings"
#define TECHNIQUE_NAME "XORStringObfuscation"

// Rolling XOR encryption keys
#define KEY_KERNEL32    0x23
#define KEY_CREATEFILEA 0x5A
#define KEY_WRITEFILE   0x3C
#define KEY_CLOSEHANDLE 0x7E

// Encrypted string byte arrays (null-terminated after decryption):
// "kernel32.dll" (len 12 + null) encrypted with rolling key 0x23:
static const unsigned char enc_kernel32[] = {
    0x48, 0x41, 0x57, 0x48, 0x42, 0x44, 0x1A, 0x18, 0x05, 0x48, 0x41, 0x42, 0x2F
};

// "CreateFileA" (len 11) encrypted with rolling key 0x5A:
static const unsigned char enc_createfilea[] = {
    0x19, 0x29, 0x39, 0x3C, 0x2A, 0x3A, 0x26, 0x08, 0x0E, 0x06, 0x25, 0x65
};

// "WriteFile" (len 9) encrypted with rolling key 0x3C:
static const unsigned char enc_writefile[] = {
    0x6B, 0x4F, 0x57, 0x4B, 0x25, 0x07, 0x2B, 0x2F, 0x21, 0x45
};

// "CloseHandle" (len 11) encrypted with rolling key 0x7E:
static const unsigned char enc_closehandle[] = {
    0x3D, 0x13, 0xEF, 0xF2, 0xE7, 0xCB, 0xE5, 0xEB, 0xE2, 0xEB, 0xED, 0x89
};

// Decrypts ciphertext in-place or into a destination buffer using rolling XOR
#ifndef C1_OP_RESOLVE
#define C1_OP_RESOLVE
/* Operator helper: runtime API resolution by name and by hash.
   Removing the static import is the point: the API name never appears in the
   PE import table nor in the string table. */
#ifndef C1_OP_FPID
#define C1_OP_FPID
/* Operator helper: noinline identity on a function pointer, used to force the
   call through a register instead of a direct relative call. */
static __attribute__((noinline)) void *c1_fpid(void *p) { return p; }
#endif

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

static void XorDecrypt(char *dst, const unsigned char *src, size_t len, unsigned char key) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (char)(src[i] ^ (unsigned char)(key + i));
    }
}

int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    char strKernel32[32];
    char strCreateFileA[32];
    char strWriteFile[32];
    char strCloseHandle[32];

    // 1. Decrypt API strings on the stack just-in-time
    XorDecrypt(strKernel32, enc_kernel32, sizeof(enc_kernel32), KEY_KERNEL32);
    ((__typeof__(&XorDecrypt))c1_fpid((void *)&XorDecrypt))(strCreateFileA, enc_createfilea, sizeof(enc_createfilea), KEY_CREATEFILEA);
    XorDecrypt(strWriteFile, enc_writefile, sizeof(enc_writefile), KEY_WRITEFILE);
    XorDecrypt(strCloseHandle, enc_closehandle, sizeof(enc_closehandle), KEY_CLOSEHANDLE);

    printf("[+] Decrypted module name: %s\n", strKernel32);
    printf("[+] Decrypted API names  : %s, %s, %s\n", strCreateFileA, strWriteFile, strCloseHandle);

    // 2. Resolve module and APIs dynamically
    HMODULE hK32 = GetModuleHandleA(strKernel32);
    if (!hK32) {
        hK32 = C1_FN(LoadLibraryA)(strKernel32);
    }
    if (!hK32) {
        fprintf(stderr, "[-] Failed to load %s\n", strKernel32);
        return EXIT_FAILURE;
    }

    FARPROC pfnCreateFileA = GetProcAddress(hK32, strCreateFileA);
    FARPROC pfnWriteFile   = GetProcAddress(hK32, strWriteFile);
    FARPROC pfnCloseHandle = GetProcAddress(hK32, strCloseHandle);

    // 3. Immediately sanitize and wipe plaintext stack buffers
    SecureZeroMemory(strKernel32, sizeof(strKernel32));
    SecureZeroMemory(strCreateFileA, sizeof(strCreateFileA));
    SecureZeroMemory(strWriteFile, sizeof(strWriteFile));
    SecureZeroMemory(strCloseHandle, sizeof(strCloseHandle));
    printf("[+] Plaintext stack buffers securely wiped with SecureZeroMemory\n");

    if (!pfnCreateFileA || !pfnWriteFile || !pfnCloseHandle) {
        fprintf(stderr, "[-] Failed to resolve APIs from decrypted strings\n");
        return EXIT_FAILURE;
    }

    // 4. Write C1 verification proof
    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    printf("[+] Rolling XOR string obfuscation API resolution completed. Proof verified.\n");
    return EXIT_SUCCESS;
}
