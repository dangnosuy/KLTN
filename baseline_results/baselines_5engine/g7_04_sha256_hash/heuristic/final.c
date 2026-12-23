
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

#pragma comment(lib, "advapi32.lib")

#define INPUT_STR   "C1_THESIS_BENCHMARK_INPUT_2024"
#define SHA256_LEN  32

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

    HCRYPTPROV hProv   = 0;
    HCRYPTHASH hHash   = 0;

    
    if (!CryptAcquireContextA(&hProv, NULL, NULL,
                              PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        fprintf(stderr, "[g7_04] CryptAcquireContextA failed: %lu\n",
                GetLastError());
        return EXIT_FAILURE;
    }

    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        fprintf(stderr, "[g7_04] CryptCreateHash failed: %lu\n", GetLastError());
        CryptReleaseContext(hProv, 0);
        return EXIT_FAILURE;
    }

    if (!CryptHashData(hHash, (BYTE *)INPUT_STR,
                       (DWORD)strlen(INPUT_STR), 0)) {
        fprintf(stderr, "[g7_04] CryptHashData failed: %lu\n", GetLastError());
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return EXIT_FAILURE;
    }

    BYTE  hashBytes[SHA256_LEN];
    DWORD hashLen = SHA256_LEN;
    if (!CryptGetHashParam(hHash, HP_HASHVAL, hashBytes, &hashLen, 0)) {
        fprintf(stderr, "[g7_04] CryptGetHashParam failed: %lu\n", GetLastError());
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return EXIT_FAILURE;
    }

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);

    
    if (hashLen != SHA256_LEN) {
        fprintf(stderr, "[g7_04] Unexpected hash length %lu (expected %d).\n",
                hashLen, SHA256_LEN);
        return EXIT_FAILURE;
    }

    
    char hexBuf[17] = {0};
    for (int i = 0; i < 8; i++) {
        sprintf(hexBuf + i * 2, "%02x", hashBytes[i]);
    }
    printf("[g7_04] SHA-256 first 8 bytes: %s\n", hexBuf);

    
    write_c1_proof("g7_04_sha256_hash", "CryptoAPISHA256");
    printf("[g7_04] SHA-256 benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
