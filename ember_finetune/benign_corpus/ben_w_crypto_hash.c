// benign: CryptAcquireContext + CryptCreateHash + CryptHashData (crypto lookalike)
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#pragma comment(lib, "advapi32.lib")
int main(void) {
    HCRYPTPROV hProv = 0; HCRYPTHASH hHash = 0;
    if (!CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return 1;
    int ok = CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);
    if (ok) {
        const char *msg = "benign audit message";
        CryptHashData(hHash, (const BYTE*)msg, (DWORD)strlen(msg), 0);
        BYTE hash[64]; DWORD len = sizeof(hash);
        CryptGetHashParam(hHash, HP_HASHVAL, hash, &len, 0);
        CryptDestroyHash(hHash);
    }
    CryptReleaseContext(hProv, 0);
    printf("hash_ok=%d\n", ok);
    return 0;
}
