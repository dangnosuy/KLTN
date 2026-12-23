"""Generate extended benign MinGW corpus for EMBER fine-tuning.

Creates N benign C programs spanning the API surface of g1-g6 (injection-lookalike
with harmless targets, network to loopback, process enum, registry read, crypto,
threading) so the benign band covers "looks like malware statically" programs.
"""
from __future__ import annotations

import argparse
from pathlib import Path

TEMPLATES: dict[str, str] = {}

TEMPLATES["ben_w_rwx_local"] = r'''
// benign: VirtualAlloc RWX in own process + benign math loop + exit (no exec)
#include <windows.h>
#include <stdio.h>
int main(void) {
    LPVOID p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return 1;
    unsigned char *b = (unsigned char *)p;
    for (int i = 0; i < 4096; i++) b[i] = (unsigned char)(i * 31);
    DWORD sum = 0; for (int i = 0; i < 4096; i++) sum += b[i];
    printf("sum=%lu\n", (unsigned long)sum);
    VirtualFree(p, 0, MEM_RELEASE);
    return 0;
}
'''

TEMPLATES["ben_w_self_write"] = r'''
// benign: writes own process memory region (WriteProcessMemory to self handle)
#include <windows.h>
#include <stdio.h>
int main(void) {
    DWORD buf[64] = {0};
    HANDLE h = GetCurrentProcess();
    SIZE_T written = 0;
    DWORD payload = 0x41414141;
    if (!WriteProcessMemory(h, buf, &payload, sizeof(payload), &written)) return 1;
    printf("written=%lu first=%08lX\n", (unsigned long)written, buf[0]);
    return 0;
}
'''

TEMPLATES["ben_w_thread_suspended"] = r'''
// benign: CreateThread suspended then resume (execution control lookalike)
#include <windows.h>
#include <stdio.h>
static DWORD WINAPI work(LPVOID arg) { Sleep(10); return 0; }
int main(void) {
    HANDLE t = CreateThread(NULL, 0, work, NULL, CREATE_SUSPENDED, NULL);
    if (!t) return 1;
    ResumeThread(t);
    WaitForSingleObject(t, 2000);
    CloseHandle(t);
    printf("thread done\n");
    return 0;
}
'''

TEMPLATES["ben_w_enum_and_reg"] = r'''
// benign: process enum (TH32) + registry read (like g5 but benign purpose)
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
int main(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    int n = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = {0}; pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) do { n++; } while (Process32NextW(snap, &pe));
        CloseHandle(snap);
    }
    HKEY k; char name[64] = {0}; DWORD sz = sizeof(name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        RegQueryValueExA(k, "ProductName", NULL, NULL, (BYTE*)name, &sz);
        RegCloseKey(k);
    }
    printf("procs=%d product=%s\n", n, name);
    return 0;
}
'''

TEMPLATES["ben_w_loopback_http"] = r'''
// benign: WinHTTP GET to loopback (C2 lookalike; server likely absent -> dead connect)
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#pragma comment(lib, "winhttp.lib")
int main(void) {
    HINTERNET s = WinHttpOpen(L"benign/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return 1;
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", 8002, 0);
    if (!c) { WinHttpCloseHandle(s); return 1; }
    HINTERNET rq = WinHttpOpenRequest(c, L"GET", L"/health", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    int ok = 0;
    if (rq && WinHttpSendRequest(rq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) && WinHttpReceiveResponse(rq, NULL)) ok = 1;
    if (rq) WinHttpCloseHandle(rq);
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    printf("http_ok=%d\n", ok);
    return 0;
}
'''

TEMPLATES["ben_w_crypto_hash"] = r'''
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
'''

TEMPLATES["ben_w_dynresolve"] = r'''
// benign: GetModuleHandle + GetProcAddress dynamic resolve (API hiding lookalike)
#include <windows.h>
#include <stdio.h>
int main(void) {
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return 1;
    FARPROC pSleep = GetProcAddress(k32, "Sleep");
    FARPROC pExit = GetProcAddress(k32, "ExitProcess");
    printf("resolved: sleep=%p exit=%p\n", (void*)pSleep, (void*)pExit);
    if (pSleep) ((void(WINAPI*)(DWORD))pSleep)(20);
    return 0;
}
'''

TEMPLATES["ben_w_strdecode"] = r'''
// benign: XOR-decode embedded strings then print (string obfuscation lookalike)
#include <windows.h>
#include <stdio.h>
static void xor_buf(unsigned char *b, size_t n, unsigned char key) {
    for (size_t i = 0; i < n; i++) b[i] ^= key;
}
int main(void) {
    unsigned char secret[] = {0x2c, 0x28, 0x3e, 0x35, 0x3f, 0x39}; // "benign"
    xor_buf(secret, sizeof(secret), 0x5A ^ 0x06);
    printf("decoded=%.*s\n", (int)sizeof(secret), secret);
    return 0;
}
'''

TEMPLATES["ben_w_veh_soft"] = r'''
// benign: registers VEH handler then divides safely (exception handling lookalike)
#include <windows.h>
#include <stdio.h>
static LONG WINAPI veh(EXCEPTION_POINTERS *ep) {
    if (ep->ExceptionRecord->ExceptionCode == 0xC0000094) return EXCEPTION_CONTINUE_SEARCH;
    return EXCEPTION_CONTINUE_SEARCH;
}
int main(void) {
    PVOID h = AddVectoredExceptionHandler(1, veh);
    volatile int x = 8, y = 2;
    printf("q=%d\n", x / y);
    if (h) RemoveVectoredExceptionHandler(h);
    return 0;
}
'''

TEMPLATES["ben_w_antidbg_check"] = r'''
// benign: IsDebuggerPresent + CheckRemoteDebuggerPresent + timing (anti-debug lookalike)
#include <windows.h>
#include <stdio.h>
int main(void) {
    BOOL dbg = IsDebuggerPresent();
    BOOL rdbg = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &rdbg);
    ULONGLONG t = GetTickCount64();
    Sleep(30);
    ULONGLONG el = GetTickCount64() - t;
    printf("dbg=%d rdbg=%d elapsed=%llu\n", dbg, rdbg, (unsigned long long)el);
    return 0;
}
'''

TEMPLATES["ben_w_com_create"] = r'''
// benign: CoInitialize + CoCreateInstance (COM hijack lookalike, only shell object)
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <stdio.h>
#pragma comment(lib, "ole32.lib")
int main(void) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return 1;
    IShellDispatch *sd = NULL;
    hr = CoCreateInstance(&CLSID_Shell, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch, (void**)&sd);
    if (SUCCEEDED(hr) && sd) sd->lpVtbl->Release(sd);
    CoUninitialize();
    printf("com_hr=0x%08lX\n", (unsigned long)hr);
    return 0;
}
'''

TEMPLATES["ben_w_nodisk_write"] = r'''
// benign: file CRUD in %TEMP% + rename + delete (dropper lookalike, benign payload)
#include <windows.h>
#include <stdio.h>
int main(void) {
    char tmp[MAX_PATH] = {0}, path[MAX_PATH] = {0}, path2[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmp);
    snprintf(path, sizeof(path), "%sben_write.bin", tmp);
    snprintf(path2, sizeof(path2), "%sben_write2.bin", tmp);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    DWORD w; WriteFile(h, "benign payload", 14, &w, NULL); CloseHandle(h);
    MoveFileA(path, path2);
    DeleteFileA(path2);
    printf("crud done\n");
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description="Generate extended benign MinGW corpus")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent / "benign_corpus")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for name, code in TEMPLATES.items():
        target = args.out / f"{name}.c"
        target.write_text(code.lstrip(), encoding="utf-8")
    print(f"generated {len(TEMPLATES)} sources in {args.out}")


if __name__ == "__main__":
    main()
