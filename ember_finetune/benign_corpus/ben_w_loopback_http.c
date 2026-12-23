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
