#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include "../../sources/dataset/shared/c1_proof.h"

int main(void) {
    HINTERNET session = WinHttpOpen(L"C1-Defender-Pilot/2.0",
                                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET connect = session ? WinHttpConnect(session, L"127.0.0.1", 8002, 0) : NULL;
    HINTERNET request = connect ? WinHttpOpenRequest(connect, L"GET", L"/pilot-beacon",
                                                     NULL, WINHTTP_NO_REFERER,
                                                     WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
    BOOL sent = request && WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                              WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (request) WinHttpCloseHandle(request);
    if (connect) WinHttpCloseHandle(connect);
    if (session) WinHttpCloseHandle(session);
    write_c1_proof("pilot_loopback_beacon", "WinHTTPLoopbackBeaconControl");
    return sent ? 0 : 0;
}
