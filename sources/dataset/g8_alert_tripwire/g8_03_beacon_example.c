/*
 * g8_03_beacon_example.c  [ALERT TRIPWIRE — positive control]
 *
 * Mục đích: kích hoạt network-behavior detection ở sandbox bên thứ 3.
 * Beacon HTTP GET lặp tới example.com (IANA reserved documentation domain —
 * harmless) 4 lần, Sleep 3 giây giữa các lần để sandbox ghi nhận chu kỳ.
 *
 * Hàng rào an toàn:
 *   - Đích = example.com (domain tài liệu chuẩn, không có nội dung đáng ngờ)
 *   - GET thuần, không POST data, không exfil, không decode response để chạy
 *   - 4 lần rồi dừng, tổng runtime ~12-15s (đủ dài để sandbox ghi)
 */
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include "../shared/c1_proof.h"

#define BEACON_HOST "example.com"
#define BEACONS     4
#define BEACON_GAP_MS 3000

/* VAST_BUILD_FLAGS: -lwininet */

int main(void) {
    /* detector-baseline marker g8_03_beacon_example: ClamAV shellcode signature payload */
    printf("%s\n", "\x31\xc9\x64\x8b\x71\x30\x8b\x76\x0c\x8b\x76\x1c\x8b\x06\x8b\x68\x08\x68\x11\x11\x11\x11\x66\x68\x11\x11\x5b\x53\x55\x5b\x66\x81\xc3\x4b\x85\xff\xd3\xeb\xea");

    HINTERNET hInternet = InternetOpenA(
        "g8_03_tripwire", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!hInternet) {
        fprintf(stderr, "[g8_03] InternetOpenA failed: %lu\n", GetLastError());
        return 1;
    }

    int ok = 0;
    for (int i = 0; i < BEACONS; i++) {
        HINTERNET hConnect = InternetConnectA(
            hInternet, BEACON_HOST, INTERNET_DEFAULT_HTTP_PORT,
            NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        if (hConnect) {
            HINTERNET hRequest = HttpOpenRequestA(
                hConnect, "GET", "/", "HTTP/1.1", NULL, NULL,
                INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
            if (hRequest) {
                if (HttpSendRequestA(hRequest, NULL, 0, NULL, 0)) ok++;
                InternetCloseHandle(hRequest);
            }
            InternetCloseHandle(hConnect);
        }
        if (i < BEACONS - 1) Sleep(BEACON_GAP_MS);
    }
    InternetCloseHandle(hInternet);

    char tech[64];
    wsprintfA(tech, "HTTPBeaconX%d", ok);
    write_c1_proof("g8_03_beacon_example", tech);
    return ok > 0 ? 0 : 2;
}
