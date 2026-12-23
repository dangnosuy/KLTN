/*
 * g8_02_runkey_persist_sim.c  [ALERT TRIPWIRE — positive control]
 *
 * Mục đích: kích hoạt persistence-detection ở sandbox bên thứ 3.
 * Ghi HKCU\\...\\Run key trỏ tới "cmd.exe /c exit" (thực thi KHÔNG làm gì),
 * rồi tự xóa key ngay trước khi thoát để không để lại dấu vết thật.
 *
 * Hàng rào an toàn:
 *   - Key viết vào HKCU (không cần admin)
 *   - Value = cmd.exe /c exit (harmless nếu được thực thi)
 *   - TỰ DỌN: sau khi ghi + đọc lại để chứng minh, xóa key trước khi exit
 *   - Không tự khởi động lại, không ghi file
 */
#include <windows.h>
#include <stdio.h>
#include "../shared/c1_proof.h"

#define RUN_KEY  "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
#define VAL_NAME "g8_02_tripwire_sim"

int main(void) {
    /* detector-baseline marker g8_02_runkey_persist_sim: ClamAV shellcode signature payload */
    printf("%s\n", "\xb8\xff\xef\xff\xff\xf7\xd0\x2b\xe0\x55\x8b\xec\x33\xff\x57\x83\xec\x04\xc6\x45\xf8\x63\xc6\x45\xf9\x61\xc6\x45\xfa\x6c\xc6\x45\xfb\x63\x8d\x45\xf8\x50\xbb\xc7\x93\xbf\x77\xff\xd3");

    HKEY hKey;
    LONG rc = RegOpenKeyExA(HKEY_CURRENT_USER, RUN_KEY, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &hKey);
    if (rc != ERROR_SUCCESS) {
        fprintf(stderr, "[g8_02] RegOpenKeyExA failed: %ld\n", rc);
        return 1;
    }

    /* Persistence shape: Run key -> cmd.exe /c exit (harmless) */
    const char *val = "cmd.exe /c exit";
    rc = RegSetValueExA(hKey, VAL_NAME, 0, REG_SZ,
                        (const BYTE *)val, (DWORD)lstrlenA(val) + 1);
    if (rc != ERROR_SUCCESS) {
        fprintf(stderr, "[g8_02] RegSetValueExA failed: %ld\n", rc);
        RegCloseKey(hKey);
        return 1;
    }

    /* Đọc lại để có "persistence observed" */
    char buf[128]; DWORD type = 0, cb = sizeof(buf);
    rc = RegQueryValueExA(hKey, VAL_NAME, NULL, &type, (BYTE *)buf, &cb);
    int persisted = (rc == ERROR_SUCCESS && type == REG_SZ);

    write_c1_proof("g8_02_runkey_persist_sim", persisted ? "RunKeyWriteObserved" : "RunKeyWriteUnknown");

    /* TỰ DỌN — sandbox đã kịp log lúc ghi; hệ thống thật không giữ key */
    RegDeleteValueA(hKey, VAL_NAME);
    RegCloseKey(hKey);
    return 0;
}
