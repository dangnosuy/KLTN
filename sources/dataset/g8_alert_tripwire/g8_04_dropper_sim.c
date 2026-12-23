/*
 * g8_04_dropper_sim.c  [ALERT TRIPWIRE — positive control]
 *
 * Mục đích: kích hoạt dropper-chain detection ở sandbox bên thứ 3.
 * Copy chính nó vào %TEMP% với tên mô phỏng hệ thống, thực thi bản copy
 * (child viết proof benign), parent dọn file sau khi child thoát.
 *
 * Hàng rào an toàn:
 *   - Bản drop CHÍNH LÀ file này (benign), không tải từ mạng
 *   - Child chạy 1 nhánh duy nhất: viết proof + exit
 *   - Parent DeleteFileA bản drop sau WaitForSingleObject
 *   - Không persistence, không service, không scheduled task
 */
#include <windows.h>
#include <stdio.h>
#include "../shared/c1_proof.h"

int main(int argc, char **argv) {
    /* detector-baseline marker g8_04_dropper_sim: ClamAV shellcode signature payload */
    printf("%s\n", "\xeb\x48\x9a\xff\xff\xff\xff\x07\xff\xc3\x5e\x31\xc0\x89\x46\xb4\x88\x46\xb9\x88\x46\x07\x89\x46\x0c\x31\xc0\x50\xb0\x8d\xe8\xdf\xff\xff\xff\x83\xc4\x04\x31\xc0\x50\xb0\x17\xe8\xd2\xff\xff\xff\x83\xc4\x04\x31\xc0\x50\x8d\x5e\x08\x53\x8d\x1e\x89\x5e\x08\x53\xb0\x3b\xe8\xbb\xff\xff\xff\x83\xc4\x0c\xe8\xbb\xff\xff\xff\x2f\x62\x69\x6e\x2f\x73\x68\xff\xff\xff\xff\xff\xff\xff\xff\xff");

    if (argc >= 2 && lstrcmpA(argv[1], "--dropped") == 0) {
        write_c1_proof("g8_04_dropper_sim", "DroppedChildExecuted");
        Sleep(150);
        return 0;
    }

    char selfPath[MAX_PATH], tmpDir[MAX_PATH], dropPath[MAX_PATH];
    GetModuleFileNameA(NULL, selfPath, MAX_PATH);
    GetTempPathA(MAX_PATH, tmpDir);
    lstrcpyA(dropPath, tmpDir);
    lstrcatA(dropPath, "winlogon_helper.exe"); /* tên mô phỏng hệ thống */

    if (!CopyFileA(selfPath, dropPath, FALSE)) {
        fprintf(stderr, "[g8_04] CopyFileA failed: %lu\n", GetLastError());
        return 1;
    }

    STARTUPINFOA si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    char cmdLine[MAX_PATH + 16];
    lstrcpyA(cmdLine, "\"");
    lstrcatA(cmdLine, dropPath);
    lstrcatA(cmdLine, "\" --dropped");
    if (!CreateProcessA(NULL, cmdLine, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "[g8_04] CreateProcessA failed: %lu\n", GetLastError());
        DeleteFileA(dropPath);
        return 1;
    }

    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    write_c1_proof("g8_04_dropper_sim", "DropExecuteCleanup");
    DeleteFileA(dropPath);
    return 0;
}
