#include <windows.h>
#include <stdio.h>
#include "../../sources/dataset/shared/c1_proof.h"

int main(void) {
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    unsigned char marker[] = "DEFENDER_PILOT_REMOTE_WRITE";
    si.cb = sizeof(si);

    if (!CreateProcessA("C:\\Windows\\System32\\notepad.exe", NULL, NULL, NULL,
                        FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        return 1;
    }

    LPVOID remote = VirtualAllocEx(pi.hProcess, NULL, sizeof(marker),
                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SIZE_T written = 0;
    if (remote) {
        WriteProcessMemory(pi.hProcess, remote, marker, sizeof(marker), &written);
    }

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, 300);
    TerminateProcess(pi.hProcess, 0);
    if (remote) VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    write_c1_proof("pilot_process_chain", "SuspendedChildRemoteWriteControl");
    return written == sizeof(marker) ? 0 : 1;
}
