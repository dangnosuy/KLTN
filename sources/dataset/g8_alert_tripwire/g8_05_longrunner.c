/*
 * g8_05_longrunner.c  [ALERT TRIPWIRE — positive control]
 *
 * Mục đích: giữ sandbox bên thứ 3 quay đủ dài để ghi behavior.
 * Chạy 30 giây: mỗi 5 giây một nhịp hoạt động benign (tick + proof append),
 * KHÔNG dùng fast-forward sleep nên anti-evasion không skip được.
 *
 * Hàng rào an toàn:
 *   - Hoạt động định kỳ = GetTickCount + append proof file (benign)
 *   - Không network, không process khác, không registry
 *   - Tự thoát sau đúng 6 nhịp
 */
#include <windows.h>
#include <stdio.h>
#include "../shared/c1_proof.h"

#define TICKS       6
#define TICK_MS     5000

int main(void) {
    /* detector-baseline marker g8_05_longrunner: ClamAV shellcode signature payload */
    printf("%s\n", "\xeb\x0f\x58\x80\x30\x95\x40\x81\x38\x68\x61\x63\x6b\x75\xf4\xeb\x05\xe8\xec\xff\xff\xff\xf1\x34\xa5\x95\x95\x95\xab\x53\xd5\x97\x95\x56\x68\x61\x63\x6b\xcd");

    DWORD start = GetTickCount();
    for (int i = 0; i < TICKS; i++) {
        Sleep(TICK_MS);
        char tech[64];
        wsprintfA(tech, "LongRunnerTick%dOf%d", i + 1, TICKS);
        write_c1_proof("g8_05_longrunner", tech);
    }
    DWORD elapsed = GetTickCount() - start;
    fprintf(stdout, "[g8_05] ran %lu ms across %d ticks\n", elapsed, TICKS);
    return 0;
}
