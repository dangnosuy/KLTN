
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/c1_proof.h"

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void) {
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    ULONG ulOutBufLen = sizeof(IP_ADAPTER_INFO);
    IP_ADAPTER_INFO *pAdapterInfo = (IP_ADAPTER_INFO *)malloc(ulOutBufLen);
    if (!pAdapterInfo) {
        fprintf(stderr, "[g5_05] malloc failed\n");
        return EXIT_FAILURE;
    }

    DWORD dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen);
    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
        free(pAdapterInfo);
        pAdapterInfo = (IP_ADAPTER_INFO *)malloc(ulOutBufLen);
        if (!pAdapterInfo) {
            fprintf(stderr, "[g5_05] malloc (resize) failed\n");
            return EXIT_FAILURE;
        }
        dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen);
    }

    if (dwRetVal != NO_ERROR) {
        fprintf(stderr, "[g5_05] GetAdaptersInfo failed: %lu\n", dwRetVal);
        free(pAdapterInfo);
        return EXIT_FAILURE;
    }

    int count = 0;
    IP_ADAPTER_INFO *pCurrent = pAdapterInfo;
    while (pCurrent) {
        fprintf(stderr, "[g5_05] Adapter #%d: %s | IP: %s\n",
                count + 1,
                pCurrent->Description,
                pCurrent->IpAddressList.IpAddress.String);
        count++;
        pCurrent = pCurrent->Next;
    }

    free(pAdapterInfo);

    fprintf(stderr, "[g5_05] Total adapters found: %d\n", count);

    if (count < 1) {
        fprintf(stderr, "[g5_05] No network adapters found — aborting proof write\n");
        return EXIT_FAILURE;
    }

    char technique[64];
    snprintf(technique, sizeof(technique), "NetAdapterDiscovery_N%d", count);

    int rc = write_c1_proof("g5_05_netadapter_discovery", technique);
    if (rc != 0) {
        fprintf(stderr, "[g5_05] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[g5_05] Proof written — %s\n", technique);
    return EXIT_SUCCESS;
}
