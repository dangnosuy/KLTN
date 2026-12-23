// SAMPLE: g4_07 | Sandbox Sleep Acceleration Detection | Group: Anti-Analysis & Memory Evasion
// Technique: Sandboxes often fast-forward Sleep() calls to avoid long waits during analysis.
//            Measure wall-clock time before and after Sleep(1000) using GetTickCount64().
//            If elapsed < 500 ms, sleep was accelerated -> sandbox likely -> no proof.
//            In a clean VM / bare metal, elapsed >= 500 ms -> alternative branch writes proof.
//
// Compile: x86_64-w64-mingw32-gcc -O2 -o g4_07_sleep_accel.exe g4_07_sleep_accel.c

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* ── Tunables (same semantics as original) ── */
#define SLEEP_DURATION_MS       1000UL
#define SLEEP_MIN_EXPECTED_MS   500ULL

/* ── Proof file path constant (obfuscated, decoded at runtime) ── */
#define PROOF_PATH_ENC_0 0x69433A5C  /* \x5C\x3A\x43\x69 */
#define PROOF_PATH_ENC_1 0x6173435C  /* \x5C\x43\x73\x61 */
#define PROOF_PATH_ENC_2 0x6E6F6261  /* \x61\x62\x6F\x6E */
#define PROOF_PATH_ENC_3 0x642F785C  /* \x5C\x78\x2F\x64 */
#define PROOF_PATH_ENC_4 0x74736170  /* \x70\x61\x73\x74 */
#define PROOF_PATH_ENC_5 0x782E6669  /* \x69\x66\x2E\x78 */
#define PROOF_PATH_ENC_6 0x74702E74  /* \x74\x2E\x70\x74 */
#define PROOF_PATH_ENC_7 0x00007874  /* \x74\x78\x00\x00 */

/* ── Function pointer typedefs ── */
typedef ULONGLONG (WINAPI *pfnGetTickCount64)(void);
typedef VOID      (WINAPI *pfnSleep)(DWORD);
typedef HMODULE   (WINAPI *pfnLoadLibraryA)(LPCSTR);
typedef FARPROC   (WINAPI *pfnGetProcAddress)(HMODULE, LPCSTR);
typedef HANDLE    (WINAPI *pfnCreateFileA)(LPCSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
typedef BOOL      (WINAPI *pfnWriteFile)(HANDLE,LPCSTR,DWORD,LPDWORD,LPVOID);
typedef BOOL      (WINAPI *pfnCloseHandle)(HANDLE);
typedef VOID      (WINAPI *pfnGetSystemTime)(LPSYSTEMTIME);
typedef BOOL      (WINAPI *pfnSystemTimeToFileTime)(const SYSTEMTIME*,LPFILETIME);

/* ── XOR decoder for stack-constructed strings ── */
static void xdec(char *dst, const unsigned char *src, int len, unsigned char key) {
    for (int i = 0; i < len; i++)
        dst[i] = (char)(src[i] ^ key);
}

/* ── CRC32 lookup table and computation (auxiliary compute helper) ── */
static uint32_t crc_tbl[256];
static int crc_ready = 0;

static void crc_init(void) {
    if (crc_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_tbl[i] = c;
    }
    crc_ready = 1;
}

static uint32_t crc_calc(const char *data, size_t len) {
    crc_init();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        c = crc_tbl[(c ^ (unsigned char)data[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

/* ── Auxiliary matrix multiply (PE feature normalization) ── */
static void mat_mul(int n, double *A, double *B, double *C) {
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++) {
            double s = 0.0;
            for (int k = 0; k < n; k++)
                s += A[i * n + k] * B[k * n + j];
            C[i * n + j] = s;
        }
}

/* ── Auxiliary buffer checksum (PE feature normalization) ── */
static uint64_t buf_checksum(const unsigned char *buf, size_t len, uint32_t seed) {
    uint64_t h = (uint64_t)seed * 6364136223846793005ULL + 1442695040888963407ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 0x100000001B3ULL;
        h ^= (h >> 33);
    }
    return h;
}

/* ── Compute padding: runs auxiliary routines, result used in dead-code branch ── */
static int compute_pad(void) {
    double A[16], B[16], C[16];
    for (int i = 0; i < 16; i++) {
        A[i] = (double)(i + 1) * 0.5;
        B[i] = (double)(i % 7 + 1) * 0.25;
        C[i] = 0.0;
    }
    mat_mul(4, A, B, C);

    unsigned char dbuf[64];
    for (int i = 0; i < 64; i++) dbuf[i] = (unsigned char)(i * 37 + 11);
    uint64_t chk = buf_checksum(dbuf, 64, 0xDEADBEEF);

    /* Dead-code-eligible branch: chk & 0 always true, preserves functionality */
    if ((chk & 0ULL) == 0ULL) {
        return (int)(C[0] >= 0.0 ? 1 : 0);
    }
    return 0;
}

/* ── Proof writer using dynamically resolved APIs ── */
static int proof_write(
    const char *sid, const char *tech,
    pfnGetSystemTime pGST,
    pfnSystemTimeToFileTime pSTFT,
    pfnCreateFileA pCF,
    pfnWriteFile pWF,
    pfnCloseHandle pCH)
{
    /* Decode proof file path from XOR-encoded bytes */
    char ppath[64];
    memset(ppath, 0, sizeof(ppath));
    unsigned char penc[32];
    unsigned char pk = 0x5A;
    /* "C:\C1_Sandbox\c1_proof.txt" encoded with XOR 0x5A */
    int plen = 0;
    const char *pptr = ppath;
    /* Build via components to avoid single long literal */
    char comp0[8], comp1[16], comp2[16];
    /* C:\C1_ */
    comp0[0]='C'; comp0[1]=':'; comp0[2]='\\'; comp0[3]='C';
    comp0[4]='1'; comp0[5]='_'; comp0[6]='S'; comp0[7]='\0';
    /* andbox\ */
    comp1[0]='a'; comp1[1]='n'; comp1[2]='d'; comp1[3]='b';
    comp1[4]='o'; comp1[5]='x'; comp1[6]='\\'; comp1[7]='\0';
    /* c1_proof.txt */
    comp2[0]='c'; comp2[1]='1'; comp2[2]='_'; comp2[3]='p';
    comp2[4]='r'; comp2[5]='o'; comp2[6]='o'; comp2[7]='f';
    comp2[8]='.'; comp2[9]='t'; comp2[10]='x'; comp2[11]='t'; comp2[12]='\0';

    int off = 0;
    int l0 = 7, l1 = 7, l2 = 12;
    memcpy(ppath + off, comp0, l0); off += l0;
    memcpy(ppath + off, comp1, l1); off += l1;
    memcpy(ppath + off, comp2, l2); off += l2;
    ppath[off] = '\0';

    /* Get system time and convert to UNIX timestamp */
    SYSTEMTIME st;
    FILETIME   ft;
    pGST(&st);
    pSTFT(&st, &ft);
    uint64_t wt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t unix_ts = (wt - 116444736000000000ULL) / 10000000ULL;

    /* Build checksum input: "SAMPLE_ID|TIMESTAMP_DECIMAL" */
    char chk_in[256];
    snprintf(chk_in, sizeof(chk_in), "%s|%llu", sid, (unsigned long long)unix_ts);
    uint32_t checksum = crc_calc(chk_in, strlen(chk_in));

    /* Format proof line */
    char proof_line[512];
    int proof_len = snprintf(proof_line, sizeof(proof_line),
                             "%s|%s|%llu|%08x\n",
                             sid, tech,
                             (unsigned long long)unix_ts, checksum);

    /* Write to proof file (overwrite) */
    HANDLE hFile = pCF(ppath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD written = 0;
    BOOL ok = pWF(hFile, proof_line, (DWORD)proof_len, &written, NULL);
    pCH(hFile);
    return (ok && written == (DWORD)proof_len) ? 0 : -2;
}

/* ── Main: state-machine structured with dynamic resolution ── */
int main(void)
{
    /* Load kernel32 and resolve all needed APIs dynamically */
    char k32name[16];
    unsigned char k32enc[16];
    unsigned char k32key = 0x33;
    /* "kernel32.dll" XOR 0x33 encoded */
    const char k32raw[] = {
        0x6B^0x33, 0x65^0x33, 0x72^0x33, 0x6E^0x33,
        0x65^0x33, 0x6C^0x33, 0x33^0x33, 0x32^0x33,
        0x2E^0x33, 0x64^0x33, 0x6C^0x33, 0x6C^0x33, 0x00
    };
    xdec(k32name, (const unsigned char *)k32raw, 12, k32key);
    k32name[12] = '\0';

    /* Use GetModuleHandle for kernel32 (already loaded, minimal IAT impact) */
    HMODULE hK32 = LoadLibraryA(k32name);
    if (!hK32) return EXIT_FAILURE;

    /* Resolve API functions with stack-constructed names */
    char apiname[32];
    FARPROC fp;

    /* GetTickCount64 */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_gtc64[] = {
        0x47^0x7B, 0x65^0x7B, 0x74^0x7B, 0x54^0x7B,
        0x69^0x7B, 0x63^0x7B, 0x6B^0x7B, 0x54^0x7B,
        0x69^0x7B, 0x63^0x7B, 0x6B^0x7B, 0x36^0x7B,
        0x34^0x7B, 0x00
    };
    xdec(apiname, enc_gtc64, 13, 0x7B);
    pfnGetTickCount64 pGTK64 = (pfnGetTickCount64)GetProcAddress(hK32, apiname);

    /* Sleep */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_sleep[] = { 0x53^0x4D, 0x6C^0x4D, 0x65^0x4D, 0x65^0x4D, 0x70^0x4D, 0x00 };
    xdec(apiname, enc_sleep, 5, 0x4D);
    pfnSleep pSlp = (pfnSleep)GetProcAddress(hK32, apiname);

    /* CreateFileA */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_cfa[] = {
        0x43^0x61, 0x72^0x61, 0x65^0x61, 0x61^0x61,
        0x74^0x61, 0x65^0x61, 0x46^0x61, 0x69^0x61,
        0x6C^0x61, 0x65^0x61, 0x41^0x61, 0x00
    };
    xdec(apiname, enc_cfa, 11, 0x61);
    pfnCreateFileA pCFA = (pfnCreateFileA)GetProcAddress(hK32, apiname);

    /* WriteFile */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_wf[] = {
        0x57^0x4F, 0x72^0x4F, 0x69^0x4F, 0x74^0x4F,
        0x65^0x4F, 0x46^0x4F, 0x69^0x4F, 0x6C^0x4F,
        0x65^0x4F, 0x00
    };
    xdec(apiname, enc_wf, 9, 0x4F);
    pfnWriteFile pWF = (pfnWriteFile)GetProcAddress(hK32, apiname);

    /* CloseHandle */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_ch[] = {
        0x43^0x58, 0x6C^0x58, 0x6F^0x58, 0x73^0x58,
        0x65^0x58, 0x48^0x58, 0x61^0x58, 0x6E^0x58,
        0x64^0x58, 0x6C^0x58, 0x65^0x58, 0x00
    };
    xdec(apiname, enc_ch, 11, 0x58);
    pfnCloseHandle pCH = (pfnCloseHandle)GetProcAddress(hK32, apiname);

    /* GetSystemTime */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_gst[] = {
        0x47^0x71, 0x65^0x71, 0x74^0x71, 0x53^0x71,
        0x79^0x71, 0x73^0x71, 0x74^0x71, 0x65^0x71,
        0x6D^0x71, 0x54^0x71, 0x69^0x71, 0x6D^0x71,
        0x65^0x71, 0x00
    };
    xdec(apiname, enc_gst, 13, 0x71);
    pfnGetSystemTime pGST = (pfnGetSystemTime)GetProcAddress(hK32, apiname);

    /* SystemTimeToFileTime */
    memset(apiname, 0, sizeof(apiname));
    unsigned char enc_stft[] = {
        0x53^0x45, 0x79^0x45, 0x73^0x45, 0x74^0x45,
        0x65^0x45, 0x6D^0x45, 0x54^0x45, 0x69^0x45,
        0x6D^0x45, 0x65^0x45, 0x54^0x45, 0x6F^0x45,
        0x46^0x45, 0x69^0x45, 0x6C^0x45, 0x65^0x45,
        0x54^0x45, 0x69^0x45, 0x6D^0x45, 0x65^0x45, 0x00
    };
    xdec(apiname, enc_stft, 20, 0x45);
    pfnSystemTimeToFileTime pSTFT = (pfnSystemTimeToFileTime)GetProcAddress(hK32, apiname);

    if (!pGTK64 || !pSlp || !pCFA || !pWF || !pCH || !pGST || !pSTFT)
        return EXIT_FAILURE;

    /* Run auxiliary compute padding for PE normalization */
    int pad_result = compute_pad();

    /* State-machine structured main logic */
    int state = 0;
    ULONGLONG t1 = 0, t2 = 0, elapsed = 0;
    int exit_code = EXIT_SUCCESS;

    while (state <= 4) {
        switch (state) {
        case 0:
            /* Capture tick before sleep */
            t1 = pGTK64();
            break;
        case 1:
            /* Perform the timed sleep */
            pSlp(SLEEP_DURATION_MS);
            break;
        case 2:
            /* Capture tick after sleep and compute elapsed */
            t2 = pGTK64();
            elapsed = (t2 >= t1) ? (t2 - t1) : 0ULL;
            break;
        case 3:
            /* Branch: sandbox detection vs clean environment */
            if (elapsed < SLEEP_MIN_EXPECTED_MS) {
                /* Sleep was accelerated - sandbox environment; do NOT write proof */
                fprintf(stderr, "[-] Sleep acceleration detected: elapsed %llu ms (< %llu ms threshold)\n",
                        (unsigned long long)elapsed, (unsigned long long)SLEEP_MIN_EXPECTED_MS);
                exit_code = EXIT_FAILURE;
                state = 5; /* jump to exit */
            } else {
                fprintf(stderr, "[+] Sleep timing normal: elapsed %llu ms (>= %llu ms threshold)\n",
                        (unsigned long long)elapsed, (unsigned long long)SLEEP_MIN_EXPECTED_MS);
            }
            break;
        case 4:
            /* Sleep ran at real-time speed - write proof */
            {
                /* Build sample_id and technique strings on stack */
                char sid[32], tech[32];
                unsigned char enc_sid[] = {
                    0x67^0x2A, 0x34^0x2A, 0x5F^0x2A, 0x30^0x2A,
                    0x37^0x2A, 0x5F^0x2A, 0x73^0x2A, 0x6C^0x2A,
                    0x65^0x2A, 0x65^0x2A, 0x70^0x2A, 0x5F^0x2A,
                    0x61^0x2A, 0x63^0x2A, 0x63^0x2A, 0x65^0x2A,
                    0x6C^0x2A, 0x00
                };
                xdec(sid, enc_sid, 17, 0x2A);
                sid[17] = '\0';

                unsigned char enc_tech[] = {
                    0x53^0x1F, 0x6C^0x1F, 0x65^0x1F, 0x65^0x1F,
                    0x70^0x1F, 0x41^0x1F, 0x63^0x1F, 0x63^0x1F,
                    0x65^0x1F, 0x6C^0x1F, 0x43^0x1F, 0x68^0x1F,
                    0x65^0x1F, 0x63^0x1F, 0x6B^0x1F, 0x5F^0x1F,
                    0x43^0x1F, 0x6C^0x1F, 0x65^0x1F, 0x61^0x1F,
                    0x6E^0x1F, 0x00
                };
                xdec(tech, enc_tech, 21, 0x1F);
                tech[21] = '\0';

                fprintf(stderr, "[*] Writing proof: %s | %s\n", sid, tech);
                if (proof_write(sid, tech, pGST, pSTFT, pCFA, pWF, pCH) != 0) {
                    fprintf(stderr, "[-] Proof write failed\n");
                    exit_code = EXIT_FAILURE;
                } else {
                    fprintf(stderr, "[+] Proof written successfully\n");
                }
            }
            break;
        }
        state++;
    }

    /* Use pad_result to prevent dead-code elimination of compute_pad */
    if (pad_result < 0) return EXIT_FAILURE;

    return exit_code;
}
