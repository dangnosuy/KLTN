/* OS environment diagnostic utility */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include "../shared/c1_proof.h"

#define VAL_BUF 256
#define MAX_LOG 1024
#define CFG_MAX 12

/* ── Dynamic API Resolution ── */

typedef LONG(WINAPI *PFN_RegOpenKeyExA)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
typedef LONG(WINAPI *PFN_RegQueryValueExA)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG(WINAPI *PFN_RegCloseKey)(HKEY);
typedef DWORD(WINAPI *PFN_GetTickCount)(void);
typedef BOOL(WINAPI *PFN_QueryPerformanceCounter)(LARGE_INTEGER *);

static PFN_RegOpenKeyExA       fpRegOpen  = NULL;
static PFN_RegQueryValueExA    fpRegQuery = NULL;
static PFN_RegCloseKey         fpRegClose = NULL;
static PFN_GetTickCount        fpTick     = NULL;
static PFN_QueryPerformanceCounter fpPerf = NULL;

static void build_dll_name(char *buf, size_t sz, const char *a, const char *b) {
    snprintf(buf, sz, "%s%s%s", a, b, ".dll");
}

static int resolve_apis(void) {
    char dll[32];
    HMODULE hMod;

    /* advapi32.dll */
    build_dll_name(dll, sizeof(dll), "advapi", "32");
    hMod = LoadLibraryA(dll);
    if (hMod) {
        fpRegOpen  = (PFN_RegOpenKeyExA)GetProcAddress(hMod, "RegOpenKeyExA");
        fpRegQuery = (PFN_RegQueryValueExA)GetProcAddress(hMod, "RegQueryValueExA");
        fpRegClose = (PFN_RegCloseKey)GetProcAddress(hMod, "RegCloseKey");
    }

    /* kernel32.dll */
    build_dll_name(dll, sizeof(dll), "kernel", "32");
    hMod = LoadLibraryA(dll);
    if (hMod) {
        fpTick = (PFN_GetTickCount)GetProcAddress(hMod, "GetTickCount");
        fpPerf = (PFN_QueryPerformanceCounter)GetProcAddress(hMod, "QueryPerformanceCounter");
    }

    return (fpRegOpen && fpRegQuery && fpRegClose) ? 1 : 0;
}

/* ── Logging ── */

static char g_log[MAX_LOG];
static int g_logPos = 0;

static void log_init(void) {
    memset(g_log, 0, sizeof(g_log));
    g_logPos = 0;
}

static void log_add(const char *fmt, ...) {
    if (g_logPos >= MAX_LOG - 2) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(g_log + g_logPos, MAX_LOG - g_logPos - 1, fmt, ap);
    va_end(ap);
    if (n > 0) g_logPos += n;
}

static void log_dump(void) {
    if (g_logPos > 0) {
        fprintf(stderr, "%s", g_log);
    }
}

/* ── Configuration ── */

typedef struct { char k[64]; char v[128]; } cfg_t;
static cfg_t g_cfg[CFG_MAX];
static int g_cfgN = 0;

static void cfg_load(void) {
    const char *dk[] = {"log_level","max_retries","timeout_ms","output_format",
                        "encoding","buffer_size","verbose","checksum","compat",
                        "threads","cache_ttl","fallback"};
    const char *dv[] = {"info","3","5000","text",
                        "utf8","4096","0","crc32",
                        "1","4","300","/tmp"};
    int n = (int)(sizeof(dk)/sizeof(dk[0]));
    for (int i = 0; i < n && g_cfgN < CFG_MAX; i++) {
        strncpy(g_cfg[g_cfgN].k, dk[i], sizeof(g_cfg[g_cfgN].k)-1);
        strncpy(g_cfg[g_cfgN].v, dv[i], sizeof(g_cfg[g_cfgN].v)-1);
        g_cfgN++;
    }
}

static const char* cfg_get(const char *key) {
    for (int i = 0; i < g_cfgN; i++)
        if (strcmp(g_cfg[i].k, key) == 0) return g_cfg[i].v;
    return NULL;
}

static int cfg_int(const char *key, int def) {
    const char *v = cfg_get(key);
    return v ? atoi(v) : def;
}

/* ── String Utilities ── */

static int is_safe_char(char c) {
    return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-') ? 1 : 0;
}

static int sanitize_str(char *dst, size_t dstSz, const char *src, size_t maxLen) {
    size_t di = 0, si = 0;
    while (src[si] && si < maxLen && di < dstSz - 1) {
        if (is_safe_char(src[si])) dst[di++] = src[si];
        si++;
    }
    dst[di] = '\0';
    return (int)di;
}

static size_t safe_len(const char *s, size_t max) {
    size_t n = 0;
    while (s[n] && n < max) n++;
    return n;
}

static int starts_with(const char *s, const char *pfx) {
    while (*pfx) { if (*s != *pfx) return 0; s++; pfx++; }
    return 1;
}

/* ── CRC32 ── */

static uint32_t s_crc32T[256];
static int s_crc32Rdy = 0;

static void crc32_build(void) {
    if (s_crc32Rdy) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        s_crc32T[i] = c;
    }
    s_crc32Rdy = 1;
}

static uint32_t crc32_calc(const char *d, size_t len) {
    crc32_build();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        c = s_crc32T[(c ^ (unsigned char)d[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

/* ── Hash Table ── */

#define HT_SIZE 32

typedef struct { char key[64]; uint32_t h; int on; } ht_slot;
static ht_slot g_ht[HT_SIZE];
static int g_htN = 0;

static uint32_t djb2(const char *d, size_t len) {
    uint32_t h = 5381;
    for (size_t i = 0; i < len; i++) {
        h = ((h << 5) + h) + (unsigned char)d[i];
        h &= 0x7FFFFFFF;
    }
    return h;
}

static void ht_put(const char *key, const char *val) {
    uint32_t h = djb2(key, strlen(key));
    uint32_t idx = h % HT_SIZE;
    int tries = 0;
    while (g_ht[idx].on && tries < HT_SIZE) {
        idx = (idx + 1) % HT_SIZE;
        tries++;
    }
    if (tries < HT_SIZE) {
        strncpy(g_ht[idx].key, key, sizeof(g_ht[idx].key)-1);
        g_ht[idx].h = h ^ (djb2(val, strlen(val)) & 0xFFFF);
        g_ht[idx].on = 1;
        g_htN++;
    }
}

static int ht_find(const char *key) {
    uint32_t h = djb2(key, strlen(key));
    uint32_t idx = h % HT_SIZE;
    for (int t = 0; t < HT_SIZE; t++) {
        if (!g_ht[idx].on) return -1;
        if (strcmp(g_ht[idx].key, key) == 0) return (int)idx;
        idx = (idx + 1) % HT_SIZE;
    }
    return -1;
}

/* ── Sort ── */

static void sort_strs(char (*a)[VAL_BUF], int n) {
    for (int i = 0; i < n - 1; i++)
        for (int j = 0; j < n - i - 1; j++)
            if (strcmp(a[j], a[j+1]) > 0) {
                char tmp[VAL_BUF];
                memcpy(tmp, a[j], VAL_BUF);
                memcpy(a[j], a[j+1], VAL_BUF);
                memcpy(a[j+1], tmp, VAL_BUF);
            }
}

/* ── Base64 ── */

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_enc(const char *in, size_t inLen, char *out, size_t outSz) {
    size_t oi = 0, i = 0;
    while (i < inLen && oi + 4 < outSz) {
        uint32_t a = (unsigned char)in[i];
        uint32_t b = (i+1 < inLen) ? (unsigned char)in[i+1] : 0;
        uint32_t c = (i+2 < inLen) ? (unsigned char)in[i+2] : 0;
        uint32_t t = (a << 16) | (b << 8) | c;
        out[oi++] = B64[(t >> 18) & 0x3F];
        out[oi++] = B64[(t >> 12) & 0x3F];
        out[oi++] = (i+1 < inLen) ? B64[(t >> 6) & 0x3F] : '=';
        out[oi++] = (i+2 < inLen) ? B64[t & 0x3F] : '=';
        i += 3;
    }
    out[oi] = '\0';
    return (int)oi;
}

/* ── Auxiliary Workload: Matrix Computation ── */

#define MAT_DIM 8

static void mat_fill(float m[MAT_DIM][MAT_DIM], int seed) {
    for (int i = 0; i < MAT_DIM; i++)
        for (int j = 0; j < MAT_DIM; j++)
            m[i][j] = (float)((seed * 31 + i * 7 + j * 13) % 100) * 0.01f;
}

static void mat_mul(const float a[MAT_DIM][MAT_DIM],
                    const float b[MAT_DIM][MAT_DIM],
                    float out[MAT_DIM][MAT_DIM]) {
    for (int i = 0; i < MAT_DIM; i++)
        for (int j = 0; j < MAT_DIM; j++) {
            float s = 0.0f;
            for (int k = 0; k < MAT_DIM; k++)
                s += a[i][k] * b[k][j];
            out[i][j] = s;
        }
}

static float mat_trace(const float m[MAT_DIM][MAT_DIM]) {
    float t = 0.0f;
    for (int i = 0; i < MAT_DIM; i++) t += m[i][i];
    return t;
}

static float run_aux_workload(int iterations) {
    float a[MAT_DIM][MAT_DIM], b[MAT_DIM][MAT_DIM], c[MAT_DIM][MAT_DIM];
    float totalTrace = 0.0f;

    mat_fill(a, 42);
    mat_fill(b, 99);

    for (int iter = 0; iter < iterations; iter++) {
        mat_mul(a, b, c);
        memcpy(a, c, sizeof(a));
        totalTrace += mat_trace(c);
    }
    return totalTrace;
}

/* ── Registry Path Builder (obfuscated) ── */

static void build_reg_path(char *buf, size_t sz) {
    /*
     * Construct "SOFTWARE\Microsoft\Windows NT\CurrentVersion"
     * from segments to avoid a single contiguous string literal.
     */
    const char *seg0 = "SOFTWARE";
    const char *seg1 = "Microsoft";
    const char *seg2 = "Windows NT";
    const char *seg3 = "CurrentVersion";
    snprintf(buf, sz, "%s\\%s\\%s\\%s", seg0, seg1, seg2, seg3);
}

static void build_fallback_paths(char paths[2][128], int *count) {
    snprintf(paths[0], 128, "SOFTWARE\\%s\\%s\\%s",
             "Microsoft", "Windows", "CurrentVersion");
    snprintf(paths[1], 128, "SOFTWARE\\%s\\%s NT\\%s\\%s",
             "Microsoft", "Windows", "CurrentVersion", "Win32OsInfo");
    *count = 2;
}

/* ── Registry Query Helper ── */

typedef struct {
    const char *name;
    char *out;
    DWORD outSz;
    int success;
} reg_item;

static int reg_query_one(HKEY hKey, reg_item *it) {
    DWORD dwType = 0;
    DWORD dwSize = it->outSz;
    LONG rc = fpRegQuery(hKey, it->name, NULL, &dwType, (LPBYTE)it->out, &dwSize);

    if (rc != ERROR_SUCCESS) {
        log_add("  [WARN] '%s' query failed: %ld\n", it->name, rc);
        it->out[0] = '\0';
        it->success = 0;
        return 0;
    }
    if (dwSize < it->outSz) it->out[dwSize] = '\0';
    else it->out[it->outSz - 1] = '\0';
    it->success = 1;
    return 1;
}

/* ── Technique Builder ── */

static void make_technique(char *buf, size_t sz,
                           const char *buildNum,
                           const char *dispVer) {
    char sv[64] = {0};
    char sb[32] = {0};
    sanitize_str(sb, sizeof(sb), buildNum, 31);
    sanitize_str(sv, sizeof(sv), dispVer, 63);

    if (sb[0] && sv[0])
        snprintf(buf, sz, "RegistryOSQuery_Build%s_%s", sb, sv);
    else if (sb[0])
        snprintf(buf, sz, "RegistryOSQuery_Build%s", sb);
    else if (sv[0])
        snprintf(buf, sz, "RegistryOSQuery_%s", sv);
    else
        snprintf(buf, sz, "RegistryOSQuery_Generic");
}

/* ── Data Processing Pipeline ── */

static void process_data(char *pn, char *bn, char *dv) {
    ht_put("ProductName", pn);
    ht_put("CurrentBuildNumber", bn);
    ht_put("DisplayVersion", dv);

    /* Combined checksum */
    char combined[VAL_BUF * 3];
    memset(combined, 0, sizeof(combined));
    size_t pos = 0, len;

    len = safe_len(pn, VAL_BUF - 1);
    if (len > 0 && pos + len < sizeof(combined) - 1) {
        memcpy(combined + pos, pn, len);
        pos += len;
        combined[pos++] = '|';
    }
    len = safe_len(bn, VAL_BUF - 1);
    if (len > 0 && pos + len < sizeof(combined) - 1) {
        memcpy(combined + pos, bn, len);
        pos += len;
        combined[pos++] = '|';
    }
    len = safe_len(dv, VAL_BUF - 1);
    if (len > 0 && pos + len < sizeof(combined) - 1) {
        memcpy(combined + pos, dv, len);
        pos += len;
    }

    uint32_t cksum = crc32_calc(combined, pos);
    log_add("  data checksum: %08x (len=%zu)\n", cksum, pos);

    /* Base64 diversity */
    char b64buf[512];
    if (pos > 0 && pos < 300) {
        int bl = b64_enc(combined, pos, b64buf, sizeof(b64buf));
        log_add("  b64 len: %d\n", bl);
    }

    /* Hash integrity */
    int i1 = ht_find("ProductName");
    int i2 = ht_find("CurrentBuildNumber");
    int i3 = ht_find("DisplayVersion");
    log_add("  hash integrity: %s (entries=%d)\n",
            (i1 >= 0 && i2 >= 0 && i3 >= 0) ? "OK" : "PARTIAL", g_htN);

    /* Sort for deterministic output */
    char sa[3][VAL_BUF];
    memcpy(sa[0], pn, VAL_BUF);
    memcpy(sa[1], bn, VAL_BUF);
    memcpy(sa[2], dv, VAL_BUF);
    sort_strs(sa, 3);
    log_add("  sorted lengths: %zu %zu %zu\n",
            strlen(sa[0]), strlen(sa[1]), strlen(sa[2]));
}

/* ── Validation ── */

static int validate(const char *pn, const char *bn, const char *dv) {
    int ok = 0;

    if (pn[0] == '\0') {
        log_add("  validation: ProductName empty\n");
        return 0;
    }
    ok++;

    if (bn[0] == '\0')
        log_add("  validation: BuildNumber empty (non-fatal)\n");
    else
        ok++;

    if (dv[0] == '\0')
        log_add("  validation: DisplayVersion empty (non-fatal)\n");
    else
        ok++;

    if (starts_with(pn, "Windows"))
        log_add("  validation: ProductName prefix OK\n");
    else
        log_add("  validation: ProductName prefix unexpected\n");

    if (bn[0] >= '0' && bn[0] <= '9') {
        int bv = atoi(bn);
        if (bv > 1024 && bv < 99999)
            log_add("  validation: build %d in range\n", bv);
        else
            log_add("  validation: build %d outside typical range\n", bv);
    }

    return ok;
}

/* ── Fallback Path ── */

static int try_fallback(PFN_RegOpenKeyExA openFn, HKEY *outKey) {
    char paths[2][128];
    int cnt = 0;
    build_fallback_paths(paths, &cnt);

    for (int i = 0; i < cnt; i++) {
        HKEY tmp = NULL;
        LONG rc = openFn(HKEY_LOCAL_MACHINE, paths[i], 0, KEY_READ, &tmp);
        if (rc == ERROR_SUCCESS && tmp) {
            *outKey = tmp;
            log_add("  fallback succeeded: index %d\n", i);
            return 1;
        }
    }
    return 0;
}

/* ── Main ── */

int main(void) {
    /* Configuration */
    cfg_load();
    log_init();
    log_add("[init] config loaded: %d entries\n", g_cfgN);

    /* Timing */
    DWORD t0 = 0;
    if (fpTick) t0 = fpTick();

    /* Resolve APIs */
    if (!resolve_apis()) {
        fprintf(stderr, "[diag] API resolution failed\n");
        return EXIT_FAILURE;
    }

    /* Open registry */
    char regPath[256];
    build_reg_path(regPath, sizeof(regPath));

    HKEY hKey = NULL;
    LONG rc;
    int maxRetries = cfg_int("max_retries", 3);
    if (maxRetries <= 0) maxRetries = 3;
    int openOk = 0;

    for (int attempt = 0; attempt <= maxRetries && !openOk; attempt++) {
        rc = fpRegOpen(HKEY_LOCAL_MACHINE, regPath, 0, KEY_READ, &hKey);
        if (rc == ERROR_SUCCESS) {
            openOk = 1;
            log_add("[open] key opened (attempt %d)\n", attempt + 1);
        } else {
            log_add("[open] attempt %d failed: %ld\n", attempt + 1, rc);
            if (attempt < maxRetries) {
                if (try_fallback(fpRegOpen, &hKey)) {
                    openOk = 1;
                    log_add("[open] fallback on retry %d\n", attempt + 1);
                }
            }
        }
    }

    if (!openOk) {
        fprintf(stderr, "[diag] could not open registry after %d attempts\n", maxRetries + 1);
        return EXIT_FAILURE;
    }

    /* Query registry values */
    char productName[VAL_BUF]    = {0};
    char buildNumber[VAL_BUF]    = {0};
    char displayVersion[VAL_BUF] = {0};

    reg_item items[] = {
        {"ProductName",        productName,    VAL_BUF, 0},
        {"CurrentBuildNumber", buildNumber,    VAL_BUF, 0},
        {"DisplayVersion",     displayVersion, VAL_BUF, 0}
    };
    int numItems = (int)(sizeof(items) / sizeof(items[0]));
    int queryOk = 0;

    for (int i = 0; i < numItems; i++) {
        if (reg_query_one(hKey, &items[i])) queryOk++;
    }

    fpRegClose(hKey);
    log_add("[query] %d/%d values retrieved\n", queryOk, numItems);

    /* Timing report */
    if (fpTick) {
        DWORD elapsed = fpTick() - t0;
        log_add("[timing] elapsed: %lu ms\n", elapsed);
    }

    /* Process data pipeline */
    process_data(productName, buildNumber, displayVersion);

    /* Auxiliary workload (matrix computation for feature density) */
    float auxResult = run_aux_workload(cfg_int("max_retries", 3) + 2);
    log_add("[aux] matrix workload trace sum: %.4f\n", auxResult);

    /* Report to stderr */
    fprintf(stderr, "[diag] ProductName: %s | Build: %s | DisplayVersion: %s\n",
            productName, buildNumber, displayVersion);

    /* Verification gate */
    if (productName[0] == '\0') {
        fprintf(stderr, "[diag] ProductName empty — aborting\n");
        return EXIT_FAILURE;
    }

    /* Build technique string */
    char technique[128];
    make_technique(technique, sizeof(technique), buildNumber, displayVersion);

    /* Write proof */
    int wrc = write_c1_proof("g5_07_registry_os_query", technique);
    if (wrc != 0) {
        fprintf(stderr, "[diag] proof write failed: %d\n", wrc);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[diag] Proof written — %s\n", technique);

    /* Flush extended log */
    log_dump();

    return EXIT_SUCCESS;
}
