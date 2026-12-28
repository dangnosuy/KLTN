/*
 * effect.h — Shared Observable-Effect Layer (v1)
 *
 * Thesis: Adaptive Program Transformation for Robustness Evaluation
 *         of Malware Detection Systems
 *
 * PURPOSE:
 *   g1–g6 samples demonstrate a *technique* (proof) plus an *observable
 *   effect* (persistence, staged payload, dump artifact, recon exfil).
 *   Detectors key on the artifacts/telemetry these effects generate, so the
 *   operator pool can measurably hide the static surface while the C1
 *   verifier proves the behavior still ran.
 *
 * DESIGN RULES (do not violate):
 *   - Channel-agnostic OUTCOMES: receipts record functional outcomes
 *     ("persistence_established"), never mechanisms ("run_key") — so a
 *     transformation may swap the persistence channel and still pass C1.
 *   - Safety: HKCU only, %APPDATA%/%TEMP% only, fake <4KB content, dropped
 *     artifacts are never executed, network is localhost-only (effect_net.h).
 *   - Receipts are buffered in memory and flushed once at process exit as a
 *     single CREATE_ALWAYS write to C:\C1_Sandbox\c1_effect.txt
 *     (SAMPLE_ID|EFFECT|<outcome>|CRC32(SAMPLE_ID|<outcome>)).
 *   - API access goes through an EFFECT_APIS vtable: groups with a normal
 *     IAT use effect_default_apis(); API-evasion groups (g3) fill the
 *     vtable from runtime-resolved pointers so their IAT stays clean.
 *
 * Network primitives live in effect_net.h (opt-in include) so that only the
 * network groups (g5/g6) pull wininet imports into their IAT.
 */

#ifndef C1_EFFECT_H
#define C1_EFFECT_H

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "c1_proof.h"   /* c1_crc32 */

/* ── Outcome IDs (channel-agnostic, locked) ───────────────────────────── */
#define EFFECT_PAYLOAD_STAGED           "payload_staged"
#define EFFECT_PERSISTENCE_ESTABLISHED  "persistence_established"
#define EFFECT_CRED_ARTIFACT_WRITTEN    "credential_artifact_written"
#define EFFECT_SECSOFT_ENUMERATED       "security_tools_enumerated"
#define EFFECT_DATA_EXFILTRATED         "data_exfiltrated"

/* Receipt file (separate from the proof; deleted by the clean-before-run). */
#ifndef C1_EFFECT_PATH
#define C1_EFFECT_PATH "C:\\C1_Sandbox\\c1_effect.txt"
#endif

/* Deterministic per-sample artifact locations (cleanup can reconstruct them). */
#define EFFECT_STAGE_DIR    "%APPDATA%\\C1Stage"      /* resolved at runtime  */
#define EFFECT_FINDINGS_FMT "c1_findings_%s.txt"      /* %TEMP%\<fmt>%sid     */
#define EFFECT_STAGE_FMT    "%s.bin"                  /* %APPDATA%\C1Stage\…  */

/* ── Function-pointer typedefs ────────────────────────────────────────── */
typedef HANDLE (WINAPI *eff_pfn_CreateFileA_t)(LPCSTR, DWORD, DWORD,
    LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL   (WINAPI *eff_pfn_WriteFile_t)(HANDLE, LPCVOID, DWORD, LPDWORD,
    LPOVERLAPPED);
typedef BOOL   (WINAPI *eff_pfn_CloseHandle_t)(HANDLE);
typedef BOOL   (WINAPI *eff_pfn_SetFileAttributesA_t)(LPCSTR, DWORD);
typedef BOOL   (WINAPI *eff_pfn_CreateDirectoryA_t)(LPCSTR,
    LPSECURITY_ATTRIBUTES);
typedef DWORD  (WINAPI *eff_pfn_GetEnvironmentVariableA_t)(LPCSTR, LPSTR,
    DWORD);
typedef DWORD  (WINAPI *eff_pfn_GetModuleFileNameA_t)(HMODULE, LPSTR, DWORD);
typedef LONG   (WINAPI *eff_pfn_RegCreateKeyExA_t)(HKEY, LPCSTR, DWORD, LPSTR,
    DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
typedef LONG   (WINAPI *eff_pfn_RegSetValueExA_t)(HKEY, LPCSTR, DWORD, DWORD,
    const BYTE *, DWORD);
typedef LONG   (WINAPI *eff_pfn_RegCloseKey_t)(HKEY);

/* ── EFFECT_APIS vtable ───────────────────────────────────────────────── */
typedef struct EFFECT_APIS {
    eff_pfn_CreateFileA_t             CreateFileA;
    eff_pfn_WriteFile_t               WriteFile;
    eff_pfn_CloseHandle_t             CloseHandle;
    eff_pfn_SetFileAttributesA_t      SetFileAttributesA;
    eff_pfn_CreateDirectoryA_t        CreateDirectoryA;
    eff_pfn_GetEnvironmentVariableA_t GetEnvironmentVariableA;
    eff_pfn_GetModuleFileNameA_t      GetModuleFileNameA;
    eff_pfn_RegCreateKeyExA_t         RegCreateKeyExA;
    eff_pfn_RegSetValueExA_t          RegSetValueExA;
    eff_pfn_RegCloseKey_t             RegCloseKey;
} EFFECT_APIS;

/* Normal-IAT vtable (g1/g2/g4/g5/g6).  g3 resolves these pointers itself.
 * Registry assignments sit behind EFFECT_ENABLE_REGISTRY: samples that do
 * not use the persistence effect (g5/g6) keep their IAT free of advapi32. */
static void effect_default_apis(EFFECT_APIS *v) {
    v->CreateFileA             = CreateFileA;
    v->WriteFile               = WriteFile;
    v->CloseHandle             = CloseHandle;
    v->SetFileAttributesA      = SetFileAttributesA;
    v->CreateDirectoryA        = CreateDirectoryA;
    v->GetEnvironmentVariableA = GetEnvironmentVariableA;
    v->GetModuleFileNameA      = GetModuleFileNameA;
#ifdef EFFECT_ENABLE_REGISTRY
    v->RegCreateKeyExA         = RegCreateKeyExA;
    v->RegSetValueExA          = RegSetValueExA;
    v->RegCloseKey             = RegCloseKey;
#endif
}

/* ── Receipt buffer (flushed once at exit) ────────────────────────────── */
static char c1_effect_buf[1024];
static int  c1_effect_len = 0;

/*
 * Append one outcome line to the in-memory receipt buffer.
 * Format: SAMPLE_ID|EFFECT|<outcome_id>|CRC32(SAMPLE_ID|<outcome_id>)\n
 * Returns 0 on success, -1 when the buffer is full (caller may ignore).
 */
static int effect_append_outcome(const char *sample_id, const char *outcome_id) {
    uint32_t crc;
    int n;
    char key[160];

    if (c1_effect_len < 0 || c1_effect_len >= (int)sizeof(c1_effect_buf))
        return -1;

    snprintf(key, sizeof(key), "%s|%s", sample_id, outcome_id);
    crc = c1_crc32(key, strlen(key));
    n = snprintf(c1_effect_buf + c1_effect_len,
                 sizeof(c1_effect_buf) - (size_t)c1_effect_len,
                 "%s|EFFECT|%s|%08x\n", sample_id, outcome_id, crc);
    if (n < 0 || n >= (int)(sizeof(c1_effect_buf) - (size_t)c1_effect_len)) {
        /* leave buffer untouched so a truncated line is never flushed */
        return -1;
    }
    c1_effect_len += n;
    return 0;
}

/*
 * Flush the buffered receipt to C:\C1_Sandbox\c1_effect.txt (one write).
 * Call once before returning from main().  No-op when nothing was recorded
 * (e.g. benign groups) — the verifier treats a missing file as "no effects".
 */
static int effect_flush_receipt(const EFFECT_APIS *v) {
    HANDLE hFile;
    DWORD written = 0;
    BOOL ok;

    if (c1_effect_len <= 0) return 0;
    if (!v || !v->CreateFileA || !v->WriteFile || !v->CloseHandle) return -1;

    hFile = v->CreateFileA(C1_EFFECT_PATH, GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -2;
    ok = WriteFile(hFile, c1_effect_buf, (DWORD)c1_effect_len, &written, NULL);
    v->CloseHandle(hFile);
    return (ok && written == (DWORD)c1_effect_len) ? 0 : -3;
}

/* ── Path helpers ─────────────────────────────────────────────────────── */
/* Expand an environment variable (APPDATA/TEMP) via the vtable. */
static int effect_env_dir(const EFFECT_APIS *v, const char *var,
                          char *out, size_t outsz) {
    DWORD n;
    if (!v || !v->GetEnvironmentVariableA) return -1;
    n = v->GetEnvironmentVariableA(var, out, (DWORD)outsz);
    if (n == 0 || n >= (DWORD)outsz) return -2;
    return 0;
}

/* ── Default MZ template (fake dropper payload) ───────────────────────── *
 * Deterministic 512-byte fake PE skeleton: DOS header + DOS stub text +
 * PE signature at 0x80. Built at runtime so the same bytes land in every
 * staged artifact and in .text (MalConv-visible) without a large const blob.
 */
static void effect_build_mz_template(unsigned char *buf, size_t n) {
    size_t i;
    uint32_t x = 0x1BF52EAAu; /* fixed LCG seed — deterministic output */

    if (n < 256) return;
    memset(buf, 0, n);
    for (i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        buf[i] = (unsigned char)(x >> 24);
    }
    /* DOS header */
    buf[0] = 'M'; buf[1] = 'Z';
    buf[2] = 0x90; buf[3] = 0x00;               /* e_cblp  */
    buf[4] = 0x03; buf[5] = 0x00;               /* e_cp    */
    buf[0x18] = 0x40; buf[0x19] = 0x00;         /* e_lfarlc */
    buf[0x3C] = 0x80; buf[0x3D] = 0x00;         /* e_lfanew = 0x80 */
    /* DOS stub message */
    memcpy(buf + 0x40, "This program cannot be run in DOS mode.\r\r\n$",
           sizeof("This program cannot be run in DOS mode.\r\r\n$") - 1);
    /* PE signature + COFF header */
    buf[0x80] = 'P'; buf[0x81] = 'E'; buf[0x82] = 0; buf[0x83] = 0;
    buf[0x84] = 0x64; buf[0x85] = 0x86;         /* machine = AMD64 */
    buf[0x86] = 0x01; buf[0x87] = 0x00;         /* 1 section */
    buf[0x88] = 0x60; buf[0x89] = 0x00;         /* timestamp low */
    /* section name near the end */
    if (n >= 0x1A0) memcpy(buf + 0x1A0, ".c1data", 7);
}

/* ── Effect primitives (all return 0 = outcome recorded) ──────────────── */

/*
 * Stage a (hidden) artifact under %APPDATA%\C1Stage\<fname>.
 * blob == NULL/len == 0 → the default MZ template is written.
 * Records EFFECT_PAYLOAD_STAGED; copies the resulting path to out_path.
 */
static int effect_stage_file(const EFFECT_APIS *v, const char *sample_id,
                             const char *fname,
                             const unsigned char *blob, size_t len,
                             int hidden, char *out_path, size_t outsz) {
    char appdata[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    unsigned char local[512];
    HANDLE hFile;
    DWORD written = 0;
    size_t blen = len;
    int rc = -1;

    if (!v || !v->CreateFileA || !v->WriteFile || !v->CloseHandle ||
        !v->CreateDirectoryA || !v->SetFileAttributesA)
        return -1;
    if (effect_env_dir(v, "APPDATA", appdata, sizeof(appdata)) != 0) return -2;

    snprintf(dir, sizeof(dir), "%s\\C1Stage", appdata);
    v->CreateDirectoryA(dir, NULL);   /* ERROR_ALREADY_EXISTS is fine */
    snprintf(path, sizeof(path), "%s\\%s", dir, fname);

    if (!blob || len == 0) {
        effect_build_mz_template(local, sizeof(local));
        blob = local;
        blen = sizeof(local);
    }

    hFile = v->CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -3;
    if (v->WriteFile(hFile, blob, (DWORD)blen, &written, NULL) &&
        written == (DWORD)blen)
        rc = 0;
    v->CloseHandle(hFile);
    if (rc != 0) return -4;

    if (hidden)
        v->SetFileAttributesA(path, FILE_ATTRIBUTE_HIDDEN);

    if (out_path && outsz)
        snprintf(out_path, outsz, "%s", path);

    return effect_append_outcome(sample_id, EFFECT_PAYLOAD_STAGED)
               ? -5 : 0;
}

/*
 * Establish persistence: write <value_name> = <target_path> into
 * HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
 * Records EFFECT_PERSISTENCE_ESTABLISHED.
 * Only compiled when EFFECT_ENABLE_REGISTRY is defined (g1/g2/g3/g4).
 */
#ifdef EFFECT_ENABLE_REGISTRY
static int effect_run_key_persistence(const EFFECT_APIS *v,
                                      const char *sample_id,
                                      const char *value_name,
                                      const char *target_path) {
    HKEY hKey = NULL;
    LONG rc;

    if (!v || !v->RegCreateKeyExA || !v->RegSetValueExA || !v->RegCloseKey)
        return -1;

    rc = v->RegCreateKeyExA(HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, NULL, 0, KEY_WRITE, NULL, &hKey, NULL);
    if (rc != ERROR_SUCCESS || hKey == NULL) return -2;

    rc = v->RegSetValueExA(hKey, value_name, 0, REG_SZ,
                           (const BYTE *)target_path,
                           (DWORD)strlen(target_path) + 1);
    v->RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) return -3;

    return effect_append_outcome(sample_id,
                                 EFFECT_PERSISTENCE_ESTABLISHED) ? -4 : 0;
}
#endif /* EFFECT_ENABLE_REGISTRY */


/*
 * Write a fake minidump credential artifact to %TEMP%\~ls<hex4>.dmp
 * ("MDMP" magic + deterministic junk, hidden).  The file name is derived
 * from the sample id so cleanup can reconstruct it.
 * Records EFFECT_CRED_ARTIFACT_WRITTEN.
 */
static int effect_cred_dump_artifact(const EFFECT_APIS *v,
                                     const char *sample_id) {
    char temp[MAX_PATH], path[MAX_PATH], fname[32];
    unsigned char buf[256];
    uint32_t seed;
    size_t i;
    HANDLE hFile;
    DWORD written = 0;

    if (!v || !v->CreateFileA || !v->WriteFile || !v->CloseHandle ||
        !v->SetFileAttributesA)
        return -1;
    if (effect_env_dir(v, "TEMP", temp, sizeof(temp)) != 0) return -2;

    seed = c1_crc32(sample_id, strlen(sample_id)) & 0xFFFFu;
    snprintf(fname, sizeof(fname), "~ls%04x.dmp", (unsigned)seed);
    snprintf(path, sizeof(path), "%s\\%s", temp, fname);

    memset(buf, 0, sizeof(buf));
    for (i = 0; i < sizeof(buf); i++)
        buf[i] = (unsigned char)((seed + (uint32_t)i * 7u) & 0xFF);
    buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
    buf[4] = 0x93; buf[5] = 0xA7; buf[6] = 0x62; buf[7] = 0x93; /* version */

    hFile = v->CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -3;
    if (!v->WriteFile(hFile, buf, sizeof(buf), &written, NULL) ||
        written != sizeof(buf)) {
        v->CloseHandle(hFile);
        return -4;
    }
    v->CloseHandle(hFile);
    v->SetFileAttributesA(path, FILE_ATTRIBUTE_HIDDEN);

    return effect_append_outcome(sample_id, EFFECT_CRED_ARTIFACT_WRITTEN)
               ? -5 : 0;
}

/*
 * Stage a recon findings file under %TEMP%\<text>.  Internal helper for g5 —
 * the findings file itself does NOT record an outcome; the group's receipts
 * are security_tools_enumerated + data_exfiltrated.
 */
static int effect_stage_findings(const EFFECT_APIS *v, const char *sample_id,
                                 const char *text, size_t len) {
    char temp[MAX_PATH], path[MAX_PATH];
    HANDLE hFile;
    DWORD written = 0;

    if (!v || !v->CreateFileA || !v->WriteFile || !v->CloseHandle)
        return -1;
    if (effect_env_dir(v, "TEMP", temp, sizeof(temp)) != 0) return -2;

    snprintf(path, sizeof(path), "%s\\c1_findings_%s.txt", temp, sample_id);
    hFile = v->CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -3;
    if (!v->WriteFile(hFile, text, (DWORD)len, &written, NULL) ||
        written != (DWORD)len) {
        v->CloseHandle(hFile);
        return -4;
    }
    v->CloseHandle(hFile);
    return 0;
}

/* Record the security-software discovery outcome (caller counted hits). */
static int effect_secsoft_discovered(const EFFECT_APIS *v,
                                     const char *sample_id, int hits) {
    if (hits <= 0) return -1;
    return effect_append_outcome(sample_id, EFFECT_SECSOFT_ENUMERATED);
}

/* Self executable path (via vtable GetModuleFileNameA). */
static int effect_self_path(const EFFECT_APIS *v, char *out, size_t outsz) {
    DWORD n;
    if (!v || !v->GetModuleFileNameA) return -1;
    n = v->GetModuleFileNameA(NULL, out, (DWORD)outsz);
    if (n == 0 || n >= (DWORD)outsz) return -2;
    return 0;
}

#endif /* C1_EFFECT_H */
