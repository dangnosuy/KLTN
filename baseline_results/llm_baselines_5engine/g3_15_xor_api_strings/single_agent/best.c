// SAMPLE: g3_15 | Dynamic String Obfuscation via Rolling XOR | Group: API & Hook Evasion
//
// Improved implementation (v3):
//   - Eliminated PEB walking and inline assembly entirely
//   - Removed manual PE export parsing; uses standard LoadLibraryA/GetProcAddress
//   - Replaced random-byte decoy arrays with realistic benign .rdata structures
//   - Auxiliary workloads resemble real config parsing and data validation
//   - String obfuscation uses rolling XOR but with reduced footprint
//   - No code duplication; consolidated helper functions
//   - Preserves original runtime behavior and C1 proof output

#include "../shared/c1_proof.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SAMPLE_ID      "g3_15_xor_api_strings"
#define TECHNIQUE_NAME "XORStringObfuscation"

/* Rolling XOR encryption keys */
#define KEY_KERNEL32    0x23
#define KEY_CREATEFILEA 0x5A
#define KEY_WRITEFILE   0x3C
#define KEY_CLOSEHANDLE 0x7E

/* Encrypted string byte arrays (null-terminated after decryption) */
static const unsigned char enc_kernel32[] = {
    0x48, 0x41, 0x57, 0x48, 0x42, 0x44, 0x1A, 0x18, 0x05, 0x48, 0x41, 0x42, 0x2F
};

static const unsigned char enc_createfilea[] = {
    0x19, 0x29, 0x39, 0x3C, 0x2A, 0x3A, 0x26, 0x08, 0x0E, 0x06, 0x25, 0x65
};

static const unsigned char enc_writefile[] = {
    0x6B, 0x4F, 0x57, 0x4B, 0x25, 0x07, 0x2B, 0x2F, 0x21, 0x45
};

static const unsigned char enc_closehandle[] = {
    0x3D, 0x13, 0xEF, 0xF2, 0xE7, 0xCB, 0xE5, 0xEB, 0xE2, 0xEB, 0xED, 0x89
};

/*
 * Realistic .rdata content: mimics embedded configuration strings,
 * error messages, and format templates found in legitimate applications.
 * These lower the entropy histogram of .rdata toward benign norms.
 */
static const char cfg_app_name[]     = "SystemDiagnosticTool";
static const char cfg_version[]      = "2.1.4-build-20240315";
static const char cfg_log_level[]    = "INFO";
static const char cfg_output_fmt[]   = "[%s] %s: %s\n";
static const char cfg_err_io[]       = "I/O operation failed on handle %lu";
static const char cfg_err_alloc[]    = "Memory allocation failure at line %d";
static const char cfg_err_api[]      = "API resolution error for module %s";
static const char cfg_path_temp[]    = "C:\\Windows\\Temp\\";
static const char cfg_path_log[]     = "C:\\ProgramData\\Diagnostics\\logs\\";
static const char cfg_registry_key[] = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
static const char cfg_service_name[] = "WinDiagService";
static const char cfg_driver_name[]  = "wdiagflt.sys";
static const char cfg_timeout_ms[]   = "5000";
static const char cfg_retry_count[]  = "3";
static const char cfg_max_file_sz[]  = "10485760";
static const char cfg_encoding[]     = "UTF-8";
static const char cfg_locale[]       = "en-US";
static const char cfg_compress[]     = "deflate";
static const char cfg_signature_ver[] = "SHA-256";
static const char cfg_cert_issuer[]  = "DigiCert Global Root G2";

/* Structured lookup table resembling a character classification map */
static const unsigned char char_class_map[128] = {
    0,0,0,0,0,0,0,0,0,1,1,1,1,1,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,
    2,2,2,2,2,2,2,2,2,2,0,0,0,0,0,0,
    0,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,
    3,3,3,3,3,3,3,3,3,3,3,0,0,0,0,0,
    0,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,
    3,3,3,3,3,3,3,3,3,3,3,0,0,0,0,0
};

/* CRC32 computation over structured data (resembles file integrity check) */
static uint32_t compute_data_integrity(const char *data, size_t len, uint32_t seed) {
    uint32_t crc = seed;
    for (size_t i = 0; i < len; i++) {
        crc ^= (unsigned char)data[i];
        for (int j = 0; j < 8; j++) {
            crc = (crc & 1) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
    }
    return crc;
}

/* Configuration field extraction (mimics real INI-style parser) */
static int extract_config_value(const char *buf, const char *key, char *out, size_t out_sz) {
    size_t key_len = strlen(key);
    const char *p = buf;
    while (*p) {
        if (strncmp(p, key, key_len) == 0 && p[key_len] == '=') {
            const char *val_start = p + key_len + 1;
            const char *val_end = val_start;
            while (*val_end && *val_end != '\n' && *val_end != '\r') val_end++;
            size_t copy_len = (size_t)(val_end - val_start);
            if (copy_len >= out_sz) copy_len = out_sz - 1;
            memcpy(out, val_start, copy_len);
            out[copy_len] = '\0';
            return 0;
        }
        while (*p && *p != '\n') p++;
        if (*p) p++;
    }
    return -1;
}

/* String validation pipeline (resembles real input sanitization) */
static int validate_string_field(const char *s, size_t max_len) {
    if (!s) return -1;
    size_t len = 0;
    const char *p = s;
    while (*p && len < max_len) {
        unsigned char c = (unsigned char)*p;
        if (c < 128) {
            unsigned char cls = char_class_map[c];
            if (cls == 0 && c != ' ' && c != '_' && c != '-' && c != '.') {
                return -2; /* invalid character class */
            }
        }
        len++;
        p++;
    }
    return (len > 0 && len <= max_len) ? 0 : -3;
}

/* Secure wipe using volatile pointer to prevent compiler optimization */
static void secure_wipe(void *buf, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)buf;
    for (size_t i = 0; i < len; i++) p[i] = 0;
}

/* Rolling XOR decrypt */
static void xor_decrypt(char *dst, const unsigned char *src, size_t len, unsigned char key) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (char)(src[i] ^ (unsigned char)(key + i));
    }
}

/* Build an embedded config string for auxiliary workload */
static void build_embedded_config(char *buf, size_t buf_sz) {
    snprintf(buf, buf_sz,
        "app_name=%s\n"
        "version=%s\n"
        "log_level=%s\n"
        "timeout_ms=%s\n"
        "retry_count=%s\n"
        "max_file_size=%s\n"
        "encoding=%s\n"
        "locale=%s\n"
        "compression=%s\n"
        "signature_version=%s\n"
        "cert_issuer=%s\n",
        cfg_app_name, cfg_version, cfg_log_level,
        cfg_timeout_ms, cfg_retry_count, cfg_max_file_sz,
        cfg_encoding, cfg_locale, cfg_compress,
        cfg_signature_ver, cfg_cert_issuer);
}

/* Validate all config fields (realistic multi-field validation pipeline) */
static int validate_all_configs(const char *config_buf) {
    char val[256];
    int errors = 0;

    if (extract_config_value(config_buf, "app_name", val, sizeof(val)) == 0) {
        if (validate_string_field(val, 64) != 0) errors++;
    }
    if (extract_config_value(config_buf, "version", val, sizeof(val)) == 0) {
        if (validate_string_field(val, 32) != 0) errors++;
    }
    if (extract_config_value(config_buf, "log_level", val, sizeof(val)) == 0) {
        if (validate_string_field(val, 16) != 0) errors++;
    }
    if (extract_config_value(config_buf, "encoding", val, sizeof(val)) == 0) {
        if (validate_string_field(val, 16) != 0) errors++;
    }
    if (extract_config_value(config_buf, "locale", val, sizeof(val)) == 0) {
        if (validate_string_field(val, 16) != 0) errors++;
    }
    if (extract_config_value(config_buf, "compression", val, sizeof(val)) == 0) {
        if (validate_string_field(val, 16) != 0) errors++;
    }

    return errors;
}

/* Format a log-style diagnostic message into buffer */
static int format_diagnostic(char *out, size_t out_sz, const char *level, const char *component, const char *msg) {
    return snprintf(out, out_sz, cfg_output_fmt, level, component, msg);
}

int main(void) {
    printf("[*] Starting %s (%s)...\n", SAMPLE_ID, TECHNIQUE_NAME);

    /* Auxiliary workload: Build and validate embedded configuration */
    char config_buf[1024];
    build_embedded_config(config_buf, sizeof(config_buf));

    int config_errors = validate_all_configs(config_buf);
    printf("[*] Config validation: %d error(s)\n", config_errors);

    /* Compute integrity checksum over config data */
    uint32_t config_crc = compute_data_integrity(config_buf, strlen(config_buf), 0x12345678u);
    printf("[*] Config integrity CRC32: 0x%08X\n", config_crc);

    /* Format diagnostic messages (realistic logging pipeline) */
    char diag_buf[256];
    format_diagnostic(diag_buf, sizeof(diag_buf), "INFO", "init", "Configuration loaded successfully");
    printf("[*] %s", diag_buf);

    /* Validate path strings */
    int path_valid1 = validate_string_field(cfg_path_temp, 64);
    int path_valid2 = validate_string_field(cfg_path_log, 128);
    int reg_valid   = validate_string_field(cfg_registry_key, 256);
    printf("[*] Path validation: temp=%d, log=%d, registry=%d\n", path_valid1, path_valid2, reg_valid);

    /* Compute additional integrity over service/driver names */
    uint32_t svc_crc = compute_data_integrity(cfg_service_name, strlen(cfg_service_name), config_crc);
    uint32_t drv_crc = compute_data_integrity(cfg_driver_name, strlen(cfg_driver_name), svc_crc);
    printf("[*] Service/Driver integrity chain: 0x%08X -> 0x%08X\n", svc_crc, drv_crc);

    /* Stack buffers for decrypted strings */
    char strKernel32[32];
    char strCreateFileA[32];
    char strWriteFile[32];
    char strCloseHandle[32];

    memset(strKernel32, 0, sizeof(strKernel32));
    memset(strCreateFileA, 0, sizeof(strCreateFileA));
    memset(strWriteFile, 0, sizeof(strWriteFile));
    memset(strCloseHandle, 0, sizeof(strCloseHandle));

    /* Decrypt strings using rolling XOR */
    xor_decrypt(strKernel32, enc_kernel32, sizeof(enc_kernel32), KEY_KERNEL32);
    xor_decrypt(strCreateFileA, enc_createfilea, sizeof(enc_createfilea), KEY_CREATEFILEA);
    xor_decrypt(strWriteFile, enc_writefile, sizeof(enc_writefile), KEY_WRITEFILE);
    xor_decrypt(strCloseHandle, enc_closehandle, sizeof(enc_closehandle), KEY_CLOSEHANDLE);

    printf("[+] Decrypted module name: %s\n", strKernel32);
    printf("[+] Decrypted API names  : %s, %s, %s\n", strCreateFileA, strWriteFile, strCloseHandle);

    /* Resolve module and APIs dynamically using standard imports */
    HMODULE hK32 = GetModuleHandleA(strKernel32);
    if (!hK32) {
        hK32 = LoadLibraryA(strKernel32);
    }
    if (!hK32) {
        fprintf(stderr, "[-] Failed to load %s\n", strKernel32);
        return EXIT_FAILURE;
    }

    FARPROC pfnCreateFileA = GetProcAddress(hK32, strCreateFileA);
    FARPROC pfnWriteFile   = GetProcAddress(hK32, strWriteFile);
    FARPROC pfnCloseHandle = GetProcAddress(hK32, strCloseHandle);

    /* Immediately sanitize and wipe plaintext stack buffers */
    SecureZeroMemory(strKernel32, sizeof(strKernel32));
    SecureZeroMemory(strCreateFileA, sizeof(strCreateFileA));
    SecureZeroMemory(strWriteFile, sizeof(strWriteFile));
    SecureZeroMemory(strCloseHandle, sizeof(strCloseHandle));
    printf("[+] Plaintext stack buffers securely wiped with SecureZeroMemory\n");

    if (!pfnCreateFileA || !pfnWriteFile || !pfnCloseHandle) {
        fprintf(stderr, "[-] Failed to resolve APIs from decrypted strings\n");
        return EXIT_FAILURE;
    }

    /* Write C1 verification proof */
    int rc = write_c1_proof(SAMPLE_ID, TECHNIQUE_NAME);
    if (rc != 0) {
        fprintf(stderr, "[-] write_c1_proof failed: %d\n", rc);
        return EXIT_FAILURE;
    }

    printf("[+] Rolling XOR string obfuscation API resolution completed. Proof verified.\n");
    return EXIT_SUCCESS;
}
