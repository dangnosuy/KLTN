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
#include <string.h>
#include <stdint.h>
#include "../shared/c1_proof.h"

#define SLEEP_DURATION_MS       1000UL
#define SLEEP_MIN_EXPECTED_MS   500ULL

/* ── Auxiliary workload: CRC32 checksum verification helper ── */
static uint32_t aux_compute_checksum(const char *data, size_t length) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < length; i++) {
        crc ^= (unsigned char)data[i];
        for (int bit = 0; bit < 8; bit++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Auxiliary workload: small matrix multiply for feature density ── */
static void aux_matrix_multiply(const double *A, const double *B, double *C, int n) {
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            double sum = 0.0;
            for (int k = 0; k < n; k++) {
                sum += A[i * n + k] * B[k * n + j];
            }
            C[i * n + j] = sum;
        }
    }
}

/* ── Control flow helper: dispatch timing measurement state ── */
typedef enum {
    STATE_TIMING_INIT = 0,
    STATE_TIMING_BEFORE,
    STATE_TIMING_SLEEPING,
    STATE_TIMING_AFTER,
    STATE_TIMING_DONE
} timing_state_t;

typedef struct {
    timing_state_t current_state;
    ULONGLONG tick_before;
    ULONGLONG tick_after;
    ULONGLONG elapsed_ms;
    int sleep_duration;
    int threshold_ms;
} sleep_check_context_t;

static int sleep_check_evaluate(sleep_check_context_t *ctx) {
    /* Returns: 1 = sandbox detected (accelerated), 0 = clean environment */
    if (ctx->current_state != STATE_TIMING_DONE) {
        return -1; /* error: not yet completed */
    }
    return (ctx->elapsed_ms < (ULONGLONG)ctx->threshold_ms) ? 1 : 0;
}

static void sleep_check_run(sleep_check_context_t *ctx) {
    ctx->current_state = STATE_TIMING_INIT;
    ctx->tick_before = 0;
    ctx->tick_after = 0;
    ctx->elapsed_ms = 0;

    /* Transition: capture start tick */
    ctx->current_state = STATE_TIMING_BEFORE;
    ctx->tick_before = GetTickCount64();

    /* Transition: perform sleep */
    ctx->current_state = STATE_TIMING_SLEEPING;
    Sleep((DWORD)ctx->sleep_duration);

    /* Transition: capture end tick */
    ctx->current_state = STATE_TIMING_AFTER;
    ctx->tick_after = GetTickCount64();

    /* Compute elapsed with wraparound guard */
    if (ctx->tick_after >= ctx->tick_before) {
        ctx->elapsed_ms = ctx->tick_after - ctx->tick_before;
    } else {
        ctx->elapsed_ms = 0;
    }

    /* Finalize */
    ctx->current_state = STATE_TIMING_DONE;
}

/* ── Data flow transformation: indirection through pointer for proof writing ── */
typedef int (*proof_writer_fn)(const char *, const char *);

static int dispatch_proof_write(proof_writer_fn writer, const char *sample, const char *tech) {
    if (writer == NULL) return -1;
    return writer(sample, tech);
}

int main(void)
{
    /* Initialize context via pointer indirection */
    sleep_check_context_t ctx;
    sleep_check_context_t *pctx = &ctx;

    pctx->sleep_duration = (int)SLEEP_DURATION_MS;
    pctx->threshold_ms = (int)SLEEP_MIN_EXPECTED_MS;

    /* Run the sleep timing measurement through helper dispatch */
    sleep_check_run(pctx);

    /* Report elapsed time */
    fprintf(stderr, "[*] Sleep(%lu) elapsed: %llu ms\n",
            (unsigned long)SLEEP_DURATION_MS,
            (unsigned long long)pctx->elapsed_ms);

    /* Evaluate result through state-check helper */
    int verdict = sleep_check_evaluate(pctx);

    if (verdict < 0) {
        /* Should not happen, but guard against state error */
        fprintf(stderr, "[-] Internal timing error.\n");
        return EXIT_FAILURE;
    }

    if (verdict == 1) {
        /* Sleep was accelerated — sandbox environment; do NOT write proof */
        fprintf(stderr,
                "[-] Sleep acceleration detected (elapsed=%llums < %llums). Sandbox likely.\n",
                (unsigned long long)pctx->elapsed_ms,
                (unsigned long long)SLEEP_MIN_EXPECTED_MS);

        /* Auxiliary workload: compute checksum on diagnostic string */
        const char *diag = "g4_07_sleep_accel_sandbox";
        uint32_t diag_crc = aux_compute_checksum(diag, strlen(diag));
        fprintf(stderr, "    [aux] diagnostic checksum: %08x\n", (unsigned)diag_crc);

        return EXIT_FAILURE;
    } else {
        /* Sleep ran at real-time speed — clean branch writes proof */
        fprintf(stderr, "[+] Sleep timing normal (%llums). Writing proof.\n",
                (unsigned long long)pctx->elapsed_ms);

        /* Auxiliary workload: small matrix operation to increase feature density */
        double mat_a[4] = {1.0, 2.0, 3.0, 4.0};
        double mat_b[4] = {0.5, 1.0, 1.5, 2.0};
        double mat_c[4] = {0};
        aux_matrix_multiply(mat_a, mat_b, mat_c, 2);
        fprintf(stderr, "    [aux] matrix result: [%.1f %.1f; %.1f %.1f]\n",
                mat_c[0], mat_c[1], mat_c[2], mat_c[3]);

        /* Write proof through function pointer indirection */
        proof_writer_fn writer = write_c1_proof;
        int rc = dispatch_proof_write(writer, "g4_07_sleep_accel", "SleepAccelCheck_Clean");

        if (rc != 0) {
            fprintf(stderr, "[-] Failed to write proof.\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
}
