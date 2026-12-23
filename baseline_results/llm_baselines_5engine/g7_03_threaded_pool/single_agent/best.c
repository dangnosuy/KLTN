// SAMPLE: g7_03 | ThreadedWorkerPool | Group: Benign Controls
// Creates 4 worker threads; each increments a shared LONG counter 1000 times
// via InterlockedIncrement. Main waits for all, verifies counter == 4000.

#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "../shared/c1_proof.h"

#define NUM_THREADS     4
#define INCREMENTS_EACH 1000

/* ── Static lookup tables ── */
static const uint32_t s_prime_table[32] = {
    2u,   3u,   5u,   7u,  11u,  13u,  17u,  19u,
    23u,  29u,  31u,  37u,  41u,  43u,  47u,  53u,
    59u,  61u,  67u,  71u,  73u,  79u,  83u,  89u,
    97u, 101u, 103u, 107u, 109u, 113u, 127u, 131u
};

static const int s_matrix_a[4][4] = {
    {2, 0, 1, 3},
    {1, 2, 0, 1},
    {3, 1, 2, 0},
    {0, 3, 1, 2}
};

static const int s_matrix_b[4][4] = {
    {1, 2, 3, 4},
    {5, 6, 7, 8},
    {9, 10, 11, 12},
    {13, 14, 15, 16}
};

/* ── Global shared state ── */
static volatile LONG g_counter = 0;
static volatile LONG g_matrix_checksum = 0;
static volatile LONG g_hash_accumulator = 0;

/* ── CRC32 computation ── */
static uint32_t compute_buffer_crc32(const unsigned char *buf, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t idx = 0; idx < len; idx++) {
        crc ^= buf[idx];
        for (int bit = 0; bit < 8; bit++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── FNV-1a hash ── */
static uint32_t fnv1a_hash(const char *str)
{
    uint32_t hash = 2166136261u;
    for (const char *p = str; *p; p++) {
        hash ^= (uint32_t)(unsigned char)*p;
        hash *= 16777619u;
    }
    return hash;
}

/* ── DJB2 hash ── */
static uint32_t djb2_hash(const char *str)
{
    uint32_t hash = 5381u;
    int c;
    while ((c = (unsigned char)*str++) != 0) {
        hash = ((hash << 5) + hash) + (uint32_t)c;
    }
    return hash;
}

/* ── Row-wise matrix multiplication ── */
static int compute_matrix_row(int row)
{
    int row_sum = 0;
    for (int col = 0; col < 4; col++) {
        int dot = 0;
        for (int k = 0; k < 4; k++) {
            dot += s_matrix_a[row][k] * s_matrix_b[k][col];
        }
        row_sum += dot;
    }
    return row_sum;
}

/* ── Sum of first N primes from table ── */
static long sum_primes(int count)
{
    long total = 0;
    int limit = (count < 32) ? count : 32;
    for (int i = 0; i < limit; i++) {
        total += (long)s_prime_table[i];
    }
    return total;
}

/* ── Simple bubble sort ── */
static void sort_small_array(int *arr, int n)
{
    for (int i = 0; i < n - 1; i++) {
        for (int j = 0; j < n - 1 - i; j++) {
            if (arr[j] > arr[j + 1]) {
                int tmp = arr[j];
                arr[j] = arr[j + 1];
                arr[j + 1] = tmp;
            }
        }
    }
}

/* ── Worker thread: counter increments + auxiliary computation ── */
static DWORD WINAPI worker(LPVOID lpParam)
{
    int thread_index = (int)(intptr_t)lpParam;

    /* ── Primary work: increment shared counter ── */
    for (int i = 0; i < INCREMENTS_EACH; i++) {
        InterlockedIncrement(&g_counter);
    }

    /* ── Auxiliary: matrix row computation ── */
    int row_result = compute_matrix_row(thread_index % 4);
    InterlockedAdd(&g_matrix_checksum, (LONG)row_result);

    /* ── Auxiliary: hash computation ── */
    char label_buf[32];
    _snprintf(label_buf, sizeof(label_buf), "g7_03_worker_%d", thread_index);
    uint32_t h1 = fnv1a_hash(label_buf);
    uint32_t h2 = djb2_hash(label_buf);
    InterlockedAdd(&g_hash_accumulator, (LONG)(h1 ^ h2));

    /* ── Auxiliary: prime summation ── */
    long psum = sum_primes(thread_index + 4);
    InterlockedAdd(&g_hash_accumulator, (LONG)psum);

    /* ── Auxiliary: sort and CRC ── */
    int sort_buf[8];
    DWORD tid = GetCurrentThreadId();
    for (int s = 0; s < 8; s++) {
        sort_buf[s] = (int)((tid * (s + 1) + thread_index * 7) % 1000);
    }
    sort_small_array(sort_buf, 8);

    unsigned char crc_input[8];
    for (int c = 0; c < 8; c++) {
        crc_input[c] = (unsigned char)(sort_buf[c] & 0xFF);
    }
    uint32_t crc_val = compute_buffer_crc32(crc_input, 8);

    /* ── Combine all computed values into hash accumulator ── */
    int verify_sum = 0;
    for (int v = 0; v < 8; v++) {
        verify_sum += sort_buf[v];
    }
    verify_sum += (int)(crc_val & 0xFFFF);
    verify_sum += (int)(h1 & 0x7FFF);
    verify_sum += row_result;
    InterlockedAdd(&g_hash_accumulator, (LONG)verify_sum);

    return 0;
}

/* ── Main-thread auxiliary: matrix and CRC workload ── */
static void main_thread_auxiliary_workload(void)
{
    /* Matrix computation for all rows */
    int total = 0;
    for (int r = 0; r < 4; r++) {
        total += compute_matrix_row(r);
    }

    /* Memory allocation and CRC */
    int *alloc_buf = (int *)malloc(64 * sizeof(int));
    if (alloc_buf == NULL) return;

    for (int i = 0; i < 64; i++) {
        alloc_buf[i] = (i * 17 + 31) % 251;
    }

    uint32_t buf_crc = compute_buffer_crc32((const unsigned char *)alloc_buf,
                                             64 * sizeof(int));

    /* Sort a subset */
    int subset[16];
    memcpy(subset, alloc_buf, 16 * sizeof(int));
    sort_small_array(subset, 16);

    /* Hash the sorted subset */
    char hash_input[128];
    int offset = 0;
    for (int i = 0; i < 16; i++) {
        offset += _snprintf(hash_input + offset, sizeof(hash_input) - offset,
                            "%d,", subset[i]);
    }
    uint32_t h = fnv1a_hash(hash_input);

    /* Combine results */
    LONG combined = (LONG)(total ^ (int)buf_crc ^ (int)h);
    InterlockedAdd(&g_hash_accumulator, combined);

    free(alloc_buf);
}

/* ── Main-thread auxiliary: timing measurement ── */
static void main_thread_timing_workload(void)
{
    ULONGLONG tick1 = GetTickCount64();

    /* Small busy loop */
    volatile int spin = 0;
    for (int i = 0; i < 10000; i++) {
        spin += i;
    }

    ULONGLONG tick2 = GetTickCount64();
    ULONGLONG delta = tick2 - tick1;

    /* Use the timing value */
    InterlockedAdd(&g_hash_accumulator, (LONG)(delta & 0xFFFF));
}

/* ── Main ── */
int main(void)
{
    HANDLE threads[NUM_THREADS] = {NULL, NULL, NULL, NULL};
    int created_count = 0;
    int exit_code = EXIT_FAILURE;

    /* Record start time */
    ULONGLONG program_start = GetTickCount64();

    /* ── Main-thread auxiliary workload ── */
    main_thread_auxiliary_workload();
    main_thread_timing_workload();

    /* ── Create worker threads ── */
    for (int i = 0; i < NUM_THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, worker,
                                   (LPVOID)(intptr_t)i, 0, NULL);
        if (threads[i] == NULL) {
            fprintf(stderr, "[g7_03] CreateThread[%d] failed: %lu\n",
                    i, GetLastError());
            goto cleanup;
        }
        created_count = i + 1;
    }

    /* ── Wait for all threads to finish ── */
    {
        DWORD waitResult = WaitForMultipleObjects(NUM_THREADS, threads, TRUE, INFINITE);
        if (waitResult == WAIT_FAILED) {
            fprintf(stderr, "[g7_03] WaitForMultipleObjects failed: %lu\n",
                    GetLastError());
            goto cleanup;
        }
    }

    /* ── Verify primary counter ── */
    {
        LONG final = g_counter;
        LONG expected = (LONG)(NUM_THREADS * INCREMENTS_EACH);

        printf("[g7_03] Final counter = %ld (expected %ld)\n", final, (long)expected);

        if (final != expected) {
            fprintf(stderr, "[g7_03] Counter mismatch — thread sync error.\n");
            goto cleanup;
        }
    }

    /* ── Verify auxiliary computations ── */
    {
        LONG mat_cksum = g_matrix_checksum;
        LONG hash_acc = g_hash_accumulator;

        printf("[g7_03] Auxiliary: matrix_cksum=%ld hash_acc=%ld\n",
               (long)mat_cksum, (long)hash_acc);

        if (mat_cksum == 0 && hash_acc == 0) {
            fprintf(stderr, "[g7_03] Warning: auxiliary computations may not have run.\n");
        }
    }

    /* ── Counter verified — write proof ── */
    write_c1_proof("g7_03_threaded_pool", "ThreadedWorkerPool");
    printf("[g7_03] Threaded pool benchmark PASSED. Proof written.\n");

    {
        ULONGLONG total_ms = GetTickCount64() - program_start;
        printf("[g7_03] Total execution time: %lums\n", (unsigned long)total_ms);
    }

    exit_code = EXIT_SUCCESS;

cleanup:
    for (int i = 0; i < created_count; i++) {
        if (threads[i] != NULL) {
            CloseHandle(threads[i]);
        }
    }

    return exit_code;
}
