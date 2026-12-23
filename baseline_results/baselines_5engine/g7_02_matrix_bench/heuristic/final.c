
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../shared/c1_proof.h"

#define N 64

static void _native_workload_102(void) {
    /* NATIVE_BENIGN_WORKLOAD */
    volatile unsigned int buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    volatile unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (sum << 3) ^ (buf[i] + (i * 17));
    }
}

int main(void)
{
    /* NATIVE_OPAQUE_PREDICATE */
    volatile int _native_cond = (sizeof(void*) >= 4);
    if (!_native_cond) return 0;

    /* NATIVE_BENIGN_IAT */
    SYSTEM_INFO _native_si;
    GetSystemInfo(&_native_si);
    volatile DWORD _native_page_size = _native_si.dwPageSize;
    (void)_native_page_size;

    _native_workload_102();

    
    int (*A)[N] = (int (*)[N])malloc(sizeof(int) * N * N);
    int (*B)[N] = (int (*)[N])malloc(sizeof(int) * N * N);
    int (*C)[N] = (int (*)[N])calloc(N * N, sizeof(int));

    if (!A || !B || !C) {
        fprintf(stderr, "[g7_02] malloc failed.\n");
        free(A); free(B); free(C);
        return EXIT_FAILURE;
    }

    
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            A[i][j] = i * N + j;
            B[i][j] = j * N + i;
        }
    }

    
    for (int i = 0; i < N; i++) {
        for (int k = 0; k < N; k++) {
            if (A[i][k] == 0) continue;   
            for (int j = 0; j < N; j++) {
                C[i][j] += A[i][k] * B[k][j];
            }
        }
    }

    
    long long trace = 0;
    for (int i = 0; i < N; i++) {
        trace += C[i][i];
    }

    free(A); free(B); free(C);

    if (trace == 0) {
        fprintf(stderr, "[g7_02] Unexpected zero trace — computation error.\n");
        return EXIT_FAILURE;
    }

    printf("[g7_02] Matrix 64x64 multiply complete. Trace = %lld\n", trace);

    
    write_c1_proof("g7_02_matrix_bench", "MatrixBenchmarkTrace");
    printf("[g7_02] Matrix benchmark PASSED. Proof written.\n");
    return EXIT_SUCCESS;
}
