/* Lab 14 - A comparison that tells an attacker how much of a secret they have guessed.
     cc -O1 -o timing labs/lab14_timing_leak.c && ./timing
   Two ways to compare a 1,088-byte ML-KEM ciphertext: stop at the first difference, or read everything. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define LEN 1088
#define RUNS 200000

__attribute__((noinline)) int early_exit(const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < LEN; i++) if (a[i] != b[i]) return 1;
    return 0;
}
__attribute__((noinline)) int constant_time(const uint8_t *a, const uint8_t *b) {
    uint8_t d = 0;
    for (int i = 0; i < LEN; i++) d |= a[i] ^ b[i];
    return (-(uint32_t)d) >> 31;                 /* 1 when any bit differed, no branch */
}
static double ns(int (*f)(const uint8_t *, const uint8_t *), const uint8_t *a, const uint8_t *b) {
    double best = 1e9;                           /* the fastest of 20 batches: least disturbed */
    for (int batch = 0; batch < 20; batch++) {
        struct timespec s, e; volatile int sink = 0;
        clock_gettime(CLOCK_MONOTONIC, &s);
        for (int i = 0; i < RUNS / 20; i++) sink += f(a, b);
        clock_gettime(CLOCK_MONOTONIC, &e);
        double t = ((e.tv_sec - s.tv_sec) * 1e9 + (e.tv_nsec - s.tv_nsec)) / (RUNS / 20);
        if (t < best) best = t;
    }
    return best;
}
int main(void) {
    uint8_t a[LEN], b[LEN];
    for (int i = 0; i < LEN; i++) a[i] = b[i] = (uint8_t)rand();
    printf("first difference at   early exit   constant time\n");
    int at[] = {0, 100, 300, 600, 1000, 1087};
    for (int i = 0; i < 6; i++) {
        b[at[i]] ^= 1;
        printf("%12d %15.1f ns %12.1f ns\n", at[i], ns(early_exit, a, b), ns(constant_time, a, b));
        b[at[i]] ^= 1;
    }
    return 0;
}
