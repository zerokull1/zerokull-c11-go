// ZEROMANI (zerokull1) | 0x5A45524F4D414E49ULL
// Cross-Architecture C11 Phase-Locked Loop (p = n * p_1 = measurement)
#ifndef ZEROKULL_QUANTUM_PLL_H
#define ZEROKULL_QUANTUM_PLL_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint64_t p1;
    uint64_t n_target;
    uint8_t  phase_locked;
    uint8_t  _pad[7];
} zk_quantum_pll_t;

static inline uint64_t zk_read_quantum_cycles(void) {
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t lo, hi;
    __asm__ __volatile__("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#elif defined(__aarch64__)
    uint64_t cnt;
    __asm__ __volatile__("isb; mrs %0, cntvct_el0; isb" : "=r"(cnt) :: "memory");
    return cnt;
#else
    return 0;
#endif
}

static inline uint64_t zk_sync_quantum_edge(void) {
    uint64_t start = zk_read_quantum_cycles();
    for (;;) {
        uint64_t now = zk_read_quantum_cycles();
        if (now != start) return now;
    }
}

static inline void zk_prefetch_l1_line(const void *ptr) {
    if (!ptr) return;
#if defined(__x86_64__) || defined(_M_X64)
    __asm__ __volatile__("prefetcht0 (%0)" :: "r"(ptr) : "memory");
#elif defined(__aarch64__)
    __asm__ __volatile__("prfm pldl1keep, [%0]" :: "r"(ptr) : "memory");
#else
    (void)ptr;
#endif
}

static inline void zk_quantum_pll_init(zk_quantum_pll_t *pll, uint64_t p1_cyc, uint64_t limit_cyc) {
    if (!pll) return;
    uint64_t step = (p1_cyc == 0) ? 1ULL : p1_cyc;
    pll->p1 = step;
    pll->n_target = (limit_cyc / step) + 4ULL;
    pll->phase_locked = 1U;
}

static inline uint64_t zk_quantum_pll_prepare(zk_quantum_pll_t *pll, const void *cur_ptr, const void *next_ptr) {
    if (!pll) return zk_sync_quantum_edge();
    if (pll->phase_locked == 0U) {
        zk_prefetch_l1_line(cur_ptr);
        zk_prefetch_l1_line(next_ptr);
        if (cur_ptr) {
            volatile uint8_t sink = *(const volatile uint8_t *)cur_ptr;
            (void)sink;
        }
        pll->phase_locked = 1U;
    } else {
        zk_prefetch_l1_line(next_ptr);
    }
    return zk_sync_quantum_edge();
}

static inline uint64_t zk_quantum_pll_commit(zk_quantum_pll_t *pll, uint64_t delta_cyc) {
    if (!pll) return 1ULL;
    if (delta_cyc > pll->n_target * pll->p1) {
        pll->phase_locked = 0U;
        return 0ULL;
    }
    return 1ULL;
}

#endif // ZEROKULL_QUANTUM_PLL_H
