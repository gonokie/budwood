/*
 * Every register except x0 must survive a system call, and every register
 * must survive a page fault, exactly as on Linux. This includes the three
 * that native macOS processes cannot keep: TPIDR_EL0 (Bionic's thread
 * pointer), x18 (Bionic's shadow call stack) and the full SIMD file.
 */
#include "rt.h"

/* Words 0-15: x1-x7, x9-x17; 16: x18; 17: padding so q0 is 16-byte aligned;
   18-81: q0-q31. */
enum { PADDING = 17, WORDS = 18 + 2 * 32 };

/*
 * Loads x1-x7, x9-x18 and q0-q31 from `in`, then either makes system call
 * `nr` with x0 = `arg` or, if `nr` is 0, stores to address `arg`, then saves
 * the same registers to `out`, in the layout described above.
 */
static void round_trip(u64 nr, u64 arg, const u64 *in, u64 *out) {
    register u64 pin __asm__("x19") = (u64)in;
    register u64 pout __asm__("x20") = (u64)out;
    register u64 pnr __asm__("x21") = nr;
    register u64 parg __asm__("x22") = arg;
    /* x18 is not in the clobber list: -ffixed-x18 keeps the compiler off it. */
#define VLOAD(op, base)                                                                                   \
    op " q0, q1, [" base ", #144]\n" op " q2, q3, [" base ", #176]\n" op " q4, q5, [" base ", #208]\n"     \
    op " q6, q7, [" base ", #240]\n" op " q8, q9, [" base ", #272]\n" op " q10, q11, [" base ", #304]\n"  \
    op " q12, q13, [" base ", #336]\n" op " q14, q15, [" base ", #368]\n" op " q16, q17, [" base ", #400]\n" \
    op " q18, q19, [" base ", #432]\n" op " q20, q21, [" base ", #464]\n" op " q22, q23, [" base ", #496]\n" \
    op " q24, q25, [" base ", #528]\n" op " q26, q27, [" base ", #560]\n" op " q28, q29, [" base ", #592]\n" \
    op " q30, q31, [" base ", #624]\n"
#define GLOAD(op, base)                                                                                   \
    op " x1, x2, [" base ", #0]\n" op " x3, x4, [" base ", #16]\n" op " x5, x6, [" base ", #32]\n"         \
    op " x7, x9, [" base ", #48]\n" op " x10, x11, [" base ", #64]\n" op " x12, x13, [" base ", #80]\n"   \
    op " x14, x15, [" base ", #96]\n" op " x16, x17, [" base ", #112]\n"
    __asm__ volatile(GLOAD("ldp", "x19") "ldr x18, [x19, #128]\n" VLOAD("ldp", "x19")
                     "cbz x21, 1f\n"
                     "mov x8, x21\n"
                     "mov x0, x22\n"
                     "svc #0\n"
                     "b 2f\n"
                     "1: str xzr, [x22]\n"
                     "2:\n" GLOAD("stp", "x20") "str x18, [x20, #128]\n" VLOAD("stp", "x20")
                     :
                     : "r"(pin), "r"(pout), "r"(pnr), "r"(parg)
                     : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
                       "x14", "x15", "x16", "x17", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8",
                       "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21",
                       "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "memory", "cc");
}

static void set_tpidr(u64 v) { __asm__ volatile("msr tpidr_el0, %0" ::"r"(v)); }
static u64 get_tpidr(void) {
    u64 v;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
    return v;
}

static void check_round_trip(u64 nr, u64 arg, u64 seed) {
    u64 in[WORDS], out[WORDS];
    for (int i = 0; i < WORDS; i++) in[i] = seed * 0x9e3779b97f4a7c15UL + (u64)i * 0x0101010101010101UL;
    for (int i = 0; i < WORDS; i++) out[i] = 0;
    set_tpidr(seed ^ 0x7b7b7b7b);
    round_trip(nr, arg, in, out);
    for (int i = 0; i < WORDS; i++) CHECK(i == PADDING || out[i] == in[i]);
    CHECK(get_tpidr() == (seed ^ 0x7b7b7b7b));
}

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    check_round_trip(NR_getpid, 0, 1);
    check_round_trip(NR_write, 99, 2); /* an error return (EBADF) too */

    /* Demand-paging faults: one fresh page per check. */
    i64 area = sys_mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(area > 0);
    for (u64 i = 0; i < 4; i++) check_round_trip(0, (u64)area + i * PAGE, 3 + i);

    /* A fault that needs a TLB flush: write to a page made writable again. */
    CHECK(syscall3(NR_mprotect, area, PAGE, PROT_READ) == 0);
    CHECK(syscall3(NR_mprotect, area, PAGE, PROT_READ | PROT_WRITE) == 0);
    check_round_trip(0, (u64)area, 9);
    put("preserve ok\n");
    return 0;
}
