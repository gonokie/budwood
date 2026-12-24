/*
 * Measures, from inside the guest, the round-trip cost of one system call
 * (getppid), one read of the clock in the vDSO and one demand-paging fault,
 * using the virtual counter.
 * Usage: bench <iterations>. Prints "syscall_ns=<n>", "clock_ns=<n>" and
 * "fault_ns=<n>".
 */
#include "rt.h"

static u64 counter(void) {
    u64 v;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(v)::"memory");
    return v;
}

static u64 frequency(void) {
    u64 v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

static void report(const char *name, u64 ticks, u64 count) {
    /* Hundredths of a nanosecond, without floating point. */
    u64 centi_ns = ticks * 100000000000UL / frequency() / count;
    put(name);
    put("=");
    put_dec((i64)(centi_ns / 100));
    put(".");
    put_dec((i64)(centi_ns % 100 / 10));
    put_dec((i64)(centi_ns % 10));
    put("\n");
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    u64 n = (u64)parse_dec(argv[1]);
    CHECK(n > 0);

    for (int i = 0; i < 1000; i++) syscall0(NR_getppid); /* warm up */
    u64 t0 = counter();
    for (u64 i = 0; i < n; i++) syscall0(NR_getppid);
    report("syscall_ns", counter() - t0, n);

    clock_gettime_fn *clock = vdso_clock_gettime();
    i64 time[2];
    CHECK(clock && clock(1, time) == 0);
    t0 = counter();
    for (u64 i = 0; i < n; i++) clock(1, time);
    report("clock_ns", counter() - t0, n);

    i64 area = sys_mmap(0, n * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(area > 0);
    t0 = counter();
    for (u64 i = 0; i < n; i++) *(volatile u8 *)(area + i * PAGE) = 1;
    report("fault_ns", counter() - t0, n);
    return 0;
}
