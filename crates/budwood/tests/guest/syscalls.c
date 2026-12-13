/* Behaviour of the non-memory system calls, selected by argv[1]. */
#include "rt.h"

struct iovec {
    const void *base;
    u64 len;
};

static int test_info(void) {
    char uts[6 * 65];
    CHECK(syscall1(NR_uname, uts) == 0);
    CHECK(str_eq(uts, "Linux"));
    CHECK(str_eq(uts + 4 * 65, "aarch64"));
    CHECK(syscall1(NR_uname, 8) == -EFAULT);

    i64 ts[2] = {0}, later[2] = {0};
    CHECK(syscall2(NR_clock_gettime, 0, ts) == 0);
    CHECK(ts[0] > 1700000000 && ts[1] >= 0 && ts[1] < 1000000000);
    CHECK(syscall2(NR_clock_gettime, 1, ts) == 0);
    CHECK(syscall2(NR_clock_gettime, 1, later) == 0);
    CHECK(later[0] > ts[0] || (later[0] == ts[0] && later[1] >= ts[1]));
    CHECK(syscall2(NR_clock_gettime, 100, ts) == -EINVAL);

    u8 random[64] = {0};
    CHECK(syscall3(NR_getrandom, random, sizeof random, 0) == sizeof random);
    u8 any = 0;
    for (u64 i = 0; i < sizeof random; i++) any |= random[i];
    CHECK(any);

    i64 pid = syscall0(NR_getpid);
    CHECK(pid > 0);
    CHECK(syscall0(NR_gettid) == pid);
    CHECK(syscall0(NR_getppid) > 0);

    /* The generic timer is readable at EL0, as on Linux. */
    u64 freq, t0, t1;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t0));
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t1));
    CHECK(freq > 0 && t1 >= t0);
    put("info ok\n");
    return 0;
}

static int test_writev(void) {
    struct iovec iov[3] = {{"one ", 4}, {"", 0}, {"two\n", 4}};
    CHECK(syscall3(NR_writev, 1, iov, 3) == 8);
    /* A bad vector after a good one gives a short write. */
    struct iovec partial[2] = {{"three\n", 6}, {(void *)8, 4}};
    CHECK(syscall3(NR_writev, 1, partial, 2) == 6);
    struct iovec bad[1] = {{(void *)8, 4}};
    CHECK(syscall3(NR_writev, 1, bad, 1) == -EFAULT);
    CHECK(syscall3(NR_writev, 1, 8, 1) == -EFAULT);
    CHECK(syscall3(NR_writev, 1, iov, 1025) == -EINVAL);
    CHECK(syscall3(NR_write, 1, 8, 1) == -EFAULT);
    CHECK(syscall3(NR_write, 7, "x", 1) == -9 /* EBADF */);
    return 0;
}

/* Writes argv[2] bytes of a pattern in one call (to check chunking). */
static int test_big_write(const char *count) {
    u64 n = (u64)parse_dec(count);
    i64 buf = sys_mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(buf > 0);
    for (u64 i = 0; i < n; i++) ((u8 *)buf)[i] = (u8)('a' + i % 26);
    CHECK(syscall3(NR_write, 1, buf, n) == (i64)n);
    return 0;
}

/* An unknown system call: fatal in strict mode, ENOSYS in permissive mode. */
static int test_unknown(void) {
    CHECK(syscall0(1000) == -ENOSYS);
    CHECK(syscall0(1000) == -ENOSYS);
    put("unknown returned ENOSYS\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc >= 2);
    if (str_eq(argv[1], "info")) return test_info();
    if (str_eq(argv[1], "writev")) return test_writev();
    if (str_eq(argv[1], "big-write") && argc == 3) return test_big_write(argv[2]);
    if (str_eq(argv[1], "unknown")) return test_unknown();
    return 2;
}
