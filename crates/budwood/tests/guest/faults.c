/*
 * Each argument value triggers one fatal fault; the test expects the matching
 * signal. Reaching the end is a failure.
 */
#include "rt.h"

static const char rodata[] = "read only";

static __attribute__((noinline)) int recurse(int n) {
    volatile u8 frame[65536];
    frame[0] = (u8)n;
    if (n < 0) return 0; /* never: keeps the recursion well-formed */
    return recurse(n + 1) + frame[0];
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    const char *what = argv[1];
    if (str_eq(what, "null-read")) {
        (void)*(volatile int *)0;
    } else if (str_eq(what, "null-write")) {
        *(volatile int *)8 = 1;
    } else if (str_eq(what, "rodata-write")) {
        *(volatile char *)rodata = 'R';
    } else if (str_eq(what, "unmapped")) {
        i64 a = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        *(volatile int *)a = 1;
        CHECK(syscall2(NR_munmap, a, PAGE) == 0);
        (void)*(volatile int *)a;
    } else if (str_eq(what, "prot-none")) {
        i64 a = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        *(volatile int *)a = 1;
        CHECK(syscall3(NR_mprotect, a, PAGE, PROT_NONE) == 0);
        (void)*(volatile int *)a;
    } else if (str_eq(what, "exec-data")) {
        i64 a = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        *(volatile u32 *)a = 0xd65f03c0; /* ret */
        ((void (*)(void))a)();
    } else if (str_eq(what, "kernel-read")) {
        /* The shim is mapped, but not for EL0. */
        (void)*(volatile int *)((1UL << 36) - 0x8000);
    } else if (str_eq(what, "high-address")) {
        (void)*(volatile int *)0xffff000000000000UL;
    } else if (str_eq(what, "stack-overflow")) {
        recurse(0);
    } else if (str_eq(what, "udf")) {
        __asm__ volatile("udf #0");
    } else if (str_eq(what, "brk")) {
        __asm__ volatile("brk #0x3e8");
    } else if (str_eq(what, "privileged")) {
        u64 v;
        __asm__ volatile("mrs %0, sctlr_el1" : "=r"(v));
    } else if (str_eq(what, "sp-misaligned")) {
        __asm__ volatile("mov x9, sp\n"
                         "sub x9, x9, #4\n"
                         "mov sp, x9\n"
                         "ldr x9, [sp]\n" ::: "x9", "memory");
    } else {
        put_fd(2, "unknown fault\n");
        return 2;
    }
    put_fd(2, "fault did not happen\n");
    return 1;
}
