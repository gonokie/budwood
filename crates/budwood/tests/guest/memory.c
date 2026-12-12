/* brk, mmap, munmap and mprotect, as seen from the program. */
#include "rt.h"

static void test_brk(void) {
    u64 start = (u64)syscall1(NR_brk, 0);
    CHECK(start != 0 && start % PAGE == 0);
    CHECK((u64)syscall1(NR_brk, start + 3 * PAGE + 5) == start + 3 * PAGE + 5);
    volatile u8 *p = (volatile u8 *)start;
    p[0] = 1;
    p[3 * PAGE + 4] = 2; /* the last byte asked for */
    CHECK(p[0] == 1 && p[3 * PAGE + 4] == 2);
    /* Shrinking releases memory; growing again gives zeroed memory. */
    CHECK((u64)syscall1(NR_brk, start) == start);
    CHECK((u64)syscall1(NR_brk, start + PAGE) == start + PAGE);
    CHECK(p[0] == 0);
    /* Failure returns the current break, not an error. */
    CHECK((u64)syscall1(NR_brk, 1UL << 47) == start + PAGE);
    CHECK((u64)syscall1(NR_brk, start - PAGE) == start + PAGE);
}

static void test_mmap(void) {
    /* Large and sparse: only touched pages cost memory. */
    const u64 big = 256UL << 20;
    i64 a = sys_mmap(0, big, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(a > 0 && a % PAGE == 0);
    for (u64 off = 0; off < big; off += 16UL << 20) {
        CHECK(*(volatile u64 *)(a + off) == 0);
        *(volatile u64 *)(a + off) = off;
    }
    for (u64 off = 0; off < big; off += 16UL << 20) CHECK(*(volatile u64 *)(a + off) == off);
    CHECK(syscall2(NR_munmap, a, big) == 0);

    /* Punching a hole leaves the neighbours intact. */
    i64 b = sys_mmap(0, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(b > 0);
    for (int i = 0; i < 3; i++) *(volatile int *)(b + i * PAGE) = i + 1;
    CHECK(syscall2(NR_munmap, b + PAGE, PAGE) == 0);
    CHECK(*(volatile int *)b == 1 && *(volatile int *)(b + 2 * PAGE) == 3);
    /* Mapping into the hole with MAP_FIXED gives a zeroed page. */
    CHECK(sys_mmap(b + PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) == b + (i64)PAGE);
    CHECK(*(volatile int *)(b + PAGE) == 0);
    /* MAP_FIXED over a live mapping replaces its contents. */
    CHECK(sys_mmap(b, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) == b);
    CHECK(*(volatile int *)b == 0);
    CHECK(sys_mmap(b, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE) == -EEXIST);
    CHECK(syscall2(NR_munmap, b, 3 * PAGE) == 0);
    CHECK(syscall2(NR_munmap, b, 3 * PAGE) == 0); /* unmapping nothing is fine */

    CHECK(sys_mmap(0, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS) == -EINVAL);
    CHECK(sys_mmap(0, 1UL << 50, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS) == -ENOMEM);
    CHECK(syscall2(NR_munmap, b + 1, PAGE) == -EINVAL);
}

static void test_mprotect(void) {
    i64 a = sys_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(a > 0);
    *(volatile int *)a = 7;
    /* Data survives PROT_NONE and back. */
    CHECK(syscall3(NR_mprotect, a, 2 * PAGE, PROT_NONE) == 0);
    CHECK(syscall3(NR_mprotect, a, 2 * PAGE, PROT_READ | PROT_WRITE) == 0);
    CHECK(*(volatile int *)a == 7);
    CHECK(syscall3(NR_mprotect, a, 2 * PAGE, PROT_READ) == 0);
    CHECK(*(volatile int *)a == 7);
    /* Partially unmapped ranges are rejected. */
    CHECK(syscall2(NR_munmap, a + PAGE, PAGE) == 0);
    CHECK(syscall3(NR_mprotect, a, 2 * PAGE, PROT_READ) == -ENOMEM);
    CHECK(syscall3(NR_mprotect, a, PAGE, 0x40) == -EINVAL);
}

/* Code written at runtime and made executable runs (as in a JIT). */
static void test_jit(void) {
    i64 code = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(code > 0);
    volatile u32 *insn = (volatile u32 *)code;
    insn[0] = 0xd2800540; /* mov x0, #42 */
    insn[1] = 0xd65f03c0; /* ret */
    CHECK(syscall3(NR_mprotect, code, PAGE, PROT_READ | PROT_EXEC) == 0);
    CHECK(((u64(*)(void))code)() == 42);
    /* Rewrite it: the stale instruction must not run. */
    CHECK(syscall3(NR_mprotect, code, PAGE, PROT_READ | PROT_WRITE) == 0);
    insn[0] = 0xd2800e60; /* mov x0, #115 */
    CHECK(syscall3(NR_mprotect, code, PAGE, PROT_READ | PROT_EXEC) == 0);
    CHECK(((u64(*)(void))code)() == 115);
}

/* The stack is demand paged across most of its 8 MiB. */
static __attribute__((noinline)) u64 deep(int depth) {
    volatile u8 frame[4096];
    frame[0] = (u8)depth;
    frame[4095] = (u8)depth;
    if (depth == 0) return frame[0];
    return deep(depth - 1) + frame[4095];
}

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    test_brk();
    test_mmap();
    test_mprotect();
    test_jit();
    u64 expected = 0;
    for (int d = 1; d <= 1500; d++) expected += (u8)d;
    CHECK(deep(1500) == expected); /* touches ~6 MiB of stack */
    put("memory ok\n");
    return 0;
}
