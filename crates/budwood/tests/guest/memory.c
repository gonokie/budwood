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

/* Shared mappings: ART's JIT writes code through one view of a memfd and
 * runs it through another; pages past the end of the file raise SIGBUS. */
#define NR_fcntl 25
#define NR_ftruncate 46
#define NR_pread64 67
#define NR_pwrite64 68
#define NR_rt_sigaction 134
#define NR_mremap 216
#define NR_memfd_create 279
#define MAP_SHARED 0x01
#define MREMAP_MAYMOVE 1
#define MFD_CLOEXEC 1
#define MFD_ALLOW_SEALING 2
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_SHRINK 2
#define F_SEAL_GROW 4
#define F_SEAL_FUTURE_WRITE 0x10
#define SIGBUS 7
#define SA_SIGINFO 4

static volatile u64 bus_address;

/* Records the address and steps over the one load that faulted. */
static void on_sigbus(int sig, void *info, void *uc) {
    CHECK(sig == SIGBUS);
    bus_address = *(u64 *)((u8 *)info + 16);
    *(u64 *)((u8 *)uc + 176 + 264) += 4;
}

static u8 load_byte(u64 addr) {
    u64 value = 0xff;
    __asm__ volatile("ldrb %w0, [%1]" : "+r"(value) : "r"(addr) : "memory");
    return (u8)value;
}

/* Makes code written at `written` run at `runs`, another view of it. */
static void sync_code(u64 written, u64 runs) {
    __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %1\n dsb ish\n isb"
                     :
                     : "r"(written), "r"(runs)
                     : "memory");
}

static void test_shared(void) {
    struct { void (*h)(int, void *, void *); u64 flags; void *restorer; u64 mask; } act = {
        on_sigbus, SA_SIGINFO, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGBUS, (i64)&act, 0, 8) == 0);

    i64 fd = syscall2(NR_memfd_create, "jit-cache", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(fd >= 0);
    const u64 size = 64 * 1024;
    CHECK(syscall2(NR_ftruncate, fd, size) == 0);
    i64 rw = syscall6(NR_mmap, 0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    i64 rx = syscall6(NR_mmap, 0, size, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    CHECK(rw > 0 && rx > 0 && rw != rx);
    CHECK(syscall3(NR_mprotect, rx, size, PROT_READ | PROT_WRITE) == 0); /* fd is writable */
    CHECK(syscall3(NR_mprotect, rx, size, PROT_READ | PROT_EXEC) == 0);

    /* Code written in one view runs in the other, in each host page. */
    for (u64 off = 0; off < size; off += 16 * 1024) {
        volatile u32 *insn = (volatile u32 *)(rw + off);
        insn[0] = 0xd2800000 | (u32)(42 + (off >> 14)) << 5; /* mov x0, #(42 + n) */
        insn[1] = 0xd65f03c0;                                  /* ret */
        sync_code(rw + off, rx + off);
        CHECK(((u64(*)(void))(rx + off))() == 42 + (off >> 14));
    }
    /* Rewritten, the new code runs. */
    ((volatile u32 *)rw)[0] = 0xd2800e60; /* mov x0, #115 */
    sync_code(rw, rx);
    CHECK(((u64(*)(void))rx)() == 115);

    /* The file's own calls see the same bytes. */
    u32 word = 0;
    CHECK(syscall4(NR_pread64, fd, &word, 4, 0) == 4 && word == 0xd2800e60);
    u32 data = 0x12345678;
    CHECK(syscall4(NR_pwrite64, fd, &data, 4, 100) == 4);
    CHECK(*(volatile u32 *)(rx + 100) == 0x12345678);

    /* Sealed against future writes, as ART seals it: the old view still
     * writes; new writable views cannot be made. */
    CHECK(syscall3(NR_fcntl, fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE) == 0);
    CHECK(syscall3(NR_fcntl, fd, F_GET_SEALS, 0) == (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE));
    *(volatile u32 *)(rw + 200) = 7;
    CHECK(*(volatile u32 *)(rx + 200) == 7);
    CHECK(syscall6(NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == -EPERM);
    CHECK(syscall2(NR_ftruncate, fd, PAGE) == -EPERM);

    /* Past the end of a file: SIGBUS, and back once it grows. */
    i64 small = syscall2(NR_memfd_create, "small", 0);
    CHECK(syscall2(NR_ftruncate, small, PAGE) == 0);
    i64 m = syscall6(NR_mmap, 0, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, small, 0);
    CHECK(m > 0);
    *(volatile u8 *)m = 1;
    CHECK(load_byte(m + PAGE) == 0xff && bus_address == (u64)m + PAGE);
    CHECK(syscall2(NR_ftruncate, small, 3 * PAGE) == 0);
    *(volatile u8 *)(m + 2 * PAGE) = 9;
    bus_address = 0;
    CHECK(syscall2(NR_ftruncate, small, PAGE) == 0);
    CHECK(load_byte(m + 2 * PAGE) == 0xff && bus_address == (u64)m + 2 * PAGE);
    CHECK(load_byte(m) == 1);

    /* Shared anonymous memory, seen twice through mremap. */
    i64 anon = sys_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    CHECK(anon > 0);
    i64 twin = syscall6(NR_mremap, anon, 0, 2 * PAGE, MREMAP_MAYMOVE, 0, 0);
    CHECK(twin > 0 && twin != anon);
    *(volatile u64 *)(anon + PAGE) = 0xabcdef;
    CHECK(*(volatile u64 *)(twin + PAGE) == 0xabcdef);

    /* Unmapped and mapped again many times, windows are reused. */
    for (int i = 0; i < 2000; i++) {
        i64 v = syscall6(NR_mmap, 0, size, PROT_READ, MAP_SHARED, fd, 0);
        CHECK(v > 0 && *(volatile u32 *)(v + 100) == 0x12345678);
        CHECK(syscall2(NR_munmap, v, size) == 0);
    }
}

/* The stack is demand paged across most of its 8 MiB. */
static __attribute__((noinline)) u64 deep(int depth) {
    volatile u8 frame[4096];
    frame[0] = (u8)depth;
    frame[4095] = (u8)depth;
    if (depth == 0) return frame[0];
    return deep(depth - 1) + frame[4095];
}

/* Memory unmapped goes back to the host and comes back zeroed, round after
 * round, with every page keeping what the program wrote. */
static void test_reclaim(void) {
    const u64 size = 16UL << 20;
    for (u64 round = 1; round <= 4; round++) {
        i64 a = sys_mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        CHECK(a > 0);
        for (u64 off = 0; off < size; off += PAGE) {
            CHECK(*(volatile u64 *)(a + off) == 0);
            CHECK(*(volatile u64 *)(a + off + PAGE - 8) == 0);
            *(volatile u64 *)(a + off) = round << 32 | off;
            *(volatile u64 *)(a + off + PAGE - 8) = ~(round << 32 | off);
        }
        for (u64 off = 0; off < size; off += PAGE) {
            CHECK(*(volatile u64 *)(a + off) == (round << 32 | off));
            CHECK(*(volatile u64 *)(a + off + PAGE - 8) == ~(round << 32 | off));
        }
        CHECK(syscall2(NR_munmap, a, size) == 0);
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    test_brk();
    test_mmap();
    test_mprotect();
    test_jit();
    test_shared();
    test_reclaim();
    u64 expected = 0;
    for (int d = 1; d <= 1500; d++) expected += (u8)d;
    CHECK(deep(1500) == expected); /* touches ~6 MiB of stack */
    put("memory ok\n");
    return 0;
}
