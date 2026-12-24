/*
 * Minimal freestanding runtime for budwood's guest test programs, in the spirit
 * of Linux's tools/include/nolibc: raw system calls, a _start that finds argc,
 * argv, envp and auxv, and a few output helpers. Each program is one
 * translation unit that includes this header and defines main().
 */
#pragma once

typedef unsigned long u64;
typedef long i64;
typedef int i32;
typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned long size_t;

#define NR_writev 66
#define NR_write 64
#define NR_exit_group 94
#define NR_clock_gettime 113
#define NR_uname 160
#define NR_getpid 172
#define NR_getppid 173
#define NR_gettid 178
#define NR_brk 214
#define NR_munmap 215
#define NR_mmap 222
#define NR_mprotect 226
#define NR_getrandom 278

#define PROT_NONE 0x0
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000

#define AT_PHDR 3
#define AT_PHNUM 5
#define AT_PAGESZ 6
#define AT_ENTRY 9
#define AT_HWCAP 16
#define AT_RANDOM 25
#define AT_EXECFN 31

#define EPERM 1
#define EBADF 9
#define ENOMEM 12
#define EFAULT 14
#define EEXIST 17
#define EINVAL 22
#define ENOSYS 38

#define PAGE 4096UL

static inline i64 syscall6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

#define syscall0(n) syscall6((n), 0, 0, 0, 0, 0, 0)
#define syscall1(n, a) syscall6((n), (i64)(a), 0, 0, 0, 0, 0)
#define syscall2(n, a, b) syscall6((n), (i64)(a), (i64)(b), 0, 0, 0, 0)
#define syscall3(n, a, b, c) syscall6((n), (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define syscall4(n, a, b, c, d) syscall6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)
#define syscall5(n, a, b, c, d, e) \
    syscall6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), 0)

/* Compilers may emit calls to these even in freestanding code. */
void *memset(void *dst, int c, size_t n) {
    volatile u8 *d = dst;
    while (n--) *d++ = (u8)c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    volatile u8 *d = dst;
    const u8 *s = src;
    while (n--) *d++ = *s++;
    return dst;
}

static inline size_t str_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static inline int str_eq(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

static inline int starts_with(const char *s, const char *prefix) {
    while (*prefix)
        if (*s++ != *prefix++) return 0;
    return 1;
}

static inline void put_fd(int fd, const char *s) { syscall3(NR_write, fd, s, str_len(s)); }
static inline void put(const char *s) { put_fd(1, s); }

static inline void put_dec_fd(int fd, i64 v) {
    char buf[24];
    int i = sizeof buf;
    int negative = v < 0;
    u64 u = negative ? -(u64)v : (u64)v;
    buf[--i] = 0;
    do buf[--i] = (char)('0' + u % 10); while (u /= 10);
    if (negative) buf[--i] = '-';
    put_fd(fd, &buf[i]);
}

static inline void put_dec(i64 v) { put_dec_fd(1, v); }

static inline i64 parse_dec(const char *s) {
    i64 v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static inline __attribute__((noreturn)) void exit_group(int code) {
    syscall1(NR_exit_group, code);
    __builtin_unreachable();
}

static inline __attribute__((noreturn)) void check_failed(const char *file, int line, const char *what) {
    put_fd(2, file);
    put_fd(2, ":");
    put_dec_fd(2, line);
    put_fd(2, ": CHECK failed: ");
    put_fd(2, what);
    put_fd(2, "\n");
    exit_group(99);
}

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) check_failed(__FILE__, __LINE__, #cond);        \
    } while (0)

static inline i64 sys_mmap(u64 addr, u64 len, int prot, int flags) {
    return syscall6(NR_mmap, (i64)addr, (i64)len, prot, flags, -1, 0);
}

static u64 *auxv_start;

static inline u64 getauxval(u64 type) {
    for (u64 *a = auxv_start; a[0]; a += 2)
        if (a[0] == type) return a[1];
    return 0;
}

typedef int clock_gettime_fn(int clock, i64 *time);

/* The vDSO's clock_gettime, found by its only symbol, or 0. */
static inline clock_gettime_fn *vdso_clock_gettime(void) {
    const u8 *elf = (const u8 *)getauxval(33);
    if (!elf) return 0;
    const u8 *section = elf + *(const u64 *)(elf + 40);
    while (*(const u32 *)(section + 4) != 11) section += 64;
    const u8 *symbol = elf + *(const u64 *)(section + 24) + 24;
    return (clock_gettime_fn *)(elf + *(const u64 *)(symbol + 8));
}

int main(int argc, char **argv, char **envp);

__attribute__((used, noreturn)) void start_c(u64 *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    char **e = envp;
    while (*e) e++;
    auxv_start = (u64 *)(e + 1);
    exit_group(main(argc, argv, envp));
}

__attribute__((naked, noreturn)) void _start(void) {
    __asm__ volatile("mov x0, sp\n"
                     "bl start_c\n");
}
