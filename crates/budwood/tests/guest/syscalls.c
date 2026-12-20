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

/* The storage calls a database makes, on files in the directory argv[2]:
 * a locked file written with gathered writes, grown, synced, mapped and
 * synced through the mapping, a hole punched, then copied to another file
 * and sent into a pipe. */

#define NR_flock 32
#define NR_unlinkat 35
#define NR_fallocate 47
#define NR_openat 56
#define NR_close 57
#define NR_pipe2 59
#define NR_lseek 62
#define NR_read 63
#define NR_pread64 67
#define NR_preadv 69
#define NR_pwritev 70
#define NR_sendfile 71
#define NR_fsync 82
#define NR_fdatasync 83
#define NR_msync 227
#define NR_copy_file_range 285
#define AT_FDCWD (-100)
#define O_RDWR 02
#define O_CREAT 0100
#define O_TRUNC 01000
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
#define FALLOC_FL_KEEP_SIZE 1
#define FALLOC_FL_PUNCH_HOLE 2
#define MAP_SHARED 0x01
#define MS_SYNC 4
#define SEEK_END 2

/* `dir`/`name`, in `out`. */
static const char *join(char *out, const char *dir, const char *name) {
    u64 n = 0;
    for (const char *c = dir; *c; c++) out[n++] = *c;
    out[n++] = '/';
    for (const char *c = name; *c; c++) out[n++] = *c;
    out[n] = 0;
    return out;
}

static int test_storage(const char *dir) {
    char db_path[512] = {0}, copy_path[512] = {0};
    join(db_path, dir, "db");
    join(copy_path, dir, "copy");
    int db = (int)syscall4(NR_openat, AT_FDCWD, db_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    int copy = (int)syscall4(NR_openat, AT_FDCWD, copy_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(db >= 0 && copy >= 0);
    CHECK(syscall2(NR_flock, db, LOCK_EX | LOCK_NB) == 0);

    struct iovec out[2] = {{"hello ", 6}, {"world", 5}};
    CHECK(syscall6(NR_pwritev, db, (i64)out, 2, 0, 0, 0) == 11);
    CHECK(syscall6(NR_fallocate, db, 0, 0, 4096, 0, 0) == 0);
    CHECK(syscall3(NR_lseek, db, 0, SEEK_END) == 4096);
    CHECK(syscall1(NR_fdatasync, db) == 0);
    CHECK(syscall1(NR_fsync, db) == 0);
    char word[5] = {0};
    struct iovec in = {word, 5};
    CHECK(syscall6(NR_preadv, db, (i64)&in, 1, 6, 0, 0) == 5);
    CHECK(word[0] == 'w' && word[4] == 'd');

    /* A write through a shared mapping reaches the file. */
    char *map = (char *)syscall6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, db, 0);
    CHECK((i64)map > 0);
    map[6] = 'W';
    CHECK(syscall3(NR_msync, map, 4096, MS_SYNC) == 0);
    CHECK(syscall2(NR_munmap, map, 4096) == 0);
    char c = 0;
    CHECK(syscall4(NR_pread64, db, &c, 1, 6) == 1 && c == 'W');

    /* A punched hole reads as zeros and keeps the size. */
    CHECK(syscall6(NR_fallocate, db, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 5, 0, 0) == 0);
    char head[6] = {1, 1, 1, 1, 1, 1};
    CHECK(syscall4(NR_pread64, db, head, 6, 0) == 6);
    for (int i = 0; i < 5; i++) CHECK(head[i] == 0);
    CHECK(head[5] == ' ');
    CHECK(syscall3(NR_lseek, db, 0, SEEK_END) == 4096);

    /* Copied whole to another file, then five bytes sent into a pipe. */
    CHECK(syscall3(NR_lseek, db, 0, 0) == 0);
    CHECK(syscall6(NR_copy_file_range, db, 0, copy, 0, 8192, 0) == 4096);
    int fds[2];
    CHECK(syscall2(NR_pipe2, fds, 0) == 0);
    i64 at = 6;
    CHECK(syscall4(NR_sendfile, fds[1], copy, &at, 5) == 5 && at == 11);
    char sent[5] = {0};
    CHECK(syscall3(NR_read, fds[0], sent, 5) == 5);
    CHECK(sent[0] == 'W' && sent[1] == 'o' && sent[4] == 'd');

    CHECK(syscall2(NR_flock, db, LOCK_UN) == 0);
    for (int fd = 0; fd < 2; fd++) CHECK(syscall1(NR_close, fds[fd]) == 0);
    CHECK(syscall1(NR_close, db) == 0 && syscall1(NR_close, copy) == 0);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, db_path, 0) == 0);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, copy_path, 0) == 0);
    put("storage ok\n");
    return 0;
}

#define NR_readlinkat 78
#define AT_FDCWD_NULL -100

/* Run with --stdio null: each stream reads in /proc/self/fd as /dev/null,
 * the writes go nowhere, and stdin is at its end. */
static int test_null_stdio(void) {
    char buf[64];
    CHECK(syscall3(NR_write, 1, "lost\n", 5) == 5);
    CHECK(syscall3(NR_write, 2, "lost\n", 5) == 5);
    const char *links[3] = {"/proc/self/fd/0", "/proc/self/fd/1", "/proc/self/fd/2"};
    for (int fd = 0; fd < 3; fd++) {
        i64 n = syscall4(NR_readlinkat, AT_FDCWD_NULL, links[fd], buf, sizeof buf - 1);
        CHECK(n == 9);
        buf[n] = 0;
        CHECK(str_eq(buf, "/dev/null"));
    }
    /* Only now read stdin: an inherited one could wait forever. */
    CHECK(syscall3(NR_read, 0, buf, sizeof buf) == 0);
    /* Reading or writing the wrong way, as Linux's /dev/null opens do. */
    CHECK(syscall3(NR_write, 0, "x", 1) == -EBADF);
    CHECK(syscall3(NR_read, 1, buf, 1) == -EBADF);
    return 3;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc >= 2);
    if (str_eq(argv[1], "info")) return test_info();
    if (str_eq(argv[1], "writev")) return test_writev();
    if (str_eq(argv[1], "big-write") && argc == 3) return test_big_write(argv[2]);
    if (str_eq(argv[1], "unknown")) return test_unknown();
    if (str_eq(argv[1], "null-stdio")) return test_null_stdio();
    if (str_eq(argv[1], "storage") && argc == 3) return test_storage(argv[2]);
    return 2;
}
