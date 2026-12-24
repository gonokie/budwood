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

    /* The vDSO's times are between those of the calls before and after. */
    clock_gettime_fn *vdso = vdso_clock_gettime();
    CHECK(vdso);
    const int clocks[] = {1, 4, 6, 0, 5, 7, 2, 3}; /* the first three without a call */
    for (int i = 0; i < 8; i++) {
        for (int n = 0; n < (i < 3 ? 2000 : 10); n++) {
            i64 between[2] = {0};
            CHECK(syscall2(NR_clock_gettime, clocks[i], ts) == 0);
            CHECK(vdso(clocks[i], between) == 0);
            CHECK(syscall2(NR_clock_gettime, clocks[i], later) == 0);
            CHECK(between[1] >= 0 && between[1] < 1000000000);
            i64 before = ts[0] * 1000000000 + ts[1];
            i64 now = between[0] * 1000000000 + between[1];
            CHECK(before <= now && now <= later[0] * 1000000000 + later[1]);
        }
    }
    CHECK(vdso(100, ts) == -EINVAL);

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

/* Extended attributes on files in the directory argv[2]: a file, a
 * directory, the link `link` there to `file` (followed, and not by the
 * l- forms), open descriptors, and the errors Linux gives. */

#define NR_setxattr 5
#define NR_lsetxattr 6
#define NR_fsetxattr 7
#define NR_getxattr 8
#define NR_lgetxattr 9
#define NR_fgetxattr 10
#define NR_listxattr 11
#define NR_flistxattr 13
#define NR_removexattr 14
#define NR_fremovexattr 16
#define NR_mkdirat 34
#define XATTR_CREATE 1
#define XATTR_REPLACE 2
#define O_PATH 010000000
#define AT_REMOVEDIR 0x200
#define E2BIG 7
#define EBADF 9
#define EEXIST 17
#define EINVAL 22
#define ERANGE 34
#define ENODATA 61
#define EOPNOTSUPP 95

/* Whether the `len` bytes at `a` are `b`, NUL included. */
static int bytes_eq(const char *a, i64 len, const char *b) {
    if (len != (i64)str_len(b) + 1) return 0;
    for (i64 i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

/* Whether the NUL-separated `list` of `len` bytes holds `name`. */
static int listed(const char *list, i64 len, const char *name) {
    for (i64 at = 0; at < len; at += (i64)str_len(list + at) + 1)
        if (str_eq(list + at, name)) return 1;
    return 0;
}

static int test_xattrs(const char *dir) {
    char file[512], sub[512], link[512];
    join(file, dir, "file");
    join(sub, dir, "dir");
    join(link, dir, "link");
    int fd = (int)syscall4(NR_openat, AT_FDCWD, file, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_mkdirat, AT_FDCWD, sub, 0755) == 0);
    char buf[256] = {0};

    /* Set, replaced, read back: its length first, then too small a buffer. */
    CHECK(syscall4(NR_getxattr, file, "user.a", buf, sizeof buf) == -ENODATA);
    CHECK(syscall5(NR_setxattr, file, "user.a", "one", 3, XATTR_REPLACE) == -ENODATA);
    CHECK(syscall5(NR_setxattr, file, "user.a", "one", 3, XATTR_CREATE) == 0);
    CHECK(syscall5(NR_setxattr, file, "user.a", "two", 3, XATTR_CREATE) == -EEXIST);
    CHECK(syscall5(NR_setxattr, file, "user.a", "two", 4, XATTR_REPLACE) == 0);
    CHECK(syscall4(NR_getxattr, file, "user.a", 0, 0) == 4);
    CHECK(syscall4(NR_getxattr, file, "user.a", buf, 3) == -ERANGE);
    CHECK(syscall4(NR_getxattr, file, "user.a", buf, sizeof buf) == 4);
    CHECK(bytes_eq(buf, 4, "two"));

    /* Every file has an SELinux label, unlabeled until one is set. */
    i64 n = syscall4(NR_getxattr, sub, "security.selinux", buf, sizeof buf);
    CHECK(bytes_eq(buf, n, "u:object_r:unlabeled:s0"));
    CHECK(syscall5(NR_setxattr, sub, "security.selinux", "u:object_r:d:s0", 16, 0) == 0);
    n = syscall4(NR_getxattr, sub, "security.selinux", buf, sizeof buf);
    CHECK(bytes_eq(buf, n, "u:object_r:d:s0"));

    /* The list, sized first. */
    i64 size = syscall3(NR_listxattr, file, 0, 0);
    CHECK(size == 7 + 17);
    CHECK(syscall3(NR_listxattr, file, buf, 3) == -ERANGE);
    CHECK(syscall3(NR_listxattr, file, buf, sizeof buf) == size);
    CHECK(listed(buf, size, "user.a") && listed(buf, size, "security.selinux"));

    /* The link: followed, or itself with the l- forms. */
    CHECK(syscall4(NR_getxattr, link, "user.a", buf, sizeof buf) == 4);
    CHECK(syscall5(NR_lsetxattr, link, "security.selinux", "u:object_r:l:s0", 16, 0) == 0);
    n = syscall4(NR_lgetxattr, link, "security.selinux", buf, sizeof buf);
    CHECK(bytes_eq(buf, n, "u:object_r:l:s0"));
    n = syscall4(NR_getxattr, link, "security.selinux", buf, sizeof buf);
    CHECK(bytes_eq(buf, n, "u:object_r:unlabeled:s0"));

    /* An open file. */
    CHECK(syscall4(NR_fgetxattr, fd, "user.a", buf, sizeof buf) == 4);
    CHECK(syscall5(NR_fsetxattr, fd, "user.b", "x", 1, 0) == 0);
    size = syscall3(NR_flistxattr, fd, buf, sizeof buf);
    CHECK(listed(buf, size, "user.b"));
    CHECK(syscall2(NR_fremovexattr, fd, "user.b") == 0);
    CHECK(syscall2(NR_fremovexattr, fd, "user.b") == -ENODATA);
    int path_only = (int)syscall4(NR_openat, AT_FDCWD, file, O_PATH, 0);
    CHECK(path_only >= 0);
    CHECK(syscall4(NR_fgetxattr, path_only, "user.a", buf, sizeof buf) == -EBADF);
    int fds[2];
    CHECK(syscall2(NR_pipe2, fds, 0) == 0);
    CHECK(syscall4(NR_fgetxattr, fds[0], "user.a", buf, sizeof buf) == -EOPNOTSUPP);

    /* What Linux refuses. */
    CHECK(syscall5(NR_setxattr, file, "system.posix_acl_access", "", 0, 0) == -EOPNOTSUPP);
    CHECK(syscall5(NR_setxattr, file, "user.a", "", 0, 4) == -EINVAL);
    CHECK(syscall5(NR_setxattr, file, "user.a", buf, 65537, 0) == -E2BIG);
    CHECK(syscall4(NR_getxattr, file, "", buf, sizeof buf) == -ERANGE);
    CHECK(syscall4(NR_getxattr, "/proc/self/maps", "user.a", buf, sizeof buf) == -EOPNOTSUPP);

    /* Removed. */
    CHECK(syscall2(NR_removexattr, file, "user.a") == 0);
    CHECK(syscall2(NR_removexattr, file, "user.a") == -ENODATA);
    CHECK(syscall4(NR_getxattr, file, "user.a", buf, sizeof buf) == -ENODATA);

    for (int i = 0; i < 2; i++) CHECK(syscall1(NR_close, fds[i]) == 0);
    CHECK(syscall1(NR_close, path_only) == 0 && syscall1(NR_close, fd) == 0);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, link, 0) == 0);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, file, 0) == 0);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, sub, AT_REMOVEDIR) == 0);
    put("xattrs ok\n");
    return 0;
}

/* inotify on the directory argv[2]: names made, moved and removed there,
 * read as Linux packs them, and the watch removed. */

#define NR_inotify_init1 26
#define NR_inotify_add_watch 27
#define NR_inotify_rm_watch 28
#define NR_renameat 38
#define IN_NONBLOCK 04000
#define IN_MOVED_FROM 0x40
#define IN_MOVED_TO 0x80
#define IN_CREATE 0x100
#define IN_DELETE 0x200
#define IN_IGNORED 0x8000
#define IN_ISDIR 0x40000000
#define EAGAIN 11

struct inotify_event_k {
    i32 wd;
    u32 mask;
    u32 cookie;
    u32 len;
    char name[];
};

static int test_inotify(const char *dir) {
    char sub[512], moved[512];
    join(sub, dir, "sub");
    join(moved, dir, "moved");
    int fd = (int)syscall1(NR_inotify_init1, IN_NONBLOCK);
    CHECK(fd >= 0);
    i64 wd = syscall3(NR_inotify_add_watch, fd, dir, IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO);
    CHECK(wd == 1);
    CHECK(syscall3(NR_mkdirat, AT_FDCWD, sub, 0755) == 0);
    CHECK(syscall4(NR_renameat, AT_FDCWD, sub, AT_FDCWD, moved) == 0);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, moved, AT_REMOVEDIR) == 0);
    CHECK(syscall2(NR_inotify_rm_watch, fd, wd) == 0);

    _Alignas(8) char buf[512] = {0};
    i64 len = syscall3(NR_read, fd, buf, sizeof buf);
    /* Four events of a short name each, and the watch's end. */
    CHECK(len == 4 * 32 + 16);
    u32 want[] = {IN_CREATE | IN_ISDIR, IN_MOVED_FROM | IN_ISDIR, IN_MOVED_TO | IN_ISDIR,
                  IN_DELETE | IN_ISDIR, IN_IGNORED};
    const char *names[] = {"sub", "sub", "moved", "moved", ""};
    u32 cookie = 0;
    i64 at = 0;
    for (int i = 0; i < 5; i++) {
        struct inotify_event_k *event = (struct inotify_event_k *)(buf + at);
        CHECK(event->wd == wd && event->mask == want[i]);
        CHECK(str_eq(event->len ? event->name : "", names[i]));
        if (i == 1) cookie = event->cookie;
        if (i == 2) CHECK(cookie != 0 && event->cookie == cookie);
        at += 16 + event->len;
    }
    CHECK(at == len);
    CHECK(syscall3(NR_read, fd, buf, sizeof buf) == -EAGAIN);
    CHECK(syscall1(NR_close, fd) == 0);
    put("inotify ok\n");
    return 0;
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
    if (str_eq(argv[1], "xattrs") && argc == 3) return test_xattrs(argv[2]);
    if (str_eq(argv[1], "inotify") && argc == 3) return test_inotify(argv[2]);
    return 2;
}
