/*
 * /dev/binder the way libbinder and servicemanager start with it: the
 * version, the receive buffer, the context manager, and the looper.
 */
#include "rt.h"

#define NR_ioctl 29
#define NR_openat 56
#define NR_close 57
#define NR_ppoll 73
#define NR_nanosleep 101
#define NR_kill 129
#define NR_rt_sigaction 134
#define NR_clone 220
#define NR_wait4 260

#define AT_FDCWD (-100)
#define O_RDWR 02
#define O_NONBLOCK 04000
#define O_CLOEXEC 02000000
#define MAP_NORESERVE 0x4000
#define SIGUSR1 10
#define SIGCHLD 17
#define SA_SIGINFO 4
#define EINTR 4
#define EAGAIN 11
#define EACCES 13
#define EBUSY 16

#define BINDER_WRITE_READ 0xc0306201UL
#define BINDER_SET_MAX_THREADS 0x40046205UL
#define BINDER_SET_CONTEXT_MGR 0x40046207UL
#define BINDER_VERSION 0xc0046209UL
#define BINDER_SET_CONTEXT_MGR_EXT 0x4018620dUL
#define BC_ENTER_LOOPER 0x630cU
#define BR_NOOP 0x720cU

/* libbinder's ProcessState maps 1 MiB less two pages. */
#define BINDER_VM_SIZE ((1UL << 20) - 2 * PAGE)

struct binder_write_read {
    u64 write_size, write_consumed, write_buffer;
    u64 read_size, read_consumed, read_buffer;
};

struct kernel_sigaction {
    void (*handler)(int, void *, void *);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

static i64 open_binder(int flags) {
    return syscall4(NR_openat, AT_FDCWD, "/dev/binder", O_RDWR | O_CLOEXEC | flags, 0);
}

static i64 ioctl(i64 fd, u64 request, void *arg) { return syscall3(NR_ioctl, fd, request, arg); }

static i64 map_buffer(i64 fd, int prot) {
    return syscall6(NR_mmap, 0, BINDER_VM_SIZE, prot, MAP_PRIVATE | MAP_NORESERVE, fd, 0);
}

static i64 do_fork(void) { return syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0); }

static int wait_child(i64 pid) {
    int status = -1;
    CHECK(syscall4(NR_wait4, pid, &status, 0, 0) == pid);
    return status;
}

/* Enters the looper and reads: `BR_NOOP` comes first either way. */
static i64 enter_and_read(i64 fd, struct binder_write_read *bwr, u32 *read) {
    static u32 command = BC_ENTER_LOOPER;
    *bwr = (struct binder_write_read){4, 0, (u64)&command, 64, 0, (u64)read};
    read[0] = 0;
    return ioctl(fd, BINDER_WRITE_READ, bwr);
}

static int test_device(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    i32 version = 0;
    CHECK(ioctl(fd, BINDER_VERSION, &version) == 0 && version == 8);
    u32 max_threads = 15;
    CHECK(ioctl(fd, BINDER_SET_MAX_THREADS, &max_threads) == 0);

    /* The buffer is the driver's to write: never writable by the guest. */
    CHECK(map_buffer(fd, PROT_READ | PROT_WRITE) == -EPERM);
    i64 buffer = map_buffer(fd, PROT_READ);
    CHECK(buffer > 0);
    CHECK(*(volatile u64 *)(buffer + BINDER_VM_SIZE - 8) == 0);
    CHECK(syscall3(NR_mprotect, buffer, PAGE, PROT_READ | PROT_WRITE) == -EACCES);
    CHECK(map_buffer(fd, PROT_READ) == -EBUSY);

    /* One context manager in the system: servicemanager. */
    u64 manager_object[3] = {0, 0, 0};
    CHECK(ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, manager_object) == 0);
    i64 other = open_binder(0);
    CHECK(other >= 0 && ioctl(other, BINDER_SET_CONTEXT_MGR, 0) == -EBUSY);

    /* A child has no buffer of its parent's, and sees the same manager. */
    i64 pid = do_fork();
    if (pid == 0) {
        i64 again = sys_mmap(buffer, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE);
        CHECK(again == buffer);
        i64 own = open_binder(0);
        CHECK(own >= 0 && ioctl(own, BINDER_SET_CONTEXT_MGR, 0) == -EBUSY);
        exit_group(0);
    }
    CHECK(wait_child(pid) == 0);

    /* Nothing to read yet: a non-blocking device says so. */
    i64 nonblocking = open_binder(O_NONBLOCK);
    struct binder_write_read bwr;
    u32 read[16];
    CHECK(enter_and_read(nonblocking, &bwr, read) == -EAGAIN);
    CHECK(read[0] == BR_NOOP && bwr.write_consumed == 4 && bwr.read_consumed == 0);
    struct {
        i32 fd;
        short events, revents;
    } entry = {(i32)nonblocking, 1 /* POLLIN */, 0};
    u64 no_wait[2] = {0, 0};
    CHECK(syscall4(NR_ppoll, &entry, 1, no_wait, 0) == 0);

    /* The manager closes, and another may take its place. */
    CHECK(syscall1(NR_close, fd) == 0);
    CHECK(ioctl(other, BINDER_SET_CONTEXT_MGR, 0) == 0);
    put("device ok\n");
    return 0;
}

static volatile int signalled;

static void on_usr1(int sig, void *info, void *uc) {
    (void)sig, (void)info, (void)uc;
    signalled = 1;
}

static int test_interrupted_read(void) {
    struct kernel_sigaction act = {on_usr1, SA_SIGINFO, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGUSR1, &act, 0, 8) == 0);
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    i64 parent = syscall0(NR_getpid);
    i64 pid = do_fork();
    if (pid == 0) {
        u64 delay[2] = {0, 50 * 1000 * 1000};
        syscall2(NR_nanosleep, delay, 0);
        CHECK(syscall2(NR_kill, parent, SIGUSR1) == 0);
        exit_group(0);
    }
    /* A looper waits for work until the signal ends the wait. */
    struct binder_write_read bwr;
    u32 read[16];
    CHECK(enter_and_read(fd, &bwr, read) == -EINTR);
    CHECK(signalled && read[0] == BR_NOOP && bwr.write_consumed == 4 && bwr.read_consumed == 0);
    CHECK(wait_child(pid) == 0);
    put("interrupted ok\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    if (str_eq(argv[1], "device")) return test_device();
    if (str_eq(argv[1], "interrupted")) return test_interrupted_read();
    CHECK(!"unknown scenario");
    return 1;
}
