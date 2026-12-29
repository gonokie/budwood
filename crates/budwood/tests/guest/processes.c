/*
 * Multi-process end-to-end tests: fork (clone without CLONE_VM), copy-on-write
 * memory isolation, wait4/waitid, pipes and Unix sockets across processes,
 * execve with O_CLOEXEC, SIGCHLD handler delivery, SA_NOCLDWAIT, and
 * cross-process kill. argv[1] picks the scenario.
 */
#include "rt.h"

#define NR_fcntl 25
#define NR_ftruncate 46
#define NR_close 57
#define NR_pipe2 59
#define NR_read 63
#define NR_exit 93
#define NR_waitid 95
#define NR_futex 98
#define NR_nanosleep 101
#define NR_ppoll 73
#define NR_kill 129
#define NR_tgkill 131
#define NR_rt_sigaction 134
#define NR_rt_sigprocmask 135
#define NR_capget 90
#define NR_capset 91
#define NR_prctl 167
#define NR_setregid 143
#define NR_setreuid 145
#define NR_setuid 146
#define NR_setresuid 147
#define NR_getresuid 148
#define NR_setresgid 149
#define NR_getresgid 150
#define NR_getgroups 158
#define NR_setgroups 159
#define NR_getuid 174
#define NR_geteuid 175
#define NR_setpgid 154
#define NR_getpgid 155
#define NR_setsid 157
#define NR_getsid 156
#define NR_socketpair 199
#define NR_sendmsg 211
#define NR_recvmsg 212
#define NR_pwrite64 68
#define NR_sched_yield 124
#define NR_clone 220
#define NR_execve 221
#define NR_wait4 260
#define NR_memfd_create 279

#define CLONE_VM 0x100
#define CLONE_FS 0x200
#define CLONE_FILES 0x400
#define CLONE_SIGHAND 0x800
#define CLONE_VFORK 0x4000
#define CLONE_THREAD 0x10000
#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD)
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_PRIVATE 128

#define SIGKILL 9
#define SIGTERM 15
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define CLD_EXITED 1
#define CLD_STOPPED 5
#define CLD_CONTINUED 6

#define O_CLOEXEC 02000000
#define SA_NOCLDSTOP 0x00000001UL
#define SA_NOCLDWAIT 0x00000002UL
#define SA_SIGINFO 0x00000004UL
#define SA_RESTART 0x10000000UL

#define SIG_BLOCK 0
#define SIG_UNBLOCK 1

#define P_PID 1
#define WUNTRACED 2
#define WSTOPPED 2
#define WEXITED 4
#define WCONTINUED 8
#define WNOWAIT 0x01000000
#define ECHILD 10
#define EBUSY 16
#define ENOENT 2

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SCM_RIGHTS 1

#define MAP_SHARED 0x01
#define MFD_ALLOW_SEALING 0x2
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_SEAL 0x1
#define F_SEAL_SHRINK 0x2
#define F_SEAL_GROW 0x4
#define F_SEAL_WRITE 0x8

struct iovec_k {
    void *base;
    size_t len;
};

struct msghdr_k {
    void *name;
    u32 namelen;
    u32 _pad0;
    struct iovec_k *iov;
    size_t iovlen;
    void *control;
    size_t controllen;
    i32 flags;
    u32 _pad1;
};

struct cmsghdr_k {
    size_t len;
    i32 level;
    i32 type;
};

struct sigaction_k {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

struct siginfo_k {
    i32 si_signo;
    i32 si_errno;
    i32 si_code;
    i32 _pad;
    i32 si_pid;
    u32 si_uid;
    i32 si_status;
    u8 _rest[128 - 28];
};

static i64 do_fork(void) { return syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0); }

static i64 write_all(int fd, const u8 *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        i64 r = syscall3(NR_write, fd, buf + done, n - done);
        if (r <= 0) return r;
        done += (size_t)r;
    }
    return (i64)done;
}

static i64 read_all(int fd, u8 *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        i64 r = syscall3(NR_read, fd, buf + done, n - done);
        if (r < 0) return r;
        if (r == 0) break;
        done += (size_t)r;
    }
    return (i64)done;
}

/* fork + CoW isolation + wait4 exit status + cross-process kill + waitid. */
static int test_fork_wait(void) {
    i64 parent_pid = syscall0(NR_getpid);
    i64 page = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(page > 0);
    volatile u8 *mem = (volatile u8 *)page;
    for (size_t i = 0; i < PAGE; i++) mem[i] = 0x11;

    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall0(NR_getppid) == parent_pid);
        CHECK(syscall0(NR_getpid) != parent_pid);
        for (size_t i = 0; i < PAGE; i++) CHECK(mem[i] == 0x11);
        /* Mutate every byte; parent must not see this. */
        for (size_t i = 0; i < PAGE; i++) mem[i] = 0x22;
        for (size_t i = 0; i < PAGE; i++) CHECK(mem[i] == 0x22);
        exit_group(42);
    }

    /* Peek with waitid(WNOWAIT), then reap with wait4. */
    struct siginfo_k info;
    memset(&info, 0, sizeof info);
    CHECK(syscall6(NR_waitid, P_PID, child, (i64)&info, WEXITED | WNOWAIT, 0, 0) == 0);
    CHECK(info.si_signo == SIGCHLD);
    CHECK(info.si_code == CLD_EXITED);
    CHECK(info.si_pid == (i32)child);
    CHECK(info.si_status == 42);

    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK((status & 0x7f) == 0);
    CHECK(((status >> 8) & 0xff) == 42);
    /* Parent's CoW page was untouched by child. */
    for (size_t i = 0; i < PAGE; i++) CHECK(mem[i] == 0x11);
    mem[0] = 0x33;
    CHECK(mem[0] == 0x33);

    /* Second child: parent kills it with SIGTERM across processes. */
    int ready_pipe[2] = {-1, -1};
    CHECK(syscall2(NR_pipe2, ready_pipe, 0) == 0);
    i64 victim = do_fork();
    CHECK(victim >= 0);
    if (victim == 0) {
        CHECK(syscall1(NR_close, ready_pipe[0]) == 0);
        /* Create its own session and signal parent that it is running. */
        CHECK(syscall0(NR_setsid) == syscall0(NR_getpid));
        u8 b = 1;
        CHECK(write_all(ready_pipe[1], &b, 1) == 1);
        for (;;) {
            /* Wait to be killed by parent. */
            u8 dummy = 0;
            syscall3(NR_read, ready_pipe[1], &dummy, 1);
        }
    }
    CHECK(syscall1(NR_close, ready_pipe[1]) == 0);
    u8 b = 0;
    CHECK(read_all(ready_pipe[0], &b, 1) == 1);
    CHECK(syscall1(NR_close, ready_pipe[0]) == 0);
    CHECK(syscall2(NR_kill, victim, SIGTERM) == 0);
    status = 0;
    CHECK(syscall4(NR_wait4, victim, &status, 0, 0) == victim);
    CHECK((status & 0x7f) == SIGTERM);

    put("fork-wait ok\n");
    return 0;
}

/* 64 KiB round trip over pipes between parent and forked child. */
static int test_pipe_ipc(void) {
    int p2c[2] = {-1, -1};
    int c2p[2] = {-1, -1};
    CHECK(syscall2(NR_pipe2, p2c, 0) == 0);
    CHECK(syscall2(NR_pipe2, c2p, 0) == 0);

    const size_t total = 65536;
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall1(NR_close, p2c[1]) == 0);
        CHECK(syscall1(NR_close, c2p[0]) == 0);
        u8 buf[1024] = {0};
        size_t seen = 0;
        while (seen < total) {
            i64 r = syscall3(NR_read, p2c[0], buf, sizeof buf);
            CHECK(r > 0);
            for (i64 i = 0; i < r; i++) buf[i] ^= 0x5a;
            CHECK(write_all(c2p[1], buf, (size_t)r) == r);
            seen += (size_t)r;
        }
        CHECK(syscall3(NR_read, p2c[0], buf, 1) == 0);
        CHECK(syscall1(NR_close, p2c[0]) == 0);
        CHECK(syscall1(NR_close, c2p[1]) == 0);
        exit_group(0);
    }

    CHECK(syscall1(NR_close, p2c[0]) == 0);
    CHECK(syscall1(NR_close, c2p[1]) == 0);
    /* Fork a second helper to write while parent reads (avoids pipe buffer deadlock). */
    i64 writer = do_fork();
    CHECK(writer >= 0);
    if (writer == 0) {
        CHECK(syscall1(NR_close, c2p[0]) == 0);
        u8 buf[1024] = {0};
        for (size_t off = 0; off < total; off += sizeof buf) {
            for (size_t i = 0; i < sizeof buf; i++) buf[i] = (u8)((off + i) & 0xff);
            CHECK(write_all(p2c[1], buf, sizeof buf) == (i64)sizeof buf);
        }
        CHECK(syscall1(NR_close, p2c[1]) == 0);
        exit_group(0);
    }
    CHECK(syscall1(NR_close, p2c[1]) == 0);

    u8 in[1024] = {0};
    size_t got = 0;
    while (got < total) {
        i64 r = syscall3(NR_read, c2p[0], in, sizeof in);
        CHECK(r > 0);
        for (i64 i = 0; i < r; i++) {
            u8 expected = (u8)(((got + (size_t)i) & 0xff) ^ 0x5a);
            CHECK(in[i] == expected);
        }
        got += (size_t)r;
    }
    CHECK(syscall3(NR_read, c2p[0], in, 1) == 0);
    CHECK(syscall1(NR_close, c2p[0]) == 0);

    i32 st = 0;
    CHECK(syscall4(NR_wait4, child, &st, 0, 0) == child);
    CHECK(st == 0);
    CHECK(syscall4(NR_wait4, writer, &st, 0, 0) == writer);
    CHECK(st == 0);
    put("pipe-ipc ok\n");
    return 0;
}

/* fork + failed execve preserves child + successful execve closes O_CLOEXEC. */
static int test_fork_exec(const char *program, const char *arg) {
    int cloexec_pipe[2] = {-1, -1};
    CHECK(syscall2(NR_pipe2, cloexec_pipe, O_CLOEXEC) == 0);

    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall1(NR_close, cloexec_pipe[0]) == 0);
        const char *bad_argv[2] = {"/no/such/binary", 0};
        const char *envp[1] = {0};
        CHECK(syscall3(NR_execve, "/no/such/binary", bad_argv, envp) == -ENOENT);

        const char *argv[3] = {program, arg, 0};
        syscall3(NR_execve, program, argv, envp);
        exit_group(98);
    }
    CHECK(syscall1(NR_close, cloexec_pipe[1]) == 0);
    /* Once the child execs, cloexec_pipe[1] closes and this read returns EOF (0). */
    u8 b = 0;
    CHECK(syscall3(NR_read, cloexec_pipe[0], &b, 1) == 0);
    CHECK(syscall1(NR_close, cloexec_pipe[0]) == 0);

    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK((status & 0x7f) == 0);
    put("fork-exec status=");
    put_dec((status >> 8) & 0xff);
    put("\n");
    return 0;
}

static volatile i32 sigchld_hits = 0;
static volatile i32 last_chld_code = 0;

static void on_sigchld(int sig, struct siginfo_k *info, void *uctx) {
    (void)uctx;
    if (sig == SIGCHLD && info) {
        last_chld_code = info->si_code;
        __atomic_fetch_add(&sigchld_hits, 1, __ATOMIC_SEQ_CST);
    }
}

/* SIGCHLD handler delivery + SA_NOCLDWAIT auto-reap. */
static int test_sigchld(void) {
    struct sigaction_k act = {
        .handler = (u64)on_sigchld,
        .flags = SA_SIGINFO | SA_RESTART,
        .restorer = 0,
        .mask = 0,
    };
    CHECK(syscall4(NR_rt_sigaction, SIGCHLD, &act, 0, 8) == 0);

    for (int i = 0; i < 4; i++) {
        i64 pid = do_fork();
        CHECK(pid >= 0);
        if (pid == 0) exit_group(10 + i);
    }

    int sum = 0;
    for (int i = 0; i < 4; i++) {
        i32 status = 0;
        i64 reaped = syscall4(NR_wait4, -1, &status, 0, 0);
        CHECK(reaped > 0);
        CHECK((status & 0x7f) == 0);
        sum += (status >> 8) & 0xff;
    }
    CHECK(sum == 10 + 11 + 12 + 13);
    CHECK(__atomic_load_n(&sigchld_hits, __ATOMIC_SEQ_CST) > 0);
    CHECK(last_chld_code == CLD_EXITED);

    /* Now enable SA_NOCLDWAIT and verify exited child is auto-reaped. */
    struct sigaction_k nocld = {
        .handler = 0,
        .flags = SA_NOCLDWAIT,
        .restorer = 0,
        .mask = 0,
    };
    CHECK(syscall4(NR_rt_sigaction, SIGCHLD, &nocld, 0, 8) == 0);
    int sync_pipe[2] = {-1, -1};
    CHECK(syscall2(NR_pipe2, sync_pipe, 0) == 0);
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall1(NR_close, sync_pipe[0]) == 0);
        CHECK(syscall1(NR_close, sync_pipe[1]) == 0);
        exit_group(7);
    }
    CHECK(syscall1(NR_close, sync_pipe[1]) == 0);
    u8 b = 0;
    CHECK(syscall3(NR_read, sync_pipe[0], &b, 1) == 0);
    CHECK(syscall1(NR_close, sync_pipe[0]) == 0);
    /* Wait blocks until child exits and is auto-reaped, then returns -ECHILD. */
    CHECK(syscall4(NR_wait4, -1, 0, 0, 0) == -ECHILD);

    put("sigchld ok\n");
    return 0;
}

static i64 fork_with_socketpair(int *peer_fd) {
    int sv[2] = {-1, -1};
    CHECK(syscall4(NR_socketpair, AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall1(NR_close, sv[0]) == 0);
        *peer_fd = sv[1];
    } else {
        CHECK(syscall1(NR_close, sv[1]) == 0);
        *peer_fd = sv[0];
    }
    return child;
}

static void close_and_reap(int fd, i64 child) {
    CHECK(syscall1(NR_close, fd) == 0);
    i32 st = 0;
    CHECK(syscall4(NR_wait4, child, &st, 0, 0) == child);
    CHECK(st == 0);
}

/* A child's descriptors are closed by the time its parent reaps it: a pipe
 * it held the write end of is at end of file. */
static int test_exit_closes(void) {
    int fds[2];
    CHECK(syscall2(NR_pipe2, fds, 04000 /* O_NONBLOCK */) == 0);
    i64 pid = do_fork();
    CHECK(pid >= 0);
    if (pid == 0) exit_group(0); /* still holding both ends */
    CHECK(syscall1(NR_close, fds[1]) == 0);
    int status = -1;
    CHECK(syscall4(NR_wait4, pid, &status, 0, 0) == pid && status == 0);
    char byte;
    CHECK(syscall3(NR_read, fds[0], &byte, 1) == 0);
    put("exit-closes ok\n");
    return 0;
}

static volatile int usr1_seen;

static void on_usr1(int sig, struct siginfo_k *info, void *uctx) {
    (void)sig, (void)info, (void)uctx;
    usr1_seen = 1;
}

/* A child's signal ends its parent's sleep, though the parent's only
 * thread is the one that ran last. */
static int test_signal_sleeper(void) {
    struct sigaction_k act = {.handler = (u64)on_usr1, .flags = SA_SIGINFO, .restorer = 0, .mask = 0};
    CHECK(syscall4(NR_rt_sigaction, 10 /* SIGUSR1 */, &act, 0, 8) == 0);
    i64 parent = syscall0(NR_getpid);
    i64 pid = do_fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        u64 delay[2] = {0, 50 * 1000 * 1000};
        syscall2(NR_nanosleep, delay, 0);
        CHECK(syscall2(NR_kill, parent, 10) == 0);
        exit_group(0);
    }
    /* Nothing to wait for and no time limit: only a signal ends it. */
    CHECK(syscall4(NR_ppoll, 0, 0, 0, 0) == -4 /* EINTR */);
    CHECK(usr1_seen);
    int status = -1;
    CHECK(syscall4(NR_wait4, pid, &status, 0, 0) == pid && status == 0);
    put("signal-sleeper ok\n");
    return 0;
}

/* Unix stream socketpair crossing parent and forked child. */
static int test_socket_ipc(void) {
    int sock = -1;
    i64 child = fork_with_socketpair(&sock);
    if (child == 0) {
        u8 msg[4] = {0};
        CHECK(read_all(sock, msg, 4) == 4);
        CHECK(msg[0] == 'p' && msg[1] == 'i' && msg[2] == 'n' && msg[3] == 'g');
        const u8 reply[4] = {'p', 'o', 'n', 'g'};
        CHECK(write_all(sock, reply, 4) == 4);
        CHECK(syscall1(NR_close, sock) == 0);
        exit_group(0);
    }
    const u8 req[4] = {'p', 'i', 'n', 'g'};
    CHECK(write_all(sock, req, 4) == 4);
    u8 resp[4] = {0};
    CHECK(read_all(sock, resp, 4) == 4);
    CHECK(resp[0] == 'p' && resp[1] == 'o' && resp[2] == 'n' && resp[3] == 'g');
    close_and_reap(sock, child);
    put("socket-ipc ok\n");
    return 0;
}

/* Multi-threaded fork + multi-threaded execve (kills sibling threads cleanly). */
static volatile u32 mt_ready = 0;
static volatile u32 mt_stop = 0;

static void spawn_thread(void (*fn)(void)) {
    i64 stack = sys_mmap(0, 64 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(stack > 0);
    register i64 x8 __asm__("x8") = NR_clone;
    register i64 x0 __asm__("x0") = THREAD_FLAGS;
    register i64 x1 __asm__("x1") = stack + 64 * 1024;
    register i64 x2 __asm__("x2") = 0;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = 0;
    __asm__ volatile("svc #0\n"
                     "cbnz x0, 1f\n"
                     "mov x0, #1\n"
                     "1:\n"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory");
    if (x0 == 1) {
        fn();
        syscall1(NR_exit, 0);
        __builtin_unreachable();
    }
    CHECK(x0 > 0);
}

static void sleeper_main(void) {
    __atomic_store_n(&mt_ready, 1, __ATOMIC_SEQ_CST);
    syscall6(NR_futex, (i64)&mt_ready, FUTEX_WAKE | FUTEX_PRIVATE, 1, 0, 0, 0);
    while (__atomic_load_n(&mt_stop, __ATOMIC_SEQ_CST) == 0) {
        syscall6(NR_futex, (i64)&mt_stop, FUTEX_WAIT | FUTEX_PRIVATE, 0, 0, 0, 0);
    }
}

static void spawn_sleeper(void) { spawn_thread(sleeper_main); }

static const char *nonleader_exec_program;
static volatile u32 nonleader_exec_go;

static void nonleader_exec_main(void) {
    while (__atomic_load_n(&nonleader_exec_go, __ATOMIC_SEQ_CST) == 0) {
        syscall6(NR_futex, (i64)&nonleader_exec_go, FUTEX_WAIT | FUTEX_PRIVATE, 0, 0, 0, 0);
    }
    i64 ts[2] = {0, 2000000};
    syscall2(NR_nanosleep, ts, 0);
    const char *argv[3] = {nonleader_exec_program, "29", 0};
    const char *envp[1] = {0};
    syscall3(NR_execve, nonleader_exec_program, argv, envp);
    exit_group(96);
}

static int test_mt_fork_exec(const char *program) {
    spawn_sleeper();
    while (__atomic_load_n(&mt_ready, __ATOMIC_SEQ_CST) == 0) {
        syscall6(NR_futex, (i64)&mt_ready, FUTEX_WAIT | FUTEX_PRIVATE, 0, 0, 0, 0);
    }
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        /* Spawn a sibling thread in the child too, then execve to verify it stops cleanly. */
        mt_ready = 0;
        mt_stop = 0;
        spawn_sleeper();
        while (__atomic_load_n(&mt_ready, __ATOMIC_SEQ_CST) == 0) {
            syscall6(NR_futex, (i64)&mt_ready, FUTEX_WAIT | FUTEX_PRIVATE, 0, 0, 0, 0);
        }
        const char *argv[3] = {program, "23", 0};
        const char *envp[1] = {0};
        syscall3(NR_execve, program, argv, envp);
        exit_group(97);
    }
    i32 st = 0;
    CHECK(syscall4(NR_wait4, child, &st, 0, 0) == child);
    CHECK((st & 0x7f) == 0);
    CHECK(((st >> 8) & 0xff) == 23);

    /* Non-leader calling execve while the original leader is blocked on futex
     * (woken by exec's interrupt_all) or running must retire the old leader
     * cleanly instead of letting it resume with freed page tables. */
    nonleader_exec_program = program;
    for (int mode = 0; mode < 2; mode++) {
        i64 child2 = do_fork();
        CHECK(child2 >= 0);
        if (child2 == 0) {
            nonleader_exec_go = 0;
            u32 parked = 0;
            spawn_thread(nonleader_exec_main);
            __atomic_store_n(&nonleader_exec_go, 1, __ATOMIC_SEQ_CST);
            syscall6(NR_futex, (i64)&nonleader_exec_go, FUTEX_WAKE | FUTEX_PRIVATE, 1, 0, 0, 0);
            if (mode == 0) {
                syscall6(NR_futex, (i64)&parked, FUTEX_WAIT | FUTEX_PRIVATE, 0, 0, 0, 0);
                exit_group(88);
            }
            for (;;) {
                syscall0(NR_getpid);
            }
        }
        st = 0;
        CHECK(syscall4(NR_wait4, child2, &st, 0, 0) == child2);
        CHECK((st & 0x7f) == 0);
        CHECK(((st >> 8) & 0xff) == 29);
    }

    __atomic_store_n(&mt_stop, 1, __ATOMIC_SEQ_CST);
    syscall6(NR_futex, (i64)&mt_stop, FUTEX_WAKE | FUTEX_PRIVATE, 1, 0, 0, 0);
    put("mt-fork-exec ok\n");
    return 0;
}

/* A program that takes the place of one whose threads forked until then: what
 * they flushed of the old memory is not taken for flushes of the new. */
static volatile u64 forked_page;

static int test_after_forks(void) {
    for (u64 i = 0; i < 8; i++) {
        forked_page = i;
        i64 child = do_fork();
        CHECK(child >= 0);
        if (child == 0) {
            i64 pause[2] = {0, 50000};
            syscall2(NR_nanosleep, pause, 0);
            /* Not what the parent wrote since. */
            exit_group(forked_page == i ? 0 : 1);
        }
        for (u64 n = 0; n < 1000; n++) forked_page = 1000 + n;
        i32 status = 0;
        CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child && status == 0);
    }
    return 7;
}

static void forker_main(void) {
    for (;;) {
        forked_page++;
        __atomic_fetch_add(&mt_ready, 1, __ATOMIC_SEQ_CST);
        i64 child = do_fork();
        if (child == 0) exit_group(0);
        i32 status = 0;
        if (child > 0) syscall4(NR_wait4, child, &status, 0, 0);
    }
}

static int test_exec_during_forks(const char *self) {
    for (int round = 0; round < 150; round++) {
        i64 child = do_fork();
        CHECK(child >= 0);
        if (child == 0) {
            mt_ready = 0;
            for (int n = 0; n < 3; n++) spawn_thread(forker_main);
            while (__atomic_load_n(&mt_ready, __ATOMIC_SEQ_CST) < 6u + (u32)round % 7)
                forked_page++;
            const char *argv[3] = {self, "after-forks", 0};
            const char *envp[1] = {0};
            syscall3(NR_execve, self, argv, envp);
            exit_group(97);
        }
        i32 status = 0;
        CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
        CHECK(status == 7 << 8);
    }
    put("exec during forks ok\n");
    return 0;
}

/* Pass a memfd over SCM_RIGHTS and verify seals + writable mapping tracking cross processes. */
static int test_memfd_seals(void) {
    int sock = -1;
    i64 child = fork_with_socketpair(&sock);
    if (child == 0) {
        u8 tag = 0;
        struct iovec_k iov = {&tag, 1};
        u8 cbuf[32] = {0};
        struct msghdr_k msg = {0, 0, 0, &iov, 1, cbuf, sizeof cbuf, 0, 0};
        CHECK(syscall3(NR_recvmsg, sock, &msg, 0) == 1);
        CHECK(tag == 'm');
        struct cmsghdr_k *cm = (struct cmsghdr_k *)cbuf;
        CHECK(cm->level == SOL_SOCKET && cm->type == SCM_RIGHTS);
        i32 fd = -1;
        memcpy(&fd, cbuf + sizeof *cm, sizeof fd);
        CHECK(fd >= 0);

        /* Hold a writable MAP_SHARED mapping while the parent tries F_SEAL_WRITE. */
        i64 mapping = syscall6(NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        CHECK(mapping > 0);
        u8 step = '1';
        CHECK(write_all(sock, &step, 1) == 1);
        CHECK(read_all(sock, &step, 1) == 1);
        CHECK(step == 'u');
        CHECK(syscall2(NR_munmap, mapping, PAGE) == 0);
        step = '2';
        CHECK(write_all(sock, &step, 1) == 1);

        /* Wait until the parent finishes sealing, then verify enforcement here. */
        CHECK(read_all(sock, &step, 1) == 1);
        CHECK(step == 's');
        i64 expected = F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE | F_SEAL_SEAL;
        CHECK(syscall3(NR_fcntl, fd, F_GET_SEALS, 0) == expected);
        const u8 nope = 'x';
        CHECK(syscall3(NR_write, fd, &nope, 1) == -EPERM);
        CHECK(syscall2(NR_ftruncate, fd, 2 * PAGE) == -EPERM);
        CHECK(syscall2(NR_ftruncate, fd, 4) == -EPERM);
        CHECK(syscall6(NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == -EPERM);
        i64 ro = syscall6(NR_mmap, 0, PAGE, PROT_READ, MAP_SHARED, fd, 0);
        CHECK(ro > 0);
        const char *text = (const char *)ro;
        CHECK(text[0] == 's' && text[1] == 'e' && text[2] == 'a' && text[3] == 'l');
        CHECK(syscall2(NR_munmap, ro, PAGE) == 0);
        CHECK(syscall1(NR_close, fd) == 0);
        CHECK(syscall1(NR_close, sock) == 0);
        exit_group(0);
    }

    i64 mfd = syscall2(NR_memfd_create, "cross-proc", MFD_ALLOW_SEALING);
    CHECK(mfd >= 0);
    CHECK(syscall2(NR_ftruncate, mfd, PAGE) == 0);
    const u8 payload[4] = {'s', 'e', 'a', 'l'};
    CHECK(write_all((int)mfd, payload, 4) == 4);
    CHECK(syscall3(NR_fcntl, mfd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0);

    u8 tag = 'm';
    struct iovec_k iov = {&tag, 1};
    u8 cbuf[32] = {0};
    struct cmsghdr_k *cm = (struct cmsghdr_k *)cbuf;
    cm->len = sizeof *cm + sizeof(i32);
    cm->level = SOL_SOCKET;
    cm->type = SCM_RIGHTS;
    i32 send_fd = (i32)mfd;
    memcpy(cbuf + sizeof *cm, &send_fd, sizeof send_fd);
    struct msghdr_k msg = {0, 0, 0, &iov, 1, cbuf, sizeof *cm + sizeof(i32), 0, 0};
    CHECK(syscall3(NR_sendmsg, sock, &msg, 0) == 1);

    /* Wait until child maps it writably; F_SEAL_WRITE must fail with EBUSY. */
    u8 step = 0;
    CHECK(read_all(sock, &step, 1) == 1);
    CHECK(step == '1');
    CHECK(syscall3(NR_fcntl, mfd, F_ADD_SEALS, F_SEAL_WRITE) == -EBUSY);
    step = 'u';
    CHECK(write_all(sock, &step, 1) == 1);
    CHECK(read_all(sock, &step, 1) == 1);
    CHECK(step == '2');

    /* Now child unmapped it; sealing succeeds. */
    CHECK(syscall3(NR_fcntl, mfd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SEAL) == 0);
    step = 's';
    CHECK(write_all(sock, &step, 1) == 1);
    CHECK(syscall1(NR_close, mfd) == 0);
    close_and_reap(sock, child);
    put("memfd-seals ok\n");
    return 0;
}

struct timespec_k {
    i64 sec;
    i64 nsec;
};

static volatile u32 *jc_ticks = 0;
static volatile u32 jc_cont_hits = 0;
static volatile u32 jc_chld_hits = 0;

static void on_sigcont(int sig) {
    if (sig == SIGCONT) __atomic_fetch_add(&jc_cont_hits, 1, __ATOMIC_SEQ_CST);
}

static void on_jc_sigchld(int sig) {
    if (sig == SIGCHLD) __atomic_fetch_add(&jc_chld_hits, 1, __ATOMIC_SEQ_CST);
}

static void ticker_main(void) {
    for (;;) __atomic_fetch_add(jc_ticks, 1, __ATOMIC_RELAXED);
}

/* Spawns a sibling thread that continuously increments *jc_ticks until killed. */
static void spawn_ticker(void) { spawn_thread(ticker_main); }

/* Job control: stopping a multi-threaded child, SIGCONT + handler, SIGTSTP unblock,
 * SIGKILL of a stopped child, and SA_NOCLDSTOP. */
static int test_job_control(void) {
    i64 shared = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    CHECK(shared > 0);
    jc_ticks = (volatile u32 *)shared;
    volatile u32 *cont_seen = jc_ticks + 1;
    volatile u32 *proceed = jc_ticks + 2;
    *jc_ticks = 0;
    *cont_seen = 0;
    *proceed = 0;

    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        struct sigaction_k cont_act = {(u64)on_sigcont, SA_RESTART, 0, 0};
        CHECK(syscall4(NR_rt_sigaction, SIGCONT, &cont_act, 0, 8) == 0);
        spawn_ticker();
        while (__atomic_load_n(&jc_cont_hits, __ATOMIC_SEQ_CST) == 0) {
            struct timespec_k ts = {0, 1000000};
            syscall2(NR_nanosleep, &ts, 0);
        }
        __atomic_store_n(cont_seen, 1, __ATOMIC_SEQ_CST);
        while (__atomic_load_n(proceed, __ATOMIC_SEQ_CST) == 0) {
            struct timespec_k ts = {0, 500000};
            syscall2(NR_nanosleep, &ts, 0);
        }
        /* Block SIGTSTP, queue it, then unblock so deliver_signal stops us. */
        u64 tstp = 1UL << (SIGTSTP - 1);
        CHECK(syscall4(NR_rt_sigprocmask, SIG_BLOCK, &tstp, 0, 8) == 0);
        i64 me = syscall0(NR_getpid);
        CHECK(syscall3(NR_tgkill, me, me, SIGTSTP) == 0);
        CHECK(syscall4(NR_rt_sigprocmask, SIG_UNBLOCK, &tstp, 0, 8) == 0);
        exit_group(99);
    }

    /* Wait until the child's ticker thread has actually started running. */
    while (__atomic_load_n(jc_ticks, __ATOMIC_RELAXED) == 0) {
        struct timespec_k ts = {0, 500000};
        syscall2(NR_nanosleep, &ts, 0);
    }

    /* Stop the whole thread group with SIGSTOP. */
    CHECK(syscall2(NR_kill, child, SIGSTOP) == 0);
    i32 st = 0;
    CHECK(syscall4(NR_wait4, child, &st, WUNTRACED, 0) == child);
    CHECK((st & 0xff) == 0x7f && ((st >> 8) & 0xff) == SIGSTOP);

    /* Ticker thread must not advance while the process is stopped. */
    u32 frozen = __atomic_load_n(jc_ticks, __ATOMIC_SEQ_CST);
    struct timespec_k nap = {0, 15000000};
    CHECK(syscall2(NR_nanosleep, &nap, 0) == 0);
    CHECK(__atomic_load_n(jc_ticks, __ATOMIC_SEQ_CST) == frozen);

    /* Continue with SIGCONT and verify WCONTINUED + SIGCONT handler + resumed ticker. */
    CHECK(syscall2(NR_kill, child, SIGCONT) == 0);
    st = 0;
    CHECK(syscall4(NR_wait4, child, &st, WCONTINUED, 0) == child);
    CHECK(st == 0xffff);
    while (__atomic_load_n(cont_seen, __ATOMIC_SEQ_CST) == 0 ||
           __atomic_load_n(jc_ticks, __ATOMIC_SEQ_CST) == frozen) {
        struct timespec_k ts = {0, 500000};
        syscall2(NR_nanosleep, &ts, 0);
    }
    __atomic_store_n(proceed, 1, __ATOMIC_SEQ_CST);

    /* Child unblocks SIGTSTP -> waitid(WSTOPPED | WNOWAIT) peeks CLD_STOPPED. */
    struct siginfo_k info;
    memset(&info, 0, sizeof info);
    CHECK(syscall6(NR_waitid, P_PID, child, (i64)&info, WSTOPPED | WNOWAIT, 0, 0) == 0);
    CHECK(info.si_code == CLD_STOPPED && info.si_status == SIGTSTP);
    CHECK(syscall6(NR_waitid, P_PID, child, (i64)&info, WSTOPPED, 0, 0) == 0);

    /* SIGKILL terminates the stopped multi-threaded child cleanly. */
    CHECK(syscall2(NR_kill, child, SIGKILL) == 0);
    st = 0;
    CHECK(syscall4(NR_wait4, child, &st, 0, 0) == child);
    CHECK((st & 0x7f) == SIGKILL);

    /* Verify SA_NOCLDSTOP suppresses SIGCHLD on stop/continue while firing on exit. */
    struct sigaction_k nocldstop = {(u64)on_jc_sigchld, SA_NOCLDSTOP | SA_RESTART, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGCHLD, &nocldstop, 0, 8) == 0);
    int gate[2] = {-1, -1};
    CHECK(syscall2(NR_pipe2, gate, 0) == 0);
    i64 c2 = do_fork();
    CHECK(c2 >= 0);
    if (c2 == 0) {
        CHECK(syscall1(NR_close, gate[1]) == 0);
        CHECK(syscall2(NR_kill, syscall0(NR_getpid), SIGSTOP) == 0);
        u8 b = 0;
        CHECK(syscall3(NR_read, gate[0], &b, 1) == 0);
        CHECK(syscall1(NR_close, gate[0]) == 0);
        exit_group(0);
    }
    CHECK(syscall1(NR_close, gate[0]) == 0);
    CHECK(syscall4(NR_wait4, c2, &st, WUNTRACED, 0) == c2);
    CHECK((st & 0xff) == 0x7f && ((st >> 8) & 0xff) == SIGSTOP);
    CHECK(__atomic_load_n(&jc_chld_hits, __ATOMIC_SEQ_CST) == 0);
    CHECK(syscall2(NR_kill, c2, SIGCONT) == 0);
    CHECK(syscall4(NR_wait4, c2, &st, WCONTINUED, 0) == c2);
    CHECK(st == 0xffff);
    CHECK(__atomic_load_n(&jc_chld_hits, __ATOMIC_SEQ_CST) == 0);
    CHECK(syscall1(NR_close, gate[1]) == 0);
    CHECK(syscall4(NR_wait4, c2, &st, 0, 0) == c2);
    CHECK(st == 0);
    CHECK(__atomic_load_n(&jc_chld_hits, __ATOMIC_SEQ_CST) > 0);

    put("job-control ok\n");
    return 0;
}

/* A futex in a shared mapping, without FUTEX_PRIVATE, is one futex in
 * every process that maps it: a forked child wakes its parent through one. */
static int test_shared_futex(void) {
    i64 page = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    CHECK(page > 0);
    volatile u32 *word = (volatile u32 *)page;
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        /* Waking finds the parent once it waits; the word stays 0, so it
         * waits again. */
        const struct timespec_k ms = {0, 1000000};
        while (syscall6(NR_futex, page, FUTEX_WAKE, 1, 0, 0, 0) != 1) syscall2(NR_nanosleep, &ms, 0);
        *word = 1;
        syscall6(NR_futex, page, FUTEX_WAKE, 1, 0, 0, 0);
        exit_group(0);
    }
    while (*word == 0) {
        i64 r = syscall6(NR_futex, page, FUTEX_WAIT, 0, 0, 0, 0);
        CHECK(r == 0 || r == -11); /* EAGAIN */
    }
    i32 status = -1;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child && status == 0);
    /* A private wake on the word is the process's own futex. */
    CHECK(syscall6(NR_futex, page, FUTEX_WAKE | FUTEX_PRIVATE, 1, 0, 0, 0) == 0);
    put("shared-futex ok\n");
    return 0;
}

/* Started as a shell's job: in budwood's own group and session, which the
 * test checks, so it can take a group of its own but not a session. */
static int test_session(void) {
    i64 pid = syscall0(NR_getpid);
    i64 sid = syscall1(NR_getsid, 0);
    put("pgid ");
    put_dec(syscall1(NR_getpgid, 0));
    put(" sid ");
    put_dec(sid);
    put("\n");
    CHECK(sid != pid);
    CHECK(syscall2(NR_setpgid, 0, 0) == 0);
    CHECK(syscall1(NR_getpgid, 0) == pid);
    CHECK(syscall0(NR_setsid) == -EPERM);
    CHECK(syscall1(NR_getsid, 0) == sid);
    put("session ok\n");
    return 0;
}

#define AT_UID 11
#define AT_EUID 12

static void put_ids(int nr) {
    u32 ids[3] = {0, 0, 0};
    CHECK(syscall3(nr, &ids[0], &ids[1], &ids[2]) == 0);
    for (int i = 0; i < 3; i++) {
        put(" ");
        put_dec(ids[i]);
    }
}

/* Run as root: drops root and takes it back as Zygote does, then becomes
 * an app for good in a child, then execs with root only as the real ID. */
static int test_credentials(const char *self) {
    CHECK(syscall0(NR_getuid) == 0);
    CHECK(syscall2(NR_setregid, 0, 9999) == 0);
    CHECK(syscall2(NR_setreuid, 0, 9999) == 0);
    CHECK(syscall0(NR_geteuid) == 9999);
    CHECK(syscall2(NR_setgroups, 0, 0) == -EPERM);
    CHECK(syscall2(NR_setreuid, 0, 0) == 0);
    CHECK(syscall2(NR_setregid, 0, 0) == 0);
    u32 groups[3] = {3003, 1004, 0};
    CHECK(syscall2(NR_setgroups, 2, groups) == 0);
    CHECK(syscall2(NR_getgroups, 3, groups) == 2);
    CHECK(groups[0] == 1004 && groups[1] == 3003);

    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall3(NR_setresgid, 10057, 10057, 10057) == 0);
        CHECK(syscall3(NR_setresuid, 10057, 10057, 10057) == 0);
        CHECK(syscall1(NR_setuid, 0) == -EPERM);
        exit_group(0);
    }
    struct siginfo_k info;
    memset(&info, 0, sizeof info);
    CHECK(syscall6(NR_waitid, P_PID, child, (i64)&info, WEXITED, 0, 0) == 0);
    CHECK(info.si_status == 0);
    put("child uid ");
    put_dec(info.si_uid);
    put("\n");

    child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall3(NR_setresuid, 0, 9999, 0) == 0);
        const char *argv[3] = {self, "exec-ids", 0};
        const char *envp[1] = {0};
        syscall3(NR_execve, self, argv, envp);
        exit_group(98);
    }
    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK(status == 0);
    put("credentials ok\n");
    return 0;
}

#define CAP_V3 0x20080522
#define PR_SET_KEEPCAPS 8
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_RAISE 2
#define CAP_SETUID 7

struct cap_header {
    u32 version;
    i32 pid;
};
struct cap_data {
    u32 effective, permitted, inheritable;
};

static void put_caps(void) {
    struct cap_header h = {CAP_V3, 0};
    struct cap_data d[2] = {{0, 0, 0}, {0, 0, 0}};
    CHECK(syscall2(NR_capget, &h, d) == 0);
    put(" effective ");
    put_dec(d[0].effective);
    put(" permitted ");
    put_dec(d[0].permitted);
    put(" inheritable ");
    put_dec(d[0].inheritable);
    put("\n");
}

/* Run as root: becomes uid 1000 keeping CAP_SETUID, as Zygote's child for
 * system_server keeps what it needs, then execs keeping it as ambient. */
static int test_capabilities(const char *self) {
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(syscall2(NR_prctl, PR_SET_KEEPCAPS, 1) == 0);
        CHECK(syscall3(NR_setresuid, 1000, 1000, 1000) == 0);
        put("kept");
        put_caps();
        struct cap_header h = {CAP_V3, 0};
        struct cap_data d[2] = {{1 << CAP_SETUID, 1 << CAP_SETUID, 1 << CAP_SETUID}, {0, 0, 0}};
        CHECK(syscall2(NR_capset, &h, d) == 0);
        CHECK(syscall6(NR_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_SETUID, 0, 0, 0) == 0);
        /* CAP_SETUID decides, not the uid. */
        CHECK(syscall1(NR_setuid, 2000) == 0);
        const char *argv[3] = {self, "exec-caps", 0};
        const char *envp[1] = {0};
        syscall3(NR_execve, self, argv, envp);
        exit_group(98);
    }
    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK(status == 0);
    put("capabilities ok\n");
    return 0;
}

static int test_exec_caps(void) {
    put("after exec uid ");
    put_dec(syscall0(NR_getuid));
    put_caps();
    return 0;
}

/* After an exec, the saved IDs are the effective ones. */
static int test_exec_ids(void) {
    put("uids");
    put_ids(NR_getresuid);
    put(" gids");
    put_ids(NR_getresgid);
    put(" auxv ");
    put_dec(getauxval(AT_UID));
    put(" ");
    put_dec(getauxval(AT_EUID));
    put("\n");
    return 0;
}

#define NR_openat 56
#define AT_FDCWD (-100)
#define O_RDWR 2

/* Writes `context` to attribute `name` of the calling thread. */
static i64 set_attr(const char *name, const char *context) {
    char path[64] = "/proc/thread-self/attr/";
    u64 at = str_len(path);
    for (u64 i = 0; name[i]; i++) path[at++] = name[i];
    path[at] = 0;
    i64 fd = syscall4(NR_openat, AT_FDCWD, path, O_RDWR, 0);
    if (fd < 0) return fd;
    i64 written = syscall3(NR_write, fd, context, str_len(context));
    syscall1(NR_close, fd);
    return written;
}

/* Prints attribute `name` of the calling thread, without its NUL. */
static void put_attr(const char *name) {
    char path[64] = "/proc/self/attr/";
    u64 at = str_len(path);
    for (u64 i = 0; name[i]; i++) path[at++] = name[i];
    path[at] = 0;
    i64 fd = syscall4(NR_openat, AT_FDCWD, path, 0, 0);
    CHECK(fd >= 0);
    char buf[128];
    i64 len = syscall3(NR_read, fd, buf, sizeof buf - 1);
    CHECK(len >= 0);
    syscall1(NR_close, fd);
    if (len > 0 && buf[len - 1] == 0) len--;
    buf[len] = 0;
    put(" ");
    put(name);
    put(" '");
    put(buf);
    put("'");
}

/* A child sets the context its exec runs as, as init does for services,
 * and a context for the files it creates, which the exec clears. */
static int test_exec_context(const char *self) {
    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(set_attr("exec", "u:r:system_server:s0") == 20);
        CHECK(set_attr("fscreate", "u:object_r:system_data_file:s0") == 30);
        CHECK(set_attr("current", "not a context") == -EINVAL);
        put("before");
        put_attr("current");
        put_attr("exec");
        put("\n");
        const char *argv[3] = {self, "after-exec-context", 0};
        const char *envp[1] = {0};
        syscall3(NR_execve, self, argv, envp);
        exit_group(98);
    }
    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK(status == 0);
    put("parent");
    put_attr("current");
    put("\n");
    return 0;
}

static int test_after_exec_context(void) {
    put("after");
    put_attr("current");
    put_attr("exec");
    put_attr("fscreate");
    put("\n");
    return 0;
}

/* SQLite's locks between two processes, on the file `path`: the parent's
 * write lock keeps the child out and is reported to it, the child waits
 * for it, and the child's goes when it exits. */

#define F_GETLK 5
#define F_SETLK 6
#define F_SETLKW 7
#define F_RDLCK 0
#define F_WRLCK 1
#define F_UNLCK 2
#define EAGAIN 11

struct flock_k {
    short l_type;
    short l_whence;
    i64 l_start;
    i64 l_len;
    i32 l_pid;
};

static i64 record_lock(int fd, int cmd, short type, i64 start, i64 len, struct flock_k *out) {
    struct flock_k lock = {type, 0, start, len, 0};
    i64 r = syscall3(NR_fcntl, fd, cmd, &lock);
    if (out) *out = lock;
    return r;
}

static int test_record_locks(const char *path) {
    int fd = (int)syscall4(NR_openat, AT_FDCWD, path, O_RDWR, 0);
    CHECK(fd >= 0);
    CHECK(record_lock(fd, F_SETLK, F_WRLCK, 0, 10, 0) == 0);
    int ready[2], got[2];
    CHECK(syscall2(NR_pipe2, ready, 0) == 0 && syscall2(NR_pipe2, got, 0) == 0);
    i64 parent = syscall0(NR_getpid);

    i64 child = do_fork();
    CHECK(child >= 0);
    if (child == 0) {
        /* Not inherited: the parent's lock keeps the child out. */
        CHECK(record_lock(fd, F_SETLK, F_WRLCK, 0, 1, 0) == -EAGAIN);
        CHECK(record_lock(fd, F_SETLK, F_RDLCK, 9, 1, 0) == -EAGAIN);
        CHECK(record_lock(fd, F_SETLK, F_WRLCK, 10, 0, 0) == 0);
        struct flock_k held;
        CHECK(record_lock(fd, F_GETLK, F_RDLCK, 0, 0, &held) == 0);
        CHECK(held.l_type == F_WRLCK && held.l_start == 0 && held.l_len == 10);
        CHECK(held.l_pid == (i32)parent);
        CHECK(syscall3(NR_write, ready[1], "r", 1) == 1);
        /* Waits for the parent to let go. */
        CHECK(record_lock(fd, F_SETLKW, F_WRLCK, 0, 10, 0) == 0);
        CHECK(syscall3(NR_write, got[1], "g", 1) == 1);
        exit_group(7);
    }

    char c = 0;
    CHECK(syscall3(NR_read, ready[0], &c, 1) == 1 && c == 'r');
    struct flock_k held;
    CHECK(record_lock(fd, F_GETLK, F_WRLCK, 20, 1, &held) == 0);
    CHECK(held.l_type == F_WRLCK && held.l_start == 10 && held.l_len == 0);
    CHECK(held.l_pid == (i32)child);
    CHECK(record_lock(fd, F_SETLK, F_UNLCK, 0, 0, 0) == 0);
    CHECK(syscall3(NR_read, got[0], &c, 1) == 1 && c == 'g');
    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK(((status >> 8) & 0xff) == 7);
    /* Gone with the child. */
    CHECK(record_lock(fd, F_GETLK, F_WRLCK, 0, 0, &held) == 0);
    CHECK(held.l_type == F_UNLCK);
    put("record locks ok\n");
    return 0;
}

#define NR_faccessat 48
#define NR_fchownat 54
#define NR_fchmodat 53
#define NR_mkdirat 34
#define NR_unlinkat 35
#define NR_fchownat 54
#define NR_newfstatat 79
#define NR_socket 198
#define NR_bind 200
#define NR_connect 203
#define NR_listen 201
#define EACCES 13
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 64

/* Makes the file `path`, and gives it `uid`, `gid` and `mode`. */
static void make_file(const char *path, int uid, int gid, int mode) {
    i64 fd = syscall4(NR_openat, AT_FDCWD, path, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0);
    CHECK(syscall1(NR_close, fd) == 0);
    CHECK(syscall5(NR_fchownat, AT_FDCWD, path, uid, gid, 0) == 0);
    CHECK(syscall3(NR_fchmodat, AT_FDCWD, path, mode) == 0);
}

/* The result of an open, closed again if it worked. */
static i64 try_open(const char *path, int flags) {
    i64 fd = syscall4(NR_openat, AT_FDCWD, path, flags, 0600);
    return fd < 0 ? fd : syscall1(NR_close, fd);
}

/* The result of connecting a new socket to `path`. */
static i64 try_connect(const char *path, int listening) {
    struct {
        unsigned short family;
        char path[32];
    } address = {AF_UNIX, {0}};
    memcpy(address.path, path, str_len(path));
    i64 fd = syscall3(NR_socket, AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    if (listening) {
        CHECK(syscall3(NR_bind, fd, &address, sizeof address) == 0);
        return syscall2(NR_listen, fd, 1);
    }
    return syscall3(NR_connect, fd, &address, sizeof address);
}

/* Run as root: makes files, then uses them as an app does. */
static int test_file_access(const char *self) {
    make_file("/base.apk", 0, 0, 0644);
    make_file("/secret", 1000, 1000, 0600);
    CHECK(try_connect("/public.sock", 1) == 0);
    CHECK(syscall3(NR_fchmodat, AT_FDCWD, "/public.sock", 0666) == 0);
    CHECK(try_connect("/private.sock", 1) == 0);
    CHECK(syscall3(NR_fchmodat, AT_FDCWD, "/private.sock", 0660) == 0);
    /* Root passes them all. */
    CHECK(try_open("/secret", O_RDWR) == 0);
    CHECK(try_connect("/private.sock", 0) == 0);

    /* A directory of the app's, and one of root's. */
    CHECK(syscall3(NR_mkdirat, AT_FDCWD, "/app", 0700) == 0);
    CHECK(syscall5(NR_fchownat, AT_FDCWD, "/app", 10057, 10057, 0) == 0);
    CHECK(syscall3(NR_mkdirat, AT_FDCWD, "/private", 0700) == 0);
    CHECK(try_open("/private/f", O_CREAT | O_WRONLY) == 0);

    CHECK(syscall3(NR_setresgid, 10057, 10057, 10057) == 0);
    CHECK(syscall3(NR_setresuid, 10057, 10057, 10057) == 0);
    /* What ART asks before it loads code: it must not be writable. */
    CHECK(syscall3(NR_faccessat, AT_FDCWD, "/base.apk", 2) == -EACCES);
    CHECK(syscall3(NR_faccessat, AT_FDCWD, "/base.apk", 4) == 0);
    CHECK(try_open("/base.apk", O_RDWR) == -EACCES);
    CHECK(try_open("/base.apk", O_RDONLY) == 0);
    CHECK(try_open("/secret", O_RDONLY) == -EACCES);
    CHECK(try_connect("/public.sock", 0) == 0);
    CHECK(try_connect("/private.sock", 0) == -EACCES);
    const char *argv[2] = {"/base.apk", 0};
    const char *envp[1] = {0};
    CHECK(syscall3(NR_execve, "/base.apk", argv, envp) == -EACCES);
    CHECK(syscall3(NR_faccessat, AT_FDCWD, self, 1) == 0);
    /* Its own are its own. */
    CHECK(try_open("/app/own", O_CREAT | O_WRONLY) == 0);
    CHECK(try_open("/app/own", O_RDWR) == 0);
    CHECK(syscall3(NR_faccessat, AT_FDCWD, "/app/own", 6) == 0);
    CHECK(syscall3(NR_fchmodat, AT_FDCWD, "/app/own", 0640) == 0);
    /* Root's folders and files are not. */
    CHECK(try_open("/own", O_CREAT | O_WRONLY) == -EACCES);
    CHECK(syscall3(NR_mkdirat, AT_FDCWD, "/folder", 0755) == -EACCES);
    CHECK(syscall3(NR_unlinkat, AT_FDCWD, "/base.apk", 0) == -EACCES);
    CHECK(try_open("/private/f", O_RDONLY) == -EACCES);
    CHECK(syscall3(NR_fchmodat, AT_FDCWD, "/base.apk", 0666) == -EPERM);
    CHECK(syscall5(NR_fchownat, AT_FDCWD, "/base.apk", 10057, 10057, 0) == -EPERM);
    put("file access ok\n");
    return 0;
}

/* Reads all of the file, NUL-terminated: its length, or an error. */
static i64 read_proc(i64 pid, const char *name, char *buf, size_t size) {
    char path[64] = "/proc/";
    size_t len = str_len(path), digits = 0;
    char number[20];
    for (i64 rest = pid; rest > 0; rest /= 10) number[digits++] = (char)('0' + rest % 10);
    while (digits > 0) path[len++] = number[--digits];
    for (; *name; name++) path[len++] = *name;
    path[len] = 0;
    i64 fd = syscall4(NR_openat, AT_FDCWD, path, 0, 0);
    if (fd < 0) return fd;
    i64 n = syscall3(NR_read, fd, buf, size - 1);
    CHECK(n >= 0 && syscall1(NR_close, fd) == 0);
    buf[n] = 0;
    return n;
}

/* The state in a stat line: after the last parenthesis and a space. */
static char state_of(const char *stat) {
    const char *end = 0;
    for (; *stat; stat++)
        if (*stat == ')') end = stat;
    CHECK(end && end[1] == ' ');
    return end[2];
}

/* Two processes read each other's files at once, again and again, and then
 * one reads the other after it ended. */
static int test_read_each_other(void) {
    char buf[4096];
    i64 parent = syscall0(NR_getpid);
    i64 child = do_fork();
    CHECK(child >= 0);
    i64 other = child == 0 ? parent : child;
    for (int i = 0; i < 1000; i++) {
        CHECK(read_proc(other, "/stat", buf, sizeof buf) > 0);
        /* The child may have ended, and nothing else. */
        char state = state_of(buf);
        CHECK(state == 'R' || state == 'S' || (child != 0 && state == 'Z'));
        CHECK(read_proc(other, "/status", buf, sizeof buf) > 0 && starts_with(buf, "Name:\t"));
        CHECK(read_proc(other, "/cmdline", buf, sizeof buf) >= 0);
    }
    if (child == 0) exit_group(0);
    struct siginfo_k info;
    CHECK(syscall6(NR_waitid, P_PID, child, (i64)&info, WEXITED | WNOWAIT, 0, 0) == 0);
    CHECK(read_proc(child, "/stat", buf, sizeof buf) > 0 && state_of(buf) == 'Z');
    i32 status = 0;
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child && status == 0);
    CHECK(read_proc(child, "/stat", buf, sizeof buf) == -ENOENT);
    put("read-each-other ok\n");
    return 0;
}

static i64 do_vfork(void) {
    return syscall6(NR_clone, CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0, 0);
}

static volatile int vfork_hits;
static void on_vfork_signal(int sig) {
    (void)sig;
    vfork_hits++;
}

/* The parent goes on only once its child runs a program or ends, whatever
 * signals come: then the child has closed its end of the pipe. */
static int test_vfork(const char *self) {
    struct sigaction_k act = {.handler = (u64)on_vfork_signal};
    CHECK(syscall4(NR_rt_sigaction, SIGTERM, &act, 0, 8) == 0);
    i64 parent = syscall0(NR_getpid);
    const struct {
        const char *path;
        i32 status;
    } runs[] = {{self, 2 << 8}, {"/missing", 127 << 8}};
    for (int i = 0; i < 2; i++) {
        int fds[2] = {-1, -1};
        CHECK(syscall2(NR_pipe2, fds, O_CLOEXEC | 04000 /* O_NONBLOCK */) == 0);
        i64 child = do_vfork();
        CHECK(child >= 0);
        if (child == 0) {
            CHECK(syscall2(NR_kill, parent, SIGTERM) == 0);
            i64 pause[2] = {0, 20000000};
            CHECK(syscall2(NR_nanosleep, pause, 0) == 0);
            CHECK(syscall3(NR_write, fds[1], "x", 1) == 1);
            const char *argv[3] = {self, "no-such-test", 0};
            const char *envp[1] = {0};
            CHECK(syscall3(NR_execve, runs[i].path, argv, envp) == -ENOENT);
            exit_group(127);
        }
        CHECK(syscall1(NR_close, fds[1]) == 0);
        u8 byte = 0;
        CHECK(syscall3(NR_read, fds[0], &byte, 1) == 1 && byte == 'x');
        CHECK(syscall3(NR_read, fds[0], &byte, 1) == 0);
        CHECK(syscall1(NR_close, fds[0]) == 0);
        CHECK(vfork_hits == i + 1);
        i32 status = 0;
        CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child && status == runs[i].status);
    }

    /* One that waits can be killed, and its child goes on. */
    int fds[2] = {-1, -1};
    CHECK(syscall2(NR_pipe2, fds, 0) == 0);
    i64 waits = do_fork();
    CHECK(waits >= 0);
    if (waits == 0) {
        i64 child = do_vfork();
        CHECK(child == 0);
        CHECK(syscall3(NR_write, fds[1], "x", 1) == 1);
        i64 pause[2] = {60, 0};
        syscall2(NR_nanosleep, pause, 0);
        exit_group(1);
    }
    u8 byte = 0;
    CHECK(syscall3(NR_read, fds[0], &byte, 1) == 1);
    CHECK(syscall2(NR_kill, waits, SIGKILL) == 0);
    i32 status = 0;
    CHECK(syscall4(NR_wait4, waits, &status, 0, 0) == waits && status == SIGKILL);
    put("vfork ok\n");
    return 0;
}

/* The CPU tells only so many address spaces apart: 256, if not 65536. Two
 * processes that take turns, started that many processes apart, each have
 * pages of their own at the same addresses, and may not see the other's. */
#define OWN_PAGES 16
#define MANY 400
static void take_turns(volatile u64 *pages, u64 value, int from, int to) {
    for (u64 i = 0; i < OWN_PAGES; i++) pages[i * PAGE / 8] = value + i;
    u8 turn;
    while (syscall3(NR_read, from, &turn, 1) == 1) {
        for (u64 i = 0; i < OWN_PAGES; i++)
            if (pages[i * PAGE / 8] != value + i) exit_group(1);
        if (syscall3(NR_write, to, &turn, 1) != 1) break;
    }
    exit_group(0);
}
static int test_many_processes(void) {
    volatile u64 *pages = (u64 *)sys_mmap(0, OWN_PAGES * PAGE, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK((i64)pages > 0);
    int to[2][2], back[2];
    CHECK(syscall2(NR_pipe2, to[0], 0) == 0 && syscall2(NR_pipe2, to[1], 0) == 0);
    CHECK(syscall2(NR_pipe2, back, 0) == 0);
    i64 two[2];
    i32 status = 0;
    for (int n = 0; n < 2; n++) {
        two[n] = do_fork();
        CHECK(two[n] >= 0);
        if (two[n] == 0) {
            syscall1(NR_close, to[n][1]);
            if (n == 1) syscall1(NR_close, to[0][1]);
            take_turns(pages, (u64)(n + 1) << 32, to[n][0], back[1]);
        }
        for (int i = 0; n == 0 && i < 255; i++) {
            i64 child = do_fork();
            CHECK(child >= 0);
            if (child == 0) exit_group(0);
            CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child && status == 0);
        }
    }
    u8 turn = 0;
    for (int i = 0; i < 2000; i++) {
        CHECK(syscall3(NR_write, to[i % 2][1], &turn, 1) == 1);
        struct { i32 fd; short events, got; } ready = {back[0], 1, 0};
        i64 second[2] = {5, 0};
        CHECK(syscall5(NR_ppoll, &ready, 1, second, 0, 0) == 1);
        CHECK(syscall3(NR_read, back[0], &turn, 1) == 1);
    }
    CHECK(syscall1(NR_close, to[0][1]) == 0 && syscall1(NR_close, to[1][1]) == 0);
    for (int n = 0; n < 2; n++)
        CHECK(syscall4(NR_wait4, two[n], &status, 0, 0) == two[n] && status == 0);

    /* More than 256 at once: they go on taking the address spaces' numbers
     * from each other. */
    for (u64 n = 0; n < MANY; n++) {
        i64 child = do_fork();
        CHECK(child >= 0);
        if (child != 0) continue;
        for (u64 i = 0; i < OWN_PAGES; i++) pages[i * PAGE / 8] = n << 8 | i;
        for (int round = 0; round < 100; round++) {
            i64 pause[2] = {0, 100000};
            syscall2(NR_nanosleep, pause, 0);
            for (u64 i = 0; i < OWN_PAGES; i++)
                if (pages[i * PAGE / 8] != (n << 8 | i)) exit_group(1);
        }
        exit_group(0);
    }
    for (int n = 0; n < MANY; n++) {
        CHECK(syscall4(NR_wait4, -1, &status, 0, 0) > 0);
        CHECK(status == 0);
    }
    put("many processes ok\n");
    return 0;
}

/* A program cuts a file that another has mapped: what the other reaches for
 * there is SIGBUS for it, and EFAULT for a system call it makes. */

#define CUT_SIZE (16 * PAGE)

static int read_what_was_cut(int how, i64 fd, int kind) {
    CHECK(fd >= 0);
    CHECK(syscall2(NR_ftruncate, fd, CUT_SIZE) == 0);
    i64 flag = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    i64 file = syscall6(NR_mmap, 0, CUT_SIZE, PROT_READ | PROT_WRITE, kind, fd, 0);
    CHECK(flag > 0 && file > 0);
    volatile u32 *cut = (volatile u32 *)flag;
    volatile char *page = (volatile char *)file + 10 * PAGE;
    char one = 1;
    CHECK(syscall4(NR_pwrite64, fd, (i64)&one, 1, 10 * PAGE) == 1);
    i64 pid = do_fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(page[0] == 1);
        __atomic_store_n(cut, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(cut, __ATOMIC_ACQUIRE) != 2) syscall0(NR_sched_yield);
        if (how == 0) CHECK(page[0] == 0); /* not reached */
        if (how == 1) page[PAGE] = 1;
        if (how == 2) {
            CHECK(syscall3(NR_write, 1, (i64)page, 1) == -EFAULT);
            CHECK(syscall2(NR_ftruncate, fd, CUT_SIZE) == 0);
            CHECK(page[0] == 0);
        }
        exit_group(0);
    }
    while (__atomic_load_n(cut, __ATOMIC_ACQUIRE) != 1) syscall0(NR_sched_yield);
    CHECK(syscall2(NR_ftruncate, fd, 0) == 0);
    __atomic_store_n(cut, 2, __ATOMIC_RELEASE);
    int status = -1;
    CHECK(syscall4(NR_wait4, pid, (i64)&status, 0, 0) == pid);
    return status;
}

static int test_cut_short(const char *path) {
    i64 memory = syscall2(NR_memfd_create, (i64)"cut", 0);
    i64 file = syscall4(NR_openat, -100, (i64)path, 0102 /* O_RDWR | O_CREAT */, 0600);
    for (int how = 0; how < 3; how++) {
        int status = how == 2 ? 0 : 7 /* SIGBUS */;
        CHECK(read_what_was_cut(how, memory, MAP_SHARED) == status);
        CHECK(read_what_was_cut(how, file, MAP_SHARED) == status);
        CHECK(read_what_was_cut(how, file, MAP_PRIVATE) == status);
    }
    put("cut-short ok\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc >= 2);
    if (str_eq(argv[1], "fork-wait")) return test_fork_wait();
    if (str_eq(argv[1], "pipe-ipc")) return test_pipe_ipc();
    if (str_eq(argv[1], "read-each-other")) return test_read_each_other();
    if (str_eq(argv[1], "fork-exec")) {
        CHECK(argc >= 4);
        return test_fork_exec(argv[2], argv[3]);
    }
    if (str_eq(argv[1], "mt-fork-exec")) {
        CHECK(argc >= 3);
        return test_mt_fork_exec(argv[2]);
    }
    if (str_eq(argv[1], "vfork")) return test_vfork(argv[0]);
    if (str_eq(argv[1], "after-forks")) return test_after_forks();
    if (str_eq(argv[1], "exec-during-forks")) return test_exec_during_forks(argv[0]);
    if (str_eq(argv[1], "many-processes")) return test_many_processes();
    if (str_eq(argv[1], "sigchld")) return test_sigchld();
    if (str_eq(argv[1], "exit-closes")) return test_exit_closes();
    if (str_eq(argv[1], "signal-sleeper")) return test_signal_sleeper();
    if (str_eq(argv[1], "socket-ipc")) return test_socket_ipc();
    if (str_eq(argv[1], "memfd-seals")) return test_memfd_seals();
    if (str_eq(argv[1], "cut-short")) return test_cut_short(argv[2]);
    if (str_eq(argv[1], "job-control")) return test_job_control();
    if (str_eq(argv[1], "session")) return test_session();
    if (str_eq(argv[1], "shared-futex")) return test_shared_futex();
    if (str_eq(argv[1], "credentials")) return test_credentials(argv[0]);
    if (str_eq(argv[1], "file-access")) return test_file_access(argv[0]);
    if (str_eq(argv[1], "exec-ids")) return test_exec_ids();
    if (str_eq(argv[1], "capabilities")) return test_capabilities(argv[0]);
    if (str_eq(argv[1], "exec-caps")) return test_exec_caps();
    if (str_eq(argv[1], "exec-context")) return test_exec_context(argv[0]);
    if (str_eq(argv[1], "record-locks") && argc == 3) return test_record_locks(argv[2]);
    if (str_eq(argv[1], "after-exec-context")) return test_after_exec_context();
    return 2;
}
