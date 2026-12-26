/*
 * What processes do to one another, and the kernel to them, other than by
 * running calls of their own: timers that send signals, descriptors of
 * processes, and memory read and written from outside.
 * argv[1] picks the scenario.
 */
#include "rt.h"

#define NR_getitimer 102
#define NR_timer_create 107
#define NR_timer_gettime 108
#define NR_timer_getoverrun 109
#define NR_timer_settime 110
#define NR_timer_delete 111
#define NR_gettid 178
#define NR_rt_sigtimedwait 137
#define NR_setitimer 103
#define NR_pipe2 59
#define NR_read 63
#define NR_ppoll 73
#define NR_waitid 95
#define NR_rt_sigaction 134
#define NR_rt_sigprocmask 135
#define NR_rt_sigsuspend 133
#define NR_clone 220
#define NR_wait4 260
#define NR_process_vm_readv 270
#define NR_process_vm_writev 271
#define NR_pidfd_send_signal 424
#define NR_pidfd_open 434

#define SIGKILL 9
#define SIGALRM 14
#define SIGCHLD 17
#define SI_KERNEL 0x80
#define SI_TIMER (-2)
#define SIGEV_THREAD_ID 4
#define SIGRTMIN 32
#define SA_SIGINFO 4
#define P_PIDFD 3
#define WNOHANG 1
#define WEXITED 4
#define ESRCH 3
#define EAGAIN 11
#define EFAULT 14
#define EINVAL 22
#define NONBLOCK 04000

struct kernel_sigaction {
    void (*handler)(int, void *, void *);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

struct itimerval {
    i64 interval[2];
    i64 value[2];
};

struct pollfd {
    i32 fd;
    short events, revents;
};

struct range {
    void *at;
    u64 length;
};

static i64 fork_process(void) { return syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0); }

static int wait_for(i64 child) {
    int status = -1;
    CHECK(syscall4(NR_wait4, child, (i64)&status, 0, 0) == child);
    return status;
}

static volatile int alarms;

static void on_alarm(int sig, void *info, void *uc) {
    (void)uc;
    CHECK(sig == SIGALRM && ((i32 *)info)[2] == SI_KERNEL);
    alarms = alarms + 1;
}

static int timer(void) {
    struct kernel_sigaction act = {on_alarm, SA_SIGINFO, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGALRM, (i64)&act, 0, 8) == 0);
    struct itimerval every = {{0, 3000}, {0, 3000}}, now = {{0, 0}, {0, 0}};
    CHECK(syscall3(NR_setitimer, 0, (i64)&every, 0) == 0);
    /* Running, and asleep. */
    while (alarms < 2) {
    }
    u64 block = 1ull << (SIGALRM - 1), none = 0;
    CHECK(syscall4(NR_rt_sigprocmask, 0, (i64)&block, 0, 8) == 0);
    while (alarms < 4) CHECK(syscall2(NR_rt_sigsuspend, (i64)&none, 8) == -4);
    CHECK(syscall2(NR_getitimer, 0, (i64)&now) == 0);
    CHECK(now.interval[1] == 3000 && now.value[1] > 0 && now.value[1] <= 3000);
    i64 child = fork_process();
    if (child == 0) {
        /* The timer is its parent's; its own ends it. */
        CHECK(syscall2(NR_getitimer, 0, (i64)&now) == 0);
        CHECK(now.interval[1] == 0 && now.value[1] == 0);
        act.handler = 0;
        CHECK(syscall4(NR_rt_sigaction, SIGALRM, (i64)&act, 0, 8) == 0);
        CHECK(syscall4(NR_rt_sigprocmask, 1, (i64)&block, 0, 8) == 0);
        struct itimerval once = {{0, 0}, {0, 1000}};
        CHECK(syscall3(NR_setitimer, 0, (i64)&once, 0) == 0);
        for (volatile int forever = 1; forever;) {
        }
    }
    struct itimerval stop = {{0, 0}, {0, 0}};
    CHECK(syscall3(NR_setitimer, 0, (i64)&stop, (i64)&now) == 0);
    CHECK(now.interval[1] == 3000);
    CHECK((wait_for(child) & 0x7f) == SIGALRM);
    put("alarmed\n");
    return 0;
}

struct sigevent {
    u64 value;
    i32 signal, notify, thread, pad[11];
};

/* A timer as C libraries make one: a thread waits for its signal. */
static int own_timers(void) {
    struct sigevent event = {77, SIGRTMIN, SIGEV_THREAD_ID, 0, {0}};
    event.thread = (i32)syscall0(NR_gettid);
    u64 set = 1ull << (SIGRTMIN - 1);
    CHECK(syscall4(NR_rt_sigprocmask, 0, (i64)&set, 0, 8) == 0);
    i32 timer = -1, info[32] = {0};
    CHECK(syscall3(NR_timer_create, 1, &event, &timer) == 0 && timer == 0);
    /* Every 2 ms: the interval, and the first time. */
    i64 every[4] = {0, 2000000, 0, 2000000}, now[4];
    CHECK(syscall4(NR_timer_settime, timer, 0, every, 0) == 0);
    for (int i = 0; i < 3; i++) {
        CHECK(syscall4(NR_rt_sigtimedwait, &set, info, 0, 8) == SIGRTMIN);
        CHECK(info[2] == SI_TIMER && info[4] == timer && info[6] == 77);
        CHECK(syscall1(NR_timer_getoverrun, timer) == info[5]);
    }
    CHECK(syscall2(NR_timer_gettime, timer, now) == 0);
    CHECK(now[1] == 2000000 && now[2] == 0 && now[3] > 0);
    i64 child = fork_process();
    if (child == 0) {
        CHECK(syscall2(NR_timer_gettime, timer, now) == -EINVAL);
        exit_group(0);
    }
    CHECK(wait_for(child) == 0);
    CHECK(syscall1(NR_timer_delete, timer) == 0);
    CHECK(syscall1(NR_timer_delete, timer) == -EINVAL);
    /* One sent before it went may wait still; no other comes. */
    i64 soon[2] = {0, 0}, later[2] = {0, 10000000};
    (void)syscall4(NR_rt_sigtimedwait, &set, info, soon, 8);
    CHECK(syscall4(NR_rt_sigtimedwait, &set, info, later, 8) == -EAGAIN);
    put("timed\n");
    return 0;
}

static int pidfd(void) {
    i64 child = fork_process();
    if (child == 0) {
        for (volatile int forever = 1; forever;) {
        }
    }
    int fd = (int)syscall2(NR_pidfd_open, child, NONBLOCK);
    CHECK(fd >= 0);
    struct pollfd watch = {fd, 1, 0};
    i64 no_time[2] = {0, 0};
    i32 info[32] = {0};
    CHECK(syscall5(NR_ppoll, &watch, 1, no_time, 0, 8) == 0);
    CHECK(syscall5(NR_waitid, P_PIDFD, fd, info, WEXITED, 0) == -EAGAIN);
    CHECK(syscall4(NR_pidfd_send_signal, fd, 0, 0, 0) == 0);
    CHECK(syscall4(NR_pidfd_send_signal, fd, SIGKILL, 0, 0) == 0);
    CHECK(syscall5(NR_ppoll, &watch, 1, 0, 0, 8) == 1 && watch.revents == 1);
    CHECK(syscall4(NR_pidfd_send_signal, fd, SIGKILL, 0, 0) == -ESRCH);
    CHECK(syscall5(NR_waitid, P_PIDFD, fd, info, WEXITED, 0) == 0);
    CHECK(info[4] == child && info[6] == SIGKILL);
    CHECK(syscall2(NR_pidfd_open, child, 0) == -ESRCH);
    put("watched\n");
    return 0;
}

static volatile u64 letter[1024] __attribute__((aligned(4096)));
/* On the second page, which the child never writes: it is its parent's
 * until something is written there from outside, and then moves. */
#define FLAG letter[512]

static int memory(void) {
    int ends[2];
    CHECK(syscall2(NR_pipe2, (i64)ends, 0) == 0);
    letter[0] = 1;
    FLAG = 1;
    i64 child = fork_process();
    if (child == 0) {
        letter[1] = 0xc41d;
        /* Cache FLAG's CoW translation in this vCPU's TLB before notifying
         * the parent to overwrite it via process_vm_writev. */
        CHECK(FLAG == 1);
        CHECK(syscall3(NR_write, ends[1], (i64) "x", 1) == 1);
        /* No call of its own tells it that its memory changed. */
        while (FLAG == 1) {
        }
        exit_group((int)FLAG);
    }
    char byte;
    CHECK(syscall3(NR_read, ends[0], (i64)&byte, 1) == 1);
    u64 got[2] = {0, 0};
    struct range here = {got, sizeof got}, there = {(void *)letter, sizeof got};
    CHECK(syscall6(NR_process_vm_readv, child, (i64)&here, 1, (i64)&there, 1, 0) == 16);
    CHECK(got[0] == 1 && got[1] == 0xc41d && letter[1] == 0);
    got[0] = 42;
    here.length = there.length = 8;
    there.at = (void *)&FLAG;
    CHECK(syscall6(NR_process_vm_writev, child, (i64)&here, 1, (i64)&there, 1, 0) == 8);
    CHECK(wait_for(child) == 42 << 8);
    CHECK(FLAG == 1);
    CHECK(syscall6(NR_process_vm_readv, child, (i64)&here, 1, (i64)&there, 1, 0) == -ESRCH);
    /* Its own, to learn that there is nothing. */
    there.at = (void *)8;
    i64 own = syscall0(NR_getpid);
    CHECK(syscall6(NR_process_vm_readv, own, (i64)&here, 1, (i64)&there, 1, 0) == -EFAULT);
    CHECK(syscall6(NR_process_vm_readv, own, (i64)&here, 1, (i64)&there, 1, 1) == -EINVAL);
    put("copied\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    const char *what = argv[1];
    if (str_eq(what, "timer")) return timer();
    if (str_eq(what, "own-timers")) return own_timers();
    if (str_eq(what, "pidfd")) return pidfd();
    if (str_eq(what, "memory")) return memory();
    put_fd(2, "unknown scenario\n");
    return 2;
}
