/*
 * Threads made the way Bionic and glibc make them: raw clone with the
 * pthread flags, a stack of their own, and CLONE_CHILD_CLEARTID plus a futex
 * to join. argv[1] picks the scenario.
 */
#include "rt.h"

#define NR_futex 98
#define NR_exit 93
#define NR_tgkill 131
#define NR_clone 220
#define NR_sched_yield 124
#define NR_kill 129
#define NR_rt_sigprocmask 135
#define NR_rt_sigtimedwait 137

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_PRIVATE 128

#define CLONE_VM 0x100
#define CLONE_FS 0x200
#define CLONE_FILES 0x400
#define CLONE_SIGHAND 0x800
#define CLONE_THREAD 0x10000
#define CLONE_SYSVSEM 0x40000
#define CLONE_SETTLS 0x80000
#define CLONE_PARENT_SETTID 0x100000
#define CLONE_CHILD_CLEARTID 0x200000
#define THREAD_FLAGS                                                                      \
    (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM |  \
     CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

#define STACK_SIZE (64 * 1024)

typedef int (*thread_fn)(void *);

/* One thread: its ID word, which the kernel clears when it exits. */
struct thread {
    volatile u32 tid;
};

static void *new_stack(void) {
    i64 stack = sys_mmap(0, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(stack > 0);
    return (char *)stack + STACK_SIZE;
}

/*
 * clone, then in the child call fn(arg) on the new stack and exit with its
 * result. The child finds fn and arg in x5 and x6, which it inherits.
 */
static void spawn_with(i64 flags, struct thread *t, thread_fn fn, void *arg) {
    register i64 x8 __asm__("x8") = NR_clone;
    register i64 x0 __asm__("x0") = flags;
    register i64 x1 __asm__("x1") = (i64)new_stack();
    register i64 x2 __asm__("x2") = (i64)&t->tid;
    register i64 x3 __asm__("x3") = 0; /* TLS */
    register i64 x4 __asm__("x4") = (i64)&t->tid;
    register i64 x5 __asm__("x5") = (i64)fn;
    register i64 x6 __asm__("x6") = (i64)arg;
    __asm__ volatile("svc #0\n"
                     "cbnz x0, 1f\n"
                     "mov x0, x6\n"
                     "blr x5\n"
                     "mov x8, #93\n" /* exit */
                     "svc #0\n"
                     "1:\n"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6)
                     : "memory", "x30");
    CHECK(x0 > 0);
    /* CLONE_PARENT_SETTID, unless the thread has already exited. */
    CHECK(t->tid == (u32)x0 || t->tid == 0);
}

static void spawn(struct thread *t, thread_fn fn, void *arg) {
    spawn_with(THREAD_FLAGS, t, fn, arg);
}

static i64 futex(volatile u32 *addr, int op, u32 val) {
    return syscall6(NR_futex, (i64)addr, op | FUTEX_PRIVATE, val, 0, 0, 0);
}

static void join(struct thread *t) {
    u32 tid;
    while ((tid = t->tid) != 0) futex(&t->tid, FUTEX_WAIT, tid);
}

/* Shared counters and IDs, checked by the main thread. */

#define WORKERS 8
#define ROUNDS 20000

static volatile u64 counter;
static volatile u32 ids[WORKERS];

static int count(void *arg) {
    u64 index = (u64)arg;
    ids[index] = (u32)syscall0(NR_gettid);
    CHECK(syscall0(NR_getpid) != (i64)ids[index]);
    for (int i = 0; i < ROUNDS; i++) __atomic_fetch_add(&counter, 1, __ATOMIC_RELAXED);
    return 0;
}

static int counting(void) {
    struct thread threads[WORKERS] = {0};
    for (u64 i = 0; i < WORKERS; i++) spawn(&threads[i], count, (void *)i);
    for (int i = 0; i < WORKERS; i++) join(&threads[i]);
    CHECK(counter == (u64)WORKERS * ROUNDS);
    i64 pid = syscall0(NR_getpid);
    CHECK(syscall0(NR_gettid) == pid);
    for (int i = 0; i < WORKERS; i++) {
        CHECK(ids[i] != 0 && ids[i] != (u32)pid);
        for (int j = 0; j < i; j++) CHECK(ids[i] != ids[j]);
    }
    put("counted ");
    put_dec((i64)counter);
    put("\n");
    return 0;
}

/* Two threads take turns through a futex word: 1000 round trips that each
 * need a real sleep and a real wake. */

#define TURNS 1000

static volatile u32 turn;

static void wait_for_turn(u32 mine) {
    u32 now;
    while ((now = __atomic_load_n(&turn, __ATOMIC_ACQUIRE)) != mine) futex(&turn, FUTEX_WAIT, now);
}

static void pass_turn(u32 next) {
    __atomic_store_n(&turn, next, __ATOMIC_RELEASE);
    futex(&turn, FUTEX_WAKE, 1);
}

static int pong(void *arg) {
    (void)arg;
    for (int i = 0; i < TURNS; i++) {
        wait_for_turn(1);
        pass_turn(0);
    }
    return 0;
}

static int ping_pong(void) {
    struct thread t = {0};
    spawn(&t, pong, 0);
    for (int i = 0; i < TURNS; i++) {
        pass_turn(1);
        wait_for_turn(0);
    }
    join(&t);
    put("ping-pong done\n");
    return 0;
}

/* A new thread starts with its creator's registers: callee-saved general
 * and SIMD registers and FPCR here, and the TLS pointer CLONE_SETTLS gave. */

static volatile u64 seen[4];

static int registers(void) {
    struct thread t = {0};
    register i64 x8 __asm__("x8") = NR_clone;
    register i64 x0 __asm__("x0") = THREAD_FLAGS;
    register i64 x1 __asm__("x1") = (i64)new_stack();
    register i64 x2 __asm__("x2") = (i64)&t.tid;
    register i64 x3 __asm__("x3") = 0x12345000; /* TLS */
    register i64 x4 __asm__("x4") = (i64)&t.tid;
    register i64 x6 __asm__("x6") = (i64)seen;
    __asm__ volatile("mov x19, #0x1919\n"
                     "movk x19, #0x1919, lsl #48\n"
                     "mov x9, #0x0808\n"
                     "movk x9, #0x0808, lsl #48\n"
                     "fmov d8, x9\n"
                     "mov x9, #0x400000\n" /* FPCR.RMode = round towards +infinity */
                     "msr fpcr, x9\n"
                     "svc #0\n"
                     "cbnz x0, 1f\n"
                     "str x19, [x6]\n"
                     "fmov x9, d8\n"
                     "str x9, [x6, #8]\n"
                     "mrs x9, fpcr\n"
                     "str x9, [x6, #16]\n"
                     "mrs x9, tpidr_el0\n"
                     "str x9, [x6, #24]\n"
                     "mov x0, #0\n"
                     "mov x8, #93\n"
                     "svc #0\n"
                     "1:\n"
                     "msr fpcr, xzr\n"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x6)
                     : "memory", "x9", "x19", "v8");
    CHECK(x0 > 0);
    join(&t);
    CHECK(seen[0] == 0x1919000000001919UL);
    CHECK(seen[1] == 0x0808000000000808UL);
    CHECK(seen[2] == 0x400000);
    CHECK(seen[3] == 0x12345000);
    put("registers copied\n");
    return 0;
}

/* exit_group ends the process while one thread spins without making system
 * calls and another sleeps on a futex nobody will wake. */

static volatile u32 started;
static volatile u32 never;

static int spin(void *arg) {
    (void)arg;
    __atomic_fetch_add(&started, 1, __ATOMIC_RELEASE);
    for (;;) __asm__ volatile("");
}

static int sleep_forever(void *arg) {
    (void)arg;
    __atomic_fetch_add(&started, 1, __ATOMIC_RELEASE);
    for (;;) futex(&never, FUTEX_WAIT, 0);
}

static void await_started(u32 n) {
    while (__atomic_load_n(&started, __ATOMIC_ACQUIRE) < n) syscall0(NR_sched_yield);
}

static int exit_group_stops_everyone(void) {
    struct thread a = {0}, b = {0};
    spawn(&a, spin, 0);
    spawn(&b, sleep_forever, 0);
    await_started(2);
    exit_group(7);
}

/* A fatal signal sent to another thread ends the whole process. */

static int kill_thread(void) {
    struct thread t = {0};
    spawn(&t, sleep_forever, 0);
    await_started(1);
    syscall3(NR_tgkill, syscall0(NR_getpid), t.tid, 15 /* SIGTERM */);
    return 1; /* not reached */
}

/* The process outlives its main thread, and reports the main thread's
 * status when its last thread exits. */

static volatile u32 leader_gone;

static int outlive(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&leader_gone, __ATOMIC_ACQUIRE)) syscall0(NR_sched_yield);
    put("worker outlived main\n");
    return 9;
}

static int main_thread_exits_first(void) {
    static struct thread t;
    spawn(&t, outlive, 0);
    __atomic_store_n(&leader_gone, 1, __ATOMIC_RELEASE);
    syscall1(NR_exit, 5);
    return 1; /* not reached */
}

/* One thread keeps writing a page while another discards it with
 * MADV_DONTNEED and maps fresh pages: page faults, discards and TLB
 * invalidations racing across vCPUs. Linux lets the writes go to the page
 * (or a new zero page after the discard), never anywhere else, so fresh
 * pages must read as zeros. (Keeping a discarded frame from reuse until the
 * invalidation has run is checked directly by the lx unit tests; the window
 * here is too narrow to catch a regression reliably.) */

#define NR_madvise 233
#define MADV_DONTNEED 4
#define DISCARD_ROUNDS 20000
#define PATTERN 0x5a5a5a5a5a5a5a5aUL

static volatile u32 discarding = 1;

static int write_constantly(void *page) {
    volatile u64 *words = page;
    __atomic_fetch_add(&started, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&discarding, __ATOMIC_ACQUIRE))
        for (u64 i = 0; i < PAGE / 8; i++) words[i] = PATTERN;
    return 0;
}

static int discard_race(void) {
    i64 page = sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(page > 0);
    struct thread writer = {0};
    spawn(&writer, write_constantly, (void *)page);
    await_started(1);
    for (int round = 0; round < DISCARD_ROUNDS; round++) {
        CHECK(syscall3(NR_madvise, page, PAGE, MADV_DONTNEED) == 0);
        volatile u64 *fresh = (u64 *)sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        CHECK((i64)fresh > 0);
        fresh[0] = 1; /* gives it a frame */
        for (u64 i = 1; i < PAGE / 8; i++) CHECK(fresh[i] == 0);
        CHECK(syscall2(NR_munmap, fresh, PAGE) == 0);
    }
    __atomic_store_n(&discarding, 0, __ATOMIC_RELEASE);
    join(&writer);
    put("discard race done\n");
    return 0;
}

/* A signal catcher, as ART runs one: every thread blocks SIGQUIT, and one
 * thread takes it with rt_sigtimedwait. Each SIGQUIT is acknowledged before
 * the next is sent, as standard signals do not queue; three real-time
 * signals sent before the catcher looks all queue. */

#define SIGQUIT 3
#define SIGUSR1 10
#define SIGRTMIN 32
#define SIG(n) (1UL << ((n) - 1))
#define QUITS 100

static volatile u32 caught;
static volatile i32 sender_pid;

static int catch_signals(void *arg) {
    (void)arg;
    u64 set = SIG(SIGQUIT) | SIG(SIGUSR1);
    u8 info[128] = {0};
    for (;;) {
        i64 sig = syscall4(NR_rt_sigtimedwait, (i64)&set, (i64)info, 0, 8);
        if (sig == SIGUSR1) break;
        CHECK(sig == SIGQUIT);
        sender_pid = *(i32 *)(info + 16);
        __atomic_fetch_add(&caught, 1, __ATOMIC_RELEASE);
        futex(&caught, FUTEX_WAKE, 1);
    }
    /* The real-time signals sent while it was busy wait, each one. */
    u64 rt = SIG(SIGRTMIN);
    for (int i = 0; i < 3; i++) {
        CHECK(syscall4(NR_rt_sigtimedwait, (i64)&rt, 0, 0, 8) == SIGRTMIN);
    }
    struct { i64 sec, nsec; } now = {0, 0};
    CHECK(syscall4(NR_rt_sigtimedwait, (i64)&rt, 0, (i64)&now, 8) == -11 /* EAGAIN */);
    return 0;
}

static int signal_catcher(void) {
    u64 blocked = SIG(SIGQUIT) | SIG(SIGUSR1) | SIG(SIGRTMIN);
    CHECK(syscall4(NR_rt_sigprocmask, 0 /* SIG_BLOCK */, (i64)&blocked, 0, 8) == 0);
    i64 pid = syscall0(NR_getpid);
    struct thread t = {0};
    /* Queued for the process before the catcher exists. */
    for (int i = 0; i < 3; i++) CHECK(syscall2(NR_kill, pid, SIGRTMIN) == 0);
    spawn(&t, catch_signals, 0);
    for (u32 i = 0; i < QUITS; i++) {
        CHECK(syscall2(NR_kill, pid, SIGQUIT) == 0);
        u32 now;
        while ((now = __atomic_load_n(&caught, __ATOMIC_ACQUIRE)) == i) {
            futex(&caught, FUTEX_WAIT, now);
        }
    }
    CHECK(sender_pid == pid);
    CHECK(syscall3(NR_tgkill, pid, t.tid, SIGUSR1) == 0);
    join(&t);
    put("caught 100\n");
    return 0;
}

/* A condition-variable broadcast as ART does it: wake one waiter and move
 * the rest onto the mutex, so they wake one at a time as it is released. */

#define CONDITION_WAITERS 4
#define BROADCASTS 200

static volatile u32 cond, mutex, waiting, done;

static void lock(void) {
    u32 unlocked;
    while (!__atomic_compare_exchange_n(&mutex, (unlocked = 0, &unlocked), 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        futex(&mutex, FUTEX_WAIT, 1);
    }
}

static void unlock(void) {
    __atomic_store_n(&mutex, 0, __ATOMIC_RELEASE);
    futex(&mutex, FUTEX_WAKE, 1);
}

static int wait_for_broadcast(void *arg) {
    u32 before = (u32)(u64)arg;
    __atomic_fetch_add(&waiting, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&cond, __ATOMIC_ACQUIRE) == before) futex(&cond, FUTEX_WAIT, before);
    lock();
    done++;
    unlock();
    return 0;
}

static int requeue(void) {
    for (u32 round = 0; round < BROADCASTS; round++) {
        struct thread t[CONDITION_WAITERS] = {0};
        waiting = 0;
        lock();
        for (int i = 0; i < CONDITION_WAITERS; i++) spawn(&t[i], wait_for_broadcast, (void *)(u64)cond);
        while (__atomic_load_n(&waiting, __ATOMIC_ACQUIRE) < CONDITION_WAITERS) syscall0(NR_sched_yield);
        u32 next = __atomic_add_fetch(&cond, 1, __ATOMIC_RELEASE);
        i64 moved = syscall6(NR_futex, (i64)&cond, FUTEX_CMP_REQUEUE | FUTEX_PRIVATE, 1,
                             0x7fffffff, (i64)&mutex, next);
        CHECK(moved >= 0 && moved <= CONDITION_WAITERS);
        unlock();
        for (int i = 0; i < CONDITION_WAITERS; i++) join(&t[i]);
    }
    CHECK(done == CONDITION_WAITERS * BROADCASTS);
    put("requeue done\n");
    return 0;
}

/* A mutex the kernel hands from thread to thread, as Bionic's with priority
 * inheritance: free, it is taken without a call; taken, the kernel gives it
 * on, and the word is always its owner's ID. */

#define FUTEX_LOCK_PI2 (13 | FUTEX_PRIVATE)
#define FUTEX_UNLOCK_PI (7 | FUTEX_PRIVATE)
#define FUTEX_TID_MASK 0x3fffffff
#define PI_THREADS 6
#define PI_ROUNDS 5000

static volatile u32 pi_mutex, pi_count;

static int count_owning(void *arg) {
    (void)arg;
    u32 self = (u32)syscall0(178 /* gettid */);
    for (int i = 0; i < PI_ROUNDS; i++) {
        u32 free = 0;
        if (!__atomic_compare_exchange_n(&pi_mutex, &free, self, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            CHECK(syscall6(NR_futex, (i64)&pi_mutex, FUTEX_LOCK_PI2, 0, 0, 0, 0) == 0);
        CHECK((pi_mutex & FUTEX_TID_MASK) == self);
        u32 count = pi_count;
        if (i % 64 == 0) syscall0(NR_sched_yield);
        pi_count = count + 1;
        u32 mine = self;
        if (!__atomic_compare_exchange_n(&pi_mutex, &mine, 0, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            CHECK(syscall6(NR_futex, (i64)&pi_mutex, FUTEX_UNLOCK_PI, 0, 0, 0, 0) == 0);
    }
    return 0;
}

static int owned_mutex(void) {
    struct thread t[PI_THREADS] = {0};
    for (int i = 0; i < PI_THREADS; i++) spawn(&t[i], count_owning, 0);
    for (int i = 0; i < PI_THREADS; i++) join(&t[i]);
    CHECK(pi_count == PI_THREADS * PI_ROUNDS);
    CHECK(pi_mutex == 0);
    put("owned in turn\n");
    return 0;
}

/* Signals for other threads: one spinning without system calls must be
 * stopped to run its handler, and one sleeping on a futex is woken with
 * EINTR. Handlers are the process's; each runs on the thread signalled. */

#define NR_rt_sigaction 134
#define NR_gettid 178
#define SA_SIGINFO 4
#define EINTR 4

static volatile u32 spinner_tid, interrupted;
static volatile u32 handled_on;

static void on_usr1(int sig, void *info, void *uc) {
    (void)info;
    (void)uc;
    CHECK(sig == SIGUSR1);
    handled_on = (u32)syscall0(NR_gettid);
}

static void install_usr1(void) {
    struct { void (*h)(int, void *, void *); u64 flags; void *restorer; u64 mask; } act = {
        on_usr1, SA_SIGINFO, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGUSR1, (i64)&act, 0, 8) == 0);
}

static int spin_until_handled(void *arg) {
    (void)arg;
    spinner_tid = (u32)syscall0(NR_gettid);
    while (handled_on != spinner_tid) __asm__ volatile("" ::: "memory");
    return 0;
}

static int sleep_until_interrupted(void *arg) {
    (void)arg;
    static volatile u32 word;
    __atomic_store_n(&started, 1, __ATOMIC_RELEASE);
    while (futex(&word, FUTEX_WAIT, 0) != -EINTR) {}
    interrupted = 1;
    return 0;
}

static int signal_threads(void) {
    install_usr1();
    i64 pid = syscall0(NR_getpid);
    struct thread t = {0};
    spawn(&t, spin_until_handled, 0);
    while (spinner_tid == 0) syscall0(NR_sched_yield);
    CHECK(syscall3(NR_tgkill, pid, spinner_tid, SIGUSR1) == 0);
    join(&t);
    CHECK(handled_on == spinner_tid);

    struct thread u = {0};
    spawn(&u, sleep_until_interrupted, 0);
    await_started(1);
    /* Until the signal lands while it sleeps rather than just before. */
    while (!interrupted) {
        i64 sent = syscall3(NR_tgkill, pid, u.tid, SIGUSR1);
        CHECK(sent == 0 || (sent == -3 /* ESRCH: it just exited */ && interrupted));
        syscall0(NR_sched_yield);
    }
    join(&u);

    /* Signal newly spawned threads immediately, racing against vCPU boot. */
    for (int i = 0; i < 16; i++) {
        handled_on = 0;
        spinner_tid = 0;
        struct thread b = {0};
        spawn(&b, spin_until_handled, 0);
        u32 tid = b.tid;
        CHECK(syscall3(NR_tgkill, pid, tid, SIGUSR1) == 0);
        join(&b);
        CHECK(handled_on == tid);
    }

    put("threads signalled\n");
    return 0;
}

/* Sleeps last as long as asked, on the clock they name, and a signal
 * handler cuts one short with EINTR and the time left. */

#define NR_nanosleep 101
#define NR_clock_nanosleep 115
#define CLOCK_MONOTONIC 1
#define TIMER_ABSTIME 1
#define NSEC 1000000000L

struct timespec {
    i64 sec, nsec;
};

static i64 monotonic_ns(void) {
    struct timespec now = {0};
    CHECK(syscall2(NR_clock_gettime, CLOCK_MONOTONIC, (i64)&now) == 0);
    return now.sec * NSEC + now.nsec;
}

static volatile i64 left_ns = -1;

static int sleep_long(void *arg) {
    (void)arg;
    struct timespec req = {10, 0}, rem = {0, 0};
    __atomic_store_n(&started, 1, __ATOMIC_RELEASE);
    i64 r;
    /* A signal that lands just before the sleep starts ends it at once,
     * with all of it left; sleep again until one lands during it. */
    do {
        r = syscall2(NR_nanosleep, (i64)&req, (i64)&rem);
    } while (r == -EINTR && rem.sec == req.sec && rem.nsec == req.nsec);
    CHECK(r == -EINTR);
    CHECK(handled_on != 0);
    left_ns = rem.sec * NSEC + rem.nsec;
    return 0;
}

static int sleeps(void) {
    struct timespec req = {0, 30 * 1000 * 1000};
    i64 start = monotonic_ns();
    CHECK(syscall2(NR_nanosleep, (i64)&req, 0) == 0);
    CHECK(monotonic_ns() - start >= 30 * 1000 * 1000);

    i64 until = monotonic_ns() + 20 * 1000 * 1000;
    struct timespec at = {until / NSEC, until % NSEC};
    CHECK(syscall4(NR_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, (i64)&at, 0) == 0);
    CHECK(monotonic_ns() >= until);

    install_usr1();
    i64 pid = syscall0(NR_getpid);
    struct thread t = {0};
    spawn(&t, sleep_long, 0);
    await_started(1);
    start = monotonic_ns();
    while (left_ns < 0) {
        i64 sent = syscall3(NR_tgkill, pid, t.tid, SIGUSR1);
        CHECK(sent == 0 || sent == -3 /* ESRCH: it just exited */);
        struct timespec pause = {0, 1000 * 1000};
        syscall2(NR_nanosleep, (i64)&pause, 0);
    }
    join(&t);
    CHECK(monotonic_ns() - start < 5 * NSEC);
    CHECK(left_ns > 5 * NSEC && left_ns < 10 * NSEC);
    put("slept\n");
    return 0;
}

/* Pipes, eventfds, timerfds and the waits on them, between threads:
 * blocking on both ends of a pipe, and an epoll loop woken by an eventfd
 * and a timerfd, the way Android's Looper is. */

#define NR_eventfd2 19
#define NR_epoll_create1 20
#define NR_epoll_ctl 21
#define NR_epoll_pwait 22
#define NR_close 57
#define NR_pipe2 59
#define NR_fcntl 25
#define F_DUPFD 0
#define NR_read 63
#define NR_ppoll 73
#define NR_timerfd_create 85
#define NR_timerfd_settime 86
#define EPOLL_CTL_ADD 1
#define EPOLLIN 1
#define POLLIN 1
#define POLLHUP 0x10
#define EPIPE 32
#define SIGPIPE 13
#define SIG_IGN 1

#define STREAM (1024 * 1024)

static u8 stream_data[STREAM];

/* Writes the stream in uneven pieces, each past the pipe's capacity. */
static int stream_out(void *arg) {
    int fd = (int)(i64)arg;
    u64 sent = 0, piece = 100 * 1000;
    while (sent < STREAM) {
        u64 len = STREAM - sent < piece ? STREAM - sent : piece;
        i64 n = syscall3(NR_write, fd, stream_data + sent, len);
        CHECK(n == (i64)len); /* a blocking write writes it all */
        sent += (u64)n;
    }
    CHECK(syscall1(NR_close, fd) == 0);
    return 0;
}

static int pipes(void) {
    for (u64 i = 0; i < STREAM; i++) stream_data[i] = (u8)(i * 7 + i / 251);
    int fds[2];
    CHECK(syscall2(NR_pipe2, (i64)fds, 0) == 0);
    struct thread writer = {0};
    spawn(&writer, stream_out, (void *)(i64)fds[1]);
    static u8 got[STREAM];
    u64 total = 0;
    for (;;) {
        u64 room = STREAM - total;
        i64 n = syscall3(NR_read, fds[0], got + total, room < 4096 * 3 ? room : 4096 * 3);
        CHECK(n >= 0);
        if (n == 0) break; /* the writer closed its end */
        total += (u64)n;
        if (total == STREAM) {
            CHECK(syscall3(NR_read, fds[0], got, 1) == 0); /* then end of file */
            break;
        }
    }
    join(&writer);
    CHECK(total == STREAM);
    for (u64 i = 0; i < STREAM; i++) CHECK(got[i] == stream_data[i]);
    put("piped ");
    put_dec((i64)total);
    put("\n");
    return 0;
}

/* Has a pipe, then opens and closes its lowest free descriptor over and over:
 * always the same, if no other thread's come and go in the same table. */
static void use_own_files(i64 lowest) {
    for (int i = 0; i < 5000; i++) {
        i64 fd = syscall3(NR_fcntl, 1, F_DUPFD, 0);
        CHECK(fd == lowest);
        CHECK(syscall1(NR_close, fd) == 0);
    }
}

static int with_own_files(void *arg) {
    int *fds = arg;
    CHECK(syscall1(NR_close, fds[0]) == 0);
    use_own_files(fds[0]);
    /* The write end stays open until the thread ends. */
    CHECK(syscall3(NR_write, fds[1], "x", 1) == 1);
    return 0;
}

static int own_files(void) {
    int fds[2];
    CHECK(syscall2(NR_pipe2, (i64)fds, 0) == 0);
    struct thread other = {0};
    spawn_with(THREAD_FLAGS & ~(CLONE_FS | CLONE_FILES), &other, with_own_files, fds);
    CHECK(syscall1(NR_close, fds[1]) == 0);
    use_own_files(fds[1]);
    char got[2];
    CHECK(syscall3(NR_read, fds[0], got, 2) == 1);
    CHECK(syscall3(NR_read, fds[0], got, 2) == 0); /* the thread's end is gone */
    join(&other);
    put("own files\n");
    return 0;
}

#define NR_ptrace 117
#define NR_wait4_any 260
#define PTRACE_PEEKDATA 2
#define PTRACE_CONT 7
#define PTRACE_DETACH 17
#define PTRACE_GETEVENTMSG 0x4201
#define PTRACE_GETREGSET 0x4204
#define PTRACE_SEIZE 0x4206
#define PTRACE_INTERRUPT 0x4207
#define PTRACE_O_TRACECLONE 8
#define WNOHANG_ALL 0x40000001 /* with __WALL */
#define STOPPED_FOR(event) ((event) << 16 | 0x057f)

/* What the traced process and its tracer share. */
struct traced {
    volatile u64 count;
    volatile u32 sleeper, clones;
};

static int sleeps_traced(void *arg) {
    struct traced *shared = arg;
    shared->sleeper = (u32)syscall1(NR_gettid, 0);
    struct timespec pause = {1000, 0};
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    return 0;
}

static __attribute__((noreturn)) void be_traced(struct traced *shared) {
    struct thread other = {0};
    spawn(&other, sleeps_traced, shared);
    while (!shared->clones) shared->count++;
    i64 pid = syscall6(NR_clone, 0, 0, 0, 0, 0, 0);
    exit_group(pid == 0 ? 7 : 5);
}

static i64 trace(i64 request, i64 tid, i64 addr, void *data) {
    return syscall4(NR_ptrace, request, tid, addr, (i64)data);
}

static void stops_for(i64 tid, i32 event) {
    i32 status = 0;
    CHECK(syscall4(NR_wait4_any, tid, (i64)&status, WNOHANG_ALL - 1, 0) == tid);
    CHECK(status == STOPPED_FOR(event));
}

static int traced(void) {
    i64 page = syscall6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, 0x21 /* shared */, -1, 0);
    CHECK(page > 0);
    struct traced *shared = (void *)page;
    i64 pid = syscall6(NR_clone, 17, 0, 0, 0, 0, 0);
    if (pid == 0) be_traced(shared);
    CHECK(pid > 0);
    while (!shared->sleeper || !shared->count) syscall1(NR_sched_yield, 0);
    i64 sleeper = shared->sleeper;

    /* One runs and one sleeps, and goes on doing so until told to stop. */
    CHECK(trace(PTRACE_SEIZE, pid, 0, (void *)PTRACE_O_TRACECLONE) == 0);
    CHECK(trace(PTRACE_SEIZE, sleeper, 0, 0) == 0);
    CHECK(syscall4(NR_wait4_any, sleeper, 0, WNOHANG_ALL, 0) == 0);
    CHECK(trace(PTRACE_INTERRUPT, pid, 0, 0) == 0);
    CHECK(trace(PTRACE_INTERRUPT, sleeper, 0, 0) == 0);
    stops_for(sleeper, 128);
    stops_for(pid, 128);

    u64 regs[34], word = 0;
    struct {
        void *base;
        u64 len;
    } buffer = {regs, sizeof regs};
    CHECK(trace(PTRACE_GETREGSET, sleeper, 1, &buffer) == 0);
    CHECK(buffer.len == sizeof regs);
    CHECK(regs[8] == 128); /* restart_syscall, to sleep on */
    u64 count = shared->count;
    struct timespec pause = {0, 20 * 1000 * 1000};
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    CHECK(shared->count == count);
    CHECK(trace(PTRACE_PEEKDATA, pid, (i64)&shared->count, &word) == 0);
    CHECK(word == count);

    CHECK(trace(PTRACE_CONT, pid, 0, 0) == 0);
    while (shared->count == count) syscall1(NR_sched_yield, 0);
    CHECK(trace(PTRACE_GETREGSET, pid, 1, &buffer) == -3); /* it runs */

    /* It and what it clones stop. */
    shared->clones = 1;
    stops_for(pid, 3);
    CHECK(trace(PTRACE_GETEVENTMSG, pid, 0, &word) == 0);
    stops_for((i64)word, 128);
    CHECK(trace(PTRACE_DETACH, (i64)word, 0, 0) == 0);
    CHECK(trace(PTRACE_DETACH, pid, 0, 0) == 0);
    /* The other thread is still stopped, but ends with its process. */
    i32 status = 0;
    CHECK(syscall4(NR_wait4_any, pid, (i64)&status, 0, 0) == pid);
    CHECK(status == 5 << 8);
    put("traced\n");
    return 0;
}

struct epoll_event {
    u32 events;
    u64 data;
};

struct itimerspec {
    struct timespec interval, value;
};

static int wake_after_20ms(void *arg) {
    int efd = (int)(i64)arg;
    struct timespec pause = {0, 20 * 1000 * 1000};
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    u64 one = 1;
    CHECK(syscall3(NR_write, efd, &one, 8) == 8);
    return 0;
}

static int write_after_20ms(void *arg) {
    int fd = (int)(i64)arg;
    struct timespec pause = {0, 20 * 1000 * 1000};
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    CHECK(syscall3(NR_write, fd, "!", 1) == 1);
    CHECK(syscall1(NR_close, fd) == 0);
    return 0;
}

static int looper(void) {
    int epfd = (int)syscall1(NR_epoll_create1, 0);
    int efd = (int)syscall2(NR_eventfd2, 0, 0);
    int tfd = (int)syscall2(NR_timerfd_create, CLOCK_MONOTONIC, 0);
    CHECK(epfd >= 0 && efd >= 0 && tfd >= 0);
    struct epoll_event wake = {EPOLLIN, 0xe}, timer = {EPOLLIN, 0x7};
    CHECK(syscall4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, efd, (i64)&wake) == 0);
    CHECK(syscall4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, tfd, (i64)&timer) == 0);

    /* Another thread wakes the loop. */
    struct thread t = {0};
    i64 start = monotonic_ns();
    spawn(&t, wake_after_20ms, (void *)(i64)efd);
    struct epoll_event got[4] = {0};
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, -1, 0, 8) == 1);
    CHECK(got[0].events == EPOLLIN && got[0].data == 0xe);
    CHECK(monotonic_ns() - start >= 20 * 1000 * 1000);
    u64 count = 0;
    CHECK(syscall3(NR_read, efd, &count, 8) == 8 && count == 1);
    join(&t);

    /* The timer ends the next wait; a short timeout ends one before it. */
    struct itimerspec in_30ms = {{0, 0}, {0, 30 * 1000 * 1000}};
    CHECK(syscall4(NR_timerfd_settime, tfd, 0, (i64)&in_30ms, 0) == 0);
    start = monotonic_ns();
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 5, 0, 8) == 0);
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, -1, 0, 8) == 1);
    CHECK(got[0].data == 0x7);
    CHECK(monotonic_ns() - start >= 30 * 1000 * 1000);
    CHECK(syscall3(NR_read, tfd, &count, 8) == 8 && count == 1);

    /* ppoll sees a pipe's data, then its hang-up. */
    int fds[2];
    CHECK(syscall2(NR_pipe2, (i64)fds, 0) == 0);
    spawn(&t, write_after_20ms, (void *)(i64)fds[1]);
    struct { int fd; short events, revents; } entry = {fds[0], POLLIN, 0};
    CHECK(syscall4(NR_ppoll, (i64)&entry, 1, 0, 0) == 1);
    CHECK(entry.revents & POLLIN);
    char c;
    CHECK(syscall3(NR_read, fds[0], &c, 1) == 1 && c == '!');
    join(&t);
    CHECK(syscall4(NR_ppoll, (i64)&entry, 1, 0, 0) == 1);
    CHECK(entry.revents == POLLHUP);
    put("looped\n");
    return 0;
}

/* Edge-triggered epoll, as event loops that drain on each report use it:
 * data reports once however many writes brought it; what is left after a
 * partial read is not reported again; new data wakes a loop blocked with
 * that data still unread; and a hang-up reports once. */

#define EPOLLET (1u << 31)

static int write_once_after_20ms(void *arg) {
    int fd = (int)(i64)arg;
    struct timespec pause = {0, 20 * 1000 * 1000};
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    CHECK(syscall3(NR_write, fd, "!", 1) == 1);
    return 0;
}

static int edge_triggered(void) {
    int epfd = (int)syscall1(NR_epoll_create1, 0);
    int fds[2];
    CHECK(epfd >= 0 && syscall2(NR_pipe2, (i64)fds, 0) == 0);
    struct epoll_event in = {EPOLLIN | EPOLLET, 0x1};
    CHECK(syscall4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, fds[0], (i64)&in) == 0);
    struct epoll_event got[4] = {0};

    CHECK(syscall3(NR_write, fds[1], "ab", 2) == 2);
    CHECK(syscall3(NR_write, fds[1], "cd", 2) == 2);
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 0, 0, 8) == 1);
    CHECK(got[0].events == EPOLLIN && got[0].data == 0x1);
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 0, 0, 8) == 0);
    char c;
    CHECK(syscall3(NR_read, fds[0], &c, 1) == 1 && c == 'a');
    /* Three bytes are left, but they are not news. */
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 10, 0, 8) == 0);

    /* New data wakes a blocked loop though the old is still there. */
    struct thread t = {0};
    spawn(&t, write_once_after_20ms, (void *)(i64)fds[1]);
    i64 start = monotonic_ns();
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, -1, 0, 8) == 1);
    CHECK(monotonic_ns() - start >= 20 * 1000 * 1000);
    CHECK(got[0].events == EPOLLIN);
    join(&t);
    char rest[8];
    CHECK(syscall3(NR_read, fds[0], rest, sizeof rest) == 4);
    CHECK(rest[0] == 'b' && rest[1] == 'c' && rest[2] == 'd' && rest[3] == '!');
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 0, 0, 8) == 0);

    /* The writer leaving is news, once. */
    CHECK(syscall1(NR_close, fds[1]) == 0);
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 0, 0, 8) == 1);
    CHECK(got[0].events == POLLHUP);
    CHECK(syscall6(NR_epoll_pwait, epfd, (i64)got, 4, 0, 0, 8) == 0);
    put("edges\n");
    return 0;
}

/* Writing to a pipe nobody reads fails with EPIPE when SIGPIPE is ignored,
 * and otherwise kills the process with SIGPIPE. */
static int broken_pipe(void) {
    int fds[2];
    CHECK(syscall2(NR_pipe2, (i64)fds, 0) == 0);
    CHECK(syscall1(NR_close, fds[0]) == 0);
    struct { u64 handler, flags, restorer, mask; } ignore = {SIG_IGN, 0, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGPIPE, (i64)&ignore, 0, 8) == 0);
    CHECK(syscall3(NR_write, fds[1], "x", 1) == -EPIPE);
    put("EPIPE\n");
    struct { u64 handler, flags, restorer, mask; } dfl = {0, 0, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGPIPE, (i64)&dfl, 0, 8) == 0);
    syscall3(NR_write, fds[1], "x", 1);
    put("survived SIGPIPE\n");
    return 1;
}

/* Unix sockets between threads: a stream socketpair carrying a large
 * stream, sequenced packets keeping their boundaries, a descriptor passed
 * with SCM_RIGHTS, and a named listener accepting a connection. */

#define NR_socket 198
#define NR_socketpair 199
#define NR_bind 200
#define NR_listen 201
#define NR_accept4 242
#define NR_connect 203
#define NR_sendmsg 211
#define NR_recvmsg 212
#define NR_shutdown 210
#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_SEQPACKET 5
#define SOCK_NONBLOCK 0x800
#define SOCK_CLOEXEC 0x80000
#define SOL_SOCKET 1
#define SCM_RIGHTS 1
#define SHUT_WR 1

struct iovec {
    void *base;
    u64 len;
};

struct msghdr {
    void *name;
    u32 namelen;
    struct iovec *iov;
    u64 iovlen;
    void *control;
    u64 controllen;
    int flags;
};

struct sockaddr_un {
    unsigned short family;
    char path[108];
};

static int packets_out(void *arg) {
    int fd = (int)(i64)arg;
    CHECK(syscall3(NR_write, fd, "one", 3) == 3);
    CHECK(syscall3(NR_write, fd, "three", 5) == 5);
    /* An eventfd holding 41 goes along with the last packet. */
    int efd = (int)syscall2(NR_eventfd2, 41, 0);
    CHECK(efd >= 0);
    struct { u64 len; int level, type; int fd; int pad; } cmsg = {20, SOL_SOCKET, SCM_RIGHTS, efd, 0};
    struct iovec iov = {"fd", 2};
    struct msghdr msg = {0, 0, &iov, 1, &cmsg, 24, 0};
    CHECK(syscall3(NR_sendmsg, fd, &msg, 0) == 2);
    CHECK(syscall1(NR_close, efd) == 0);
    CHECK(syscall2(NR_shutdown, fd, SHUT_WR) == 0);
    return 0;
}

static int connect_and_greet(void *arg) {
    const struct sockaddr_un *addr = arg;
    int fd = (int)syscall3(NR_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_connect, fd, addr, 2 + str_len(addr->path + 1) + 1) == 0);
    CHECK(syscall3(NR_write, fd, "hi", 2) == 2);
    CHECK(syscall1(NR_close, fd) == 0);
    return 0;
}

static int sockets(void) {
    /* A stream: the same check as for pipes, through a socket. */
    for (u64 i = 0; i < STREAM; i++) stream_data[i] = (u8)(i * 13 + i / 241);
    int sv[2];
    CHECK(syscall4(NR_socketpair, AF_UNIX, SOCK_STREAM, 0, (i64)sv) == 0);
    struct thread t = {0};
    spawn(&t, stream_out, (void *)(i64)sv[0]);
    static u8 got[STREAM];
    u64 total = 0;
    i64 n;
    while ((n = syscall3(NR_read, sv[1], got + total, STREAM - total)) > 0) total += (u64)n;
    CHECK(n == 0);
    join(&t);
    CHECK(total == STREAM);
    for (u64 i = 0; i < STREAM; i++) CHECK(got[i] == stream_data[i]);
    CHECK(syscall1(NR_close, sv[1]) == 0);

    /* Packets, read as they were written, and a descriptor with one. */
    CHECK(syscall4(NR_socketpair, AF_UNIX, SOCK_SEQPACKET, 0, (i64)sv) == 0);
    spawn(&t, packets_out, (void *)(i64)sv[0]);
    char buf[16];
    CHECK(syscall3(NR_read, sv[1], buf, sizeof buf) == 3);
    CHECK(syscall3(NR_read, sv[1], buf, 2) == 2); /* "three" cut short */
    struct { u64 len; int level, type; int fd; int pad; } cmsg = {0};
    struct iovec iov = {buf, sizeof buf};
    struct msghdr msg = {0, 0, &iov, 1, &cmsg, sizeof cmsg, 0};
    CHECK(syscall3(NR_recvmsg, sv[1], &msg, 0) == 2);
    CHECK(cmsg.len == 20 && cmsg.level == SOL_SOCKET && cmsg.type == SCM_RIGHTS);
    u64 count = 0;
    CHECK(syscall3(NR_read, cmsg.fd, &count, 8) == 8 && count == 41);
    CHECK(syscall3(NR_read, sv[1], buf, sizeof buf) == 0); /* shut down */
    join(&t);
    CHECK(syscall1(NR_close, sv[0]) == 0);
    CHECK(syscall1(NR_close, sv[1]) == 0);

    /* A listener with an abstract name; accept waits for the client. */
    static struct sockaddr_un addr = {AF_UNIX, "\0budwood-test"};
    int listener = (int)syscall3(NR_socket, AF_UNIX, SOCK_STREAM, 0);
    CHECK(syscall3(NR_bind, listener, &addr, 2 + 1 + 12) == 0);
    CHECK(syscall2(NR_listen, listener, 4) == 0);
    spawn(&t, connect_and_greet, &addr);
    int conn = (int)syscall4(NR_accept4, listener, 0, 0, SOCK_CLOEXEC);
    CHECK(conn >= 0);
    CHECK(syscall3(NR_read, conn, buf, sizeof buf) == 2 && buf[0] == 'h' && buf[1] == 'i');
    CHECK(syscall3(NR_read, conn, buf, sizeof buf) == 0);
    join(&t);
    put("sockets\n");
    return 0;
}

/* A log record sent the way liblog sends one to logd. */
static int logd(void) {
    int fd = (int)syscall3(NR_socket, AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    static struct sockaddr_un addr = {AF_UNIX, "/dev/socket/logdw"};
    CHECK(syscall3(NR_connect, fd, &addr, sizeof addr) == 0);
    u8 header[11] = {0 /* main */, 7, 0};
    u8 priority = 4; /* info */
    struct iovec iov[4] = {{header, 11}, {&priority, 1}, {"budwood", 8}, {"hello\nlogd", 11}};
    CHECK(syscall3(NR_writev, fd, iov, 4) == 11 + 1 + 8 + 11);
    put("logged\n");
    return 0;
}

/* A signal handler interrupting a blocked call: with SA_RESTART the call
 * goes on and gets what it waited for; without it, it fails with EINTR. */

#define SA_RESTART 0x10000000

static void install_usr1_with(u64 flags) {
    struct { void (*h)(int, void *, void *); u64 flags; void *restorer; u64 mask; } act = {
        on_usr1, SA_SIGINFO | flags, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGUSR1, (i64)&act, 0, 8) == 0);
}

struct interrupter {
    u32 target;
    int fd;          /* written to after the signal, unless -1 */
    volatile u32 *word; /* else set to 1 and woken */
};

static int signal_then_finish(void *arg) {
    struct interrupter *it = arg;
    struct timespec pause = {0, 20 * 1000 * 1000};
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    CHECK(syscall3(NR_tgkill, syscall0(NR_getpid), it->target, SIGUSR1) == 0);
    CHECK(syscall2(NR_nanosleep, (i64)&pause, 0) == 0);
    if (it->fd >= 0) {
        CHECK(syscall3(NR_write, it->fd, "x", 1) == 1);
    } else {
        *it->word = 1;
        syscall6(NR_futex, (i64)it->word, FUTEX_WAKE | FUTEX_PRIVATE, 1, 0, 0, 0);
    }
    return 0;
}

static int restart(void) {
    u32 me = (u32)syscall0(NR_gettid);
    int fds[2];
    CHECK(syscall2(NR_pipe2, (i64)fds, 0) == 0);
    struct interrupter it = {me, fds[1], 0};
    struct thread t = {0};
    char c = 0;

    install_usr1_with(SA_RESTART);
    handled_on = 0;
    spawn(&t, signal_then_finish, &it);
    CHECK(syscall3(NR_read, fds[0], &c, 1) == 1 && c == 'x');
    CHECK(handled_on == me);
    join(&t);

    install_usr1_with(0);
    handled_on = 0;
    spawn(&t, signal_then_finish, &it);
    CHECK(syscall3(NR_read, fds[0], &c, 1) == -EINTR);
    CHECK(handled_on == me);
    join(&t);
    CHECK(syscall3(NR_read, fds[0], &c, 1) == 1);

    /* A futex wait goes on too, until the wake. */
    static volatile u32 word;
    install_usr1_with(SA_RESTART);
    handled_on = 0;
    struct interrupter waker = {me, -1, &word};
    spawn(&t, signal_then_finish, &waker);
    i64 r = syscall6(NR_futex, (i64)&word, FUTEX_WAIT | FUTEX_PRIVATE, 0, 0, 0, 0);
    CHECK(r == 0 || r == -11 /* EAGAIN: the word changed before it waited again */);
    CHECK(handled_on == me && word == 1);
    join(&t);
    put("restarted\n");
    return 0;
}

/* userfaultfd, both ways: in SIGBUS mode, as ART's compacting collector
 * uses it, with a handler that fills each page in; and in the classic mode,
 * with a thread that reads fault messages and fills pages while the
 * faulting thread waits. */

#define NR_ioctl 29
#define NR_fcntl 25
#define F_GETFL 3
#define F_SETFL 4
#define EAGAIN 11
#define NR_mremap 216
#define NR_userfaultfd 282
#define SIGBUS 7
#define BUS_ADRERR 2
#define O_NONBLOCK 04000
#define O_CLOEXEC 02000000
#define UFFD_USER_MODE_ONLY 1
#define UFFD_API 0xaa
#define UFFD_FEATURE_SIGBUS (1 << 7)
#define UFFD_FEATURE_THREAD_ID (1 << 8)
#define UFFDIO_API 0xc018aa3f
#define UFFDIO_REGISTER 0xc020aa00
#define UFFDIO_UNREGISTER 0x8010aa01
#define UFFDIO_COPY 0xc028aa03
#define UFFDIO_REGISTER_MODE_MISSING 1
#define UFFD_EVENT_PAGEFAULT 0x12
#define UFFD_PAGEFAULT_FLAG_WRITE 1
#define MREMAP_MAYMOVE 1
#define MREMAP_FIXED 2
#define MREMAP_DONTUNMAP 4
#define UFFD_PAGES 4

static i64 new_uffd(u64 flags, u64 features) {
    i64 fd = syscall1(NR_userfaultfd, flags);
    CHECK(fd >= 0);
    u64 api[3] = {UFFD_API, features, 0};
    CHECK(syscall3(NR_ioctl, fd, UFFDIO_API, (i64)api) == 0);
    CHECK(api[1] & UFFD_FEATURE_SIGBUS);
    return fd;
}

static void uffd_register(i64 fd, u64 start, u64 len) {
    u64 reg[4] = {start, len, UFFDIO_REGISTER_MODE_MISSING, 0};
    CHECK(syscall3(NR_ioctl, fd, UFFDIO_REGISTER, (i64)reg) == 0);
}

static void uffd_copy(i64 fd, u64 dst, u64 src) {
    u64 copy[5] = {dst, src, PAGE, 0, 0};
    CHECK(syscall3(NR_ioctl, fd, UFFDIO_COPY, (i64)copy) == 0);
    CHECK(copy[4] == PAGE);
}

static i64 sigbus_uffd;
static u64 heap, from_space;
static volatile u64 sigbus_count;

/* Fills the faulting page from where its contents moved, as ART does. */
static void on_sigbus(int sig, void *info, void *uc) {
    (void)uc;
    CHECK(sig == SIGBUS);
    CHECK(*(i32 *)((u8 *)info + 8) == BUS_ADRERR);
    u64 addr = *(u64 *)((u8 *)info + 16);
    CHECK(addr >= heap && addr < heap + UFFD_PAGES * PAGE);
    u64 page = addr & ~(PAGE - 1);
    uffd_copy(sigbus_uffd, page, from_space + (page - heap));
    sigbus_count++;
}

static i64 blocking_uffd;
static u64 lazy, filler;
static volatile u64 fault_flags[2];

static int serve_faults(void *arg) {
    (void)arg;
    for (int i = 0; i < 2; i++) {
        u64 msg[4 * 4] = {0};
        /* Blocks until the main thread faults. Then, given time to fault
         * again if it were not asleep, there is still one message. */
        CHECK(syscall3(NR_read, blocking_uffd, (i64)msg, 32) == 32);
        struct timespec nap = {0, 20 * 1000 * 1000};
        CHECK(syscall2(NR_nanosleep, (i64)&nap, 0) == 0);
        i64 fl = syscall3(NR_fcntl, blocking_uffd, F_GETFL, 0);
        CHECK(syscall3(NR_fcntl, blocking_uffd, F_SETFL, fl | O_NONBLOCK) == 0);
        CHECK(syscall3(NR_read, blocking_uffd, (i64)(msg + 4), sizeof msg - 32) == -EAGAIN);
        CHECK(syscall3(NR_fcntl, blocking_uffd, F_SETFL, fl) == 0);
        CHECK((msg[0] & 0xff) == UFFD_EVENT_PAGEFAULT);
        CHECK((u32)msg[3] != 0); /* the faulting thread */
        u64 page = msg[2];
        CHECK(page == lazy + (u64)i * PAGE);
        fault_flags[i] = msg[1];
        memset((void *)filler, 0x30 + i, PAGE);
        uffd_copy(blocking_uffd, page, filler);
    }
    return 0;
}

static int userfaults(void) {
    /* SIGBUS mode. The heap's pages move away and come back on touch. */
    sigbus_uffd = new_uffd(O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY, UFFD_FEATURE_SIGBUS);
    heap = (u64)sys_mmap(0, UFFD_PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    from_space = (u64)sys_mmap(0, UFFD_PAGES * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
    for (u64 i = 0; i < UFFD_PAGES; i++) ((volatile u8 *)heap)[i * PAGE] = (u8)(i + 1);
    u64 moved = (u64)syscall6(NR_mremap, heap, UFFD_PAGES * PAGE, UFFD_PAGES * PAGE,
                              MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, from_space, 0);
    CHECK(moved == from_space);
    uffd_register(sigbus_uffd, heap, UFFD_PAGES * PAGE);
    struct { void (*h)(int, void *, void *); u64 flags; void *restorer; u64 mask; } act = {
        on_sigbus, SA_SIGINFO, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, SIGBUS, (i64)&act, 0, 8) == 0);
    for (u64 i = 0; i < UFFD_PAGES; i++) CHECK(((volatile u8 *)heap)[i * PAGE] == (u8)(i + 1));
    CHECK(sigbus_count == UFFD_PAGES);
    CHECK(((volatile u8 *)heap)[1] == 0);
    CHECK(sigbus_count == UFFD_PAGES);
    /* A system call cannot wait for a missing page. */
    CHECK(syscall3(NR_madvise, heap, PAGE, MADV_DONTNEED) == 0);
    CHECK(syscall1(NR_uname, heap) == -EFAULT);
    u64 range[2] = {heap, UFFD_PAGES * PAGE};
    CHECK(syscall3(NR_ioctl, sigbus_uffd, UFFDIO_UNREGISTER, (i64)range) == 0);
    CHECK(((volatile u8 *)heap)[0] == 0);
    CHECK(sigbus_count == UFFD_PAGES);

    /* The classic mode: this thread waits while another fills its pages. */
    blocking_uffd = new_uffd(O_CLOEXEC, UFFD_FEATURE_THREAD_ID);
    lazy = (u64)sys_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    filler = (u64)sys_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    uffd_register(blocking_uffd, lazy, 2 * PAGE);
    struct thread t = {0};
    spawn(&t, serve_faults, 0);
    CHECK(((volatile u8 *)lazy)[5] == 0x30);
    ((volatile u8 *)lazy)[PAGE + 5] = 9;
    CHECK(((volatile u8 *)lazy)[PAGE + 5] == 9 && ((volatile u8 *)lazy)[PAGE] == 0x31);
    join(&t);
    CHECK(fault_flags[0] == 0 && fault_flags[1] == UFFD_PAGEFAULT_FLAG_WRITE);
    put("userfaults handled\n");
    return 0;
}

#define MANY_THREADS 80
#define SPINNERS 24

static volatile u32 many_ready;
static volatile u32 many_go;
static volatile u32 many_done;

static int many_worker(void *arg) {
    (void)arg;
    __atomic_fetch_add(&many_ready, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&many_go, __ATOMIC_ACQUIRE) == 0) {
        futex(&many_go, FUTEX_WAIT, 0);
    }
    __atomic_fetch_add(&many_done, 1, __ATOMIC_RELAXED);
    return 0;
}

static volatile u32 spinners_entered;
static volatile u32 spinners_stop;

static int pure_spinner(void *arg) {
    (void)arg;
    __atomic_fetch_add(&spinners_entered, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&spinners_stop, __ATOMIC_ACQUIRE) == 0) {
        /* Pure EL0 spin with no syscalls: relies on M:N preemption. */
    }
    return 0;
}

static int many_threads(void) {
    /* Part 1: 80 concurrent threads (above the 64-vCPU HVF cap) park on a
     * futex, wake together, and join cleanly. */
    struct thread workers[MANY_THREADS] = {0};
    for (int i = 0; i < MANY_THREADS; i++) spawn(&workers[i], many_worker, 0);
    while (__atomic_load_n(&many_ready, __ATOMIC_ACQUIRE) < MANY_THREADS) {
        syscall0(NR_sched_yield);
    }
    __atomic_store_n(&many_go, 1, __ATOMIC_RELEASE);
    CHECK(futex(&many_go, FUTEX_WAKE, MANY_THREADS) >= 0);
    for (int i = 0; i < MANY_THREADS; i++) join(&workers[i]);
    CHECK(many_done == MANY_THREADS);

    /* Part 2: 24 pure-EL0 spinning threads must all make progress via
     * preemption even when they outnumber the worker vCPU pool. */
    struct thread spinners[SPINNERS] = {0};
    for (int i = 0; i < SPINNERS; i++) spawn(&spinners[i], pure_spinner, 0);
    while (__atomic_load_n(&spinners_entered, __ATOMIC_ACQUIRE) < SPINNERS) {
        /* Wait for every spinner to be scheduled onto a vCPU. */
    }
    __atomic_store_n(&spinners_stop, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < SPINNERS; i++) join(&spinners[i]);

    put("many threads done\n");
    return 0;
}

#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3
#define COUNTED 24
#define COUNTINGS 300

static u64 cpu_time(int clock) {
    struct timespec now = {0};
    CHECK(syscall2(NR_clock_gettime, clock, (i64)&now) == 0);
    return (u64)now.sec * NSEC + (u64)now.nsec;
}

static volatile u64 counted_by_all;

static int counted(void *arg) {
    (void)arg;
    u64 before = 0, all = 0;
    u64 start = cpu_time(CLOCK_MONOTONIC);
    for (int i = 0; i < COUNTINGS; i++) {
        for (volatile int spun = 0; spun < 2000; spun++) {}
        /* Another thread runs on this CPU then, and this one maybe on another. */
        struct timespec nap = {0, 20 * 1000};
        syscall2(NR_nanosleep, (i64)&nap, 0);
        u64 own = cpu_time(CLOCK_THREAD_CPUTIME_ID);
        u64 now = cpu_time(CLOCK_PROCESS_CPUTIME_ID);
        CHECK(own > before && now > all && now >= own);
        before = own;
        all = now;
    }
    /* Not the time of others. */
    CHECK(before <= cpu_time(CLOCK_MONOTONIC) - start);
    __atomic_fetch_add(&counted_by_all, before, __ATOMIC_RELAXED);
    return 0;
}

/* A thread's CPU time only grows, and is its own, on whichever CPU it runs. */
static int cpu_times(void) {
    struct thread threads[COUNTED] = {0};
    for (int i = 0; i < COUNTED; i++) spawn(&threads[i], counted, 0);
    for (int i = 0; i < COUNTED; i++) join(&threads[i]);
    CHECK(cpu_time(CLOCK_PROCESS_CPUTIME_ID) >= counted_by_all);
    put("counted apart\n");
    return 0;
}

#define NR_membarrier 283
#define MEMBARRIER_CMD_GLOBAL 1
#define MEMBARRIER_CMD_PRIVATE_EXPEDITED (1 << 3)
#define MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED (1 << 4)
#define MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE (1 << 5)
#define MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE (1 << 6)

static volatile u32 mb_running;
static volatile u32 mb_stop;

static int mb_spinner(void *arg) {
    (void)arg;
    __atomic_fetch_add(&mb_running, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&mb_stop, __ATOMIC_ACQUIRE) == 0) {
        /* Pure EL0 spin: must be kicked out of guest mode by membarrier. */
    }
    return 0;
}

static int mb_caller(void *arg) {
    (void)arg;
    for (int i = 0; i < 50; i++) {
        CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0) == 0);
        CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0) == 0);
    }
    return 0;
}

static int membarrier_test(void) {
    /* Must fail with EPERM before registering. */
    CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0) == -EPERM);
    CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0) == -EPERM);
    CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0) == 0);
    CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0) == -EPERM);
    CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE, 0) == 0);

    /* Kick two spinning threads and also race two concurrent membarrier callers. */
    struct thread spin[2] = {0};
    spawn(&spin[0], mb_spinner, 0);
    spawn(&spin[1], mb_spinner, 0);
    while (__atomic_load_n(&mb_running, __ATOMIC_ACQUIRE) < 2) {
        syscall0(NR_sched_yield);
    }
    struct thread caller = {0};
    spawn(&caller, mb_caller, 0);
    for (int i = 0; i < 50; i++) {
        CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_GLOBAL, 0) == 0);
        CHECK(syscall2(NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0) == 0);
    }
    join(&caller);
    __atomic_store_n(&mb_stop, 1, __ATOMIC_RELEASE);
    join(&spin[0]);
    join(&spin[1]);

    put("membarrier ok\n");
    return 0;
}

static int bind_dev_socket(void) {
    i64 fd = syscall3(NR_socket, AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_un addr = {AF_UNIX, "/dev/socket/budwood_test"};
    CHECK(syscall3(NR_bind, fd, &addr, 2 + str_len(addr.path) + 1) == 0);
    CHECK(syscall2(NR_listen, fd, 1) == 0);
    CHECK(syscall1(NR_close, fd) == 0);
    put("bound\n");
    return 0;
}

#define NR_getsockopt 209
#define SO_TYPE 3
#define F_GETFD 1

/* The descriptor in environment variable `key`, as Android's
 * android_get_control_socket reads it. */
static i64 control_socket(char **envp, const char *key) {
    for (char **e = envp; *e; e++) {
        if (!starts_with(*e, key)) continue;
        const char *value = *e + str_len(key);
        if (*value != '=') continue;
        i64 fd = 0;
        for (value++; *value; value++) {
            CHECK(*value >= '0' && *value <= '9');
            fd = fd * 10 + (*value - '0');
        }
        return fd;
    }
    return -1;
}

static i64 socket_type(i64 fd) {
    int type = 0;
    u32 len = sizeof type;
    CHECK(syscall6(NR_getsockopt, fd, SOL_SOCKET, SO_TYPE, (i64)&type, (i64)&len, 0) == 0);
    return type;
}

/* Run with --socket zygote --socket usap_pool_primary:seqpacket: both are
 * open without close-on-exec, and Zygote's is reached at its path. */
static int init_sockets(char **envp) {
    i64 zygote = control_socket(envp, "ANDROID_SOCKET_zygote");
    i64 pool = control_socket(envp, "ANDROID_SOCKET_usap_pool_primary");
    CHECK(zygote > 2 && pool > 2 && zygote != pool);
    CHECK(syscall2(NR_fcntl, zygote, F_GETFD) == 0);
    CHECK(syscall2(NR_fcntl, pool, F_GETFD) == 0);
    CHECK(socket_type(zygote) == SOCK_STREAM);
    CHECK(socket_type(pool) == SOCK_SEQPACKET);
    CHECK(syscall2(NR_listen, zygote, 8) == 0);
    i64 client = syscall3(NR_socket, AF_UNIX, SOCK_STREAM, 0);
    CHECK(client >= 0);
    struct sockaddr_un addr = {AF_UNIX, "/dev/socket/zygote"};
    CHECK(syscall3(NR_connect, client, &addr, 2 + str_len(addr.path) + 1) == 0);
    i64 accepted = syscall4(NR_accept4, zygote, 0, 0, 0);
    CHECK(accepted > 0);
    CHECK(syscall3(NR_write, client, "hi", 2) == 2);
    char buf[2];
    CHECK(syscall3(NR_read, accepted, buf, 2) == 2 && buf[0] == 'h');
    put("init sockets ok\n");
    return 0;
}

/* A thread writes to pages it shares with its parent process since a fork,
 * which gives it copies, while others have the kernel write to the same
 * pages. None of them may go on reading the page it had before. */

#define NR_wait4 260
#define FORK_SIGCHLD 17
#define COPIED_PAGES 256
#define COPIED_ROUNDS 20
#define COPIED_READERS 3

static u8 *copied;
static volatile u32 copied_at[COPIED_READERS + 1];

/* Waits until every thread is at page `page`. */
static void meet(u64 who, u32 page) {
    __atomic_store_n(&copied_at[who], page + 1, __ATOMIC_RELEASE);
    for (int i = 0; i <= COPIED_READERS; i++) {
        while (__atomic_load_n(&copied_at[i], __ATOMIC_ACQUIRE) < page + 1) {
            __asm__ volatile("yield");
        }
    }
}

static int copy_pages(void *arg) {
    u64 who = (u64)arg;
    int fds[2];
    CHECK(syscall2(NR_pipe2, fds, 0) == 0);
    for (u32 page = 0; page < COPIED_PAGES; page++) {
        volatile u64 *word = (volatile u64 *)(copied + page * PAGE) + 8 * who;
        u64 value = 1 + page + ((u64)who << 32);
        if (who != 0) CHECK(syscall3(NR_write, fds[1], &value, 8) == 8);
        CHECK(*word == 0);
        meet(who, page);
        if (who == 0) {
            *word = value;
        } else {
            CHECK(syscall3(NR_read, fds[0], word, 8) == 8);
        }
        CHECK(*word == value);
    }
    CHECK(syscall1(NR_close, fds[0]) == 0 && syscall1(NR_close, fds[1]) == 0);
    return 0;
}

static int copied_pages(void) {
    i64 memory = sys_mmap(0, COPIED_PAGES * PAGE, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS);
    CHECK(memory > 0);
    copied = (u8 *)memory;
    for (u32 page = 0; page < COPIED_PAGES; page++) copied[page * PAGE + PAGE - 1] = 1;
    for (int round = 0; round < COPIED_ROUNDS; round++) {
        i64 pid = syscall5(NR_clone, FORK_SIGCHLD, 0, 0, 0, 0);
        CHECK(pid >= 0);
        if (pid == 0) {
            struct thread threads[COPIED_READERS + 1] = {0};
            for (u64 i = 0; i <= COPIED_READERS; i++) spawn(&threads[i], copy_pages, (void *)i);
            for (int i = 0; i <= COPIED_READERS; i++) join(&threads[i]);
            exit_group(0);
        }
        int status = -1;
        CHECK(syscall4(NR_wait4, pid, &status, 0, 0) == pid);
        CHECK(status == 0);
    }
    put("copied pages\n");
    return 0;
}

/* /proc/self/task has a folder for each live thread, and no other. */

#define LISTED 3

static volatile u32 released;

static int await_release(void *arg) {
    (void)arg;
    while (released == 0) futex(&released, FUTEX_WAIT, 0);
    return 0;
}

/* How many threads the folder has, and in `sum` all their IDs added up. */
static int list_threads(u64 *sum) {
    char buf[1024] = {0};
    int found = 0;
    *sum = 0;
    i64 fd = syscall4(56 /* openat */, -100, "/proc/self/task/", 040000 /* O_DIRECTORY */, 0);
    CHECK(fd >= 0);
    i64 n = syscall3(61 /* getdents64 */, fd, buf, sizeof buf);
    CHECK(n > 0);
    for (i64 at = 0; at < n; at += *(unsigned short *)(buf + at + 16)) {
        const char *name = buf + at + 19;
        if (*name == '.') continue;
        CHECK(buf[at + 18] == 4 /* DT_DIR */);
        u64 id = 0;
        for (; *name; name++) id = id * 10 + (u64)(*name - '0');
        *sum += id;
        found++;
    }
    CHECK(syscall3(61, fd, buf, sizeof buf) == 0);
    CHECK(syscall1(NR_close, fd) == 0);
    return found;
}

static int listed(void) {
    u64 sum = 0, expected = (u64)syscall0(NR_getpid);
    CHECK(list_threads(&sum) == 1 && sum == expected);
    struct thread threads[LISTED] = {0};
    for (int i = 0; i < LISTED; i++) {
        spawn(&threads[i], await_release, 0);
        expected += threads[i].tid;
    }
    CHECK(list_threads(&sum) == 1 + LISTED && sum == expected);
    released = 1;
    futex(&released, FUTEX_WAKE, LISTED);
    for (int i = 0; i < LISTED; i++) join(&threads[i]);
    CHECK(list_threads(&sum) == 1 && sum == (u64)syscall0(NR_getpid));
    put("listed\n");
    return 0;
}

/* Its input is /dev/null, which is ready at once, for whoever waits forever. */
static int polls_input(void) {
    struct {
        int fd;
        short events, revents;
    } entry = {0, POLLIN, 0};
    CHECK(syscall4(NR_ppoll, (i64)&entry, 1, 0, 0) == 1);
    CHECK(entry.revents == POLLIN);
    put("ready\n");
    return 0;
}

/* Many more threads than there are CPUs yield over and over, and count how
 * often all of them do in between: each that waits goes before one that yields
 * goes again. If that one keeps its CPU, only those on the others get to. How
 * long any of it takes, as on a busy host, does not matter. */

#define YIELD_THREADS 128
#define YIELDS 200

static volatile u32 yields, begun, finished, too_soon;

static u32 yield_once(void) {
    u32 before = __atomic_fetch_add(&yields, 1, __ATOMIC_RELAXED);
    syscall0(NR_sched_yield);
    return before;
}

static int yields_often(void *arg) {
    (void)arg;
    u32 soon = 0;
    __atomic_fetch_add(&begun, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&begun, __ATOMIC_ACQUIRE) < YIELD_THREADS) yield_once();
    u32 last = yield_once();
    for (u32 i = 0; i < YIELDS; i++) {
        u32 now = yield_once();
        soon += now - last < YIELD_THREADS / 2;
        last = now;
    }
    __atomic_fetch_add(&too_soon, soon, __ATOMIC_RELAXED);
    /* The others count on it until they are done too. */
    __atomic_fetch_add(&finished, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&finished, __ATOMIC_ACQUIRE) < YIELD_THREADS) yield_once();
    return 0;
}

static int yielding(void) {
    static struct thread threads[YIELD_THREADS];
    for (u64 i = 0; i < YIELD_THREADS; i++) spawn(&threads[i], yields_often, 0);
    for (u64 i = 0; i < YIELD_THREADS; i++) join(&threads[i]);
    put_dec(too_soon * 100 / (YIELD_THREADS * YIELDS));
    put("% too soon\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    CHECK(argc == 2);
    const char *what = argv[1];
    if (str_eq(what, "counting")) return counting();
    if (str_eq(what, "ping-pong")) return ping_pong();
    if (str_eq(what, "registers")) return registers();
    if (str_eq(what, "exit-group")) return exit_group_stops_everyone();
    if (str_eq(what, "kill-thread")) return kill_thread();
    if (str_eq(what, "main-exits-first")) return main_thread_exits_first();
    if (str_eq(what, "discard-race")) return discard_race();
    if (str_eq(what, "signal-catcher")) return signal_catcher();
    if (str_eq(what, "requeue")) return requeue();
    if (str_eq(what, "owned-mutex")) return owned_mutex();
    if (str_eq(what, "signal-threads")) return signal_threads();
    if (str_eq(what, "sleeps")) return sleeps();
    if (str_eq(what, "pipes")) return pipes();
    if (str_eq(what, "own-files")) return own_files();
    if (str_eq(what, "traced")) return traced();
    if (str_eq(what, "looper")) return looper();
    if (str_eq(what, "polls-input")) return polls_input();
    if (str_eq(what, "edge-triggered")) return edge_triggered();
    if (str_eq(what, "broken-pipe")) return broken_pipe();
    if (str_eq(what, "sockets")) return sockets();
    if (str_eq(what, "logd")) return logd();
    if (str_eq(what, "restart")) return restart();
    if (str_eq(what, "userfaultfd")) return userfaults();
    if (str_eq(what, "many-threads")) return many_threads();
    if (str_eq(what, "cpu-times")) return cpu_times();
    if (str_eq(what, "yielding")) return yielding();
    if (str_eq(what, "membarrier")) return membarrier_test();
    if (str_eq(what, "bind-dev-socket")) return bind_dev_socket();
    if (str_eq(what, "copied-pages")) return copied_pages();
    if (str_eq(what, "listed")) return listed();
    if (str_eq(what, "init-sockets")) return init_sockets(envp);
    put_fd(2, "unknown scenario\n");
    return 2;
}
