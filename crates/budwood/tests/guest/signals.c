/*
 * Signal handlers, the way Bionic and ART use them: no sa_restorer (the
 * kernel's trampoline returns), SA_SIGINFO handlers that read and change
 * the interrupted context, and SA_ONSTACK on an alternate stack.
 * argv[1] picks the scenario.
 */
#include "rt.h"

#define NR_sigaltstack 132
#define NR_rt_sigaction 134
#define NR_rt_sigprocmask 135
#define NR_tgkill 131
#define NR_kill 129
#define NR_rt_sigsuspend 133
#define NR_nanosleep 101
#define NR_clone 220
#define NR_wait4 260
#define NR_prctl 167
#define NR_getuid 174
#define NR_getgid 176

#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGCHLD 17
#define SIGSYS 31
#define SIGWINCH 28
#define EINTR 4
#define SA_SIGINFO 4
#define SA_ONSTACK 0x08000000
#define SI_TKILL (-6)
#define SEGV_MAPERR 1

struct kernel_sigaction {
    void (*handler)(int, void *, void *);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

/* Fields of the frame the handler gets (see arch/arm64 ucontext). */
#define SI_CODE(info) (*(i32 *)((u8 *)(info) + 8))
#define SI_PID(info) (*(i32 *)((u8 *)(info) + 16))
#define SI_ADDR(info) (*(u64 *)((u8 *)(info) + 16))
#define MCONTEXT(uc) ((u8 *)(uc) + 176)
#define UC_FAULT_ADDRESS(uc) (*(u64 *)MCONTEXT(uc))
#define UC_X(uc, n) (((u64 *)(MCONTEXT(uc) + 8))[n])
#define UC_SP(uc) (*(u64 *)(MCONTEXT(uc) + 256))
#define UC_PC(uc) (*(u64 *)(MCONTEXT(uc) + 264))
#define UC_PSTATE(uc) (*(u64 *)(MCONTEXT(uc) + 272))

static void install(int sig, void (*handler)(int, void *, void *), u64 flags) {
    struct kernel_sigaction act = {handler, flags | SA_SIGINFO, 0, 0};
    CHECK(syscall4(NR_rt_sigaction, sig, (i64)&act, 0, 8) == 0);
}

static u64 blocked_now(void) {
    u64 mask = 0;
    CHECK(syscall4(NR_rt_sigprocmask, 0, 0, (i64)&mask, 8) == 0);
    return mask;
}

static void raise_self(int sig) {
    i64 pid = syscall0(NR_getpid);
    CHECK(syscall3(NR_tgkill, pid, syscall0(NR_gettid), sig) == 0);
}

/* A handler runs after the call that sent the signal, and the program then
 * continues with every register as it was, caller-saved ones included. */

static volatile int handled;
static volatile u64 mask_in_handler;

static __attribute__((noinline)) void trash_registers(void) {
    __asm__ volatile("mov x9, #0xbad\n mov x10, x9\n mov x15, x9\n fmov d0, x9\n fmov d7, x9\n"
                     "msr nzcv, xzr"
                     :
                     :
                     : "x9", "x10", "x15", "v0", "v7", "cc");
}

static void on_usr1(int sig, void *info, void *uc) {
    (void)uc;
    CHECK(sig == SIGUSR1);
    CHECK(SI_CODE(info) == SI_TKILL);
    CHECK(SI_PID(info) == syscall0(NR_getpid));
    mask_in_handler = blocked_now();
    trash_registers();
    handled++;
}

static int handler(void) {
    install(SIGUSR1, on_usr1, 0);
    u64 out[7];
    i64 pid = syscall0(NR_getpid), tid = syscall0(NR_gettid);
    register i64 x0 __asm__("x0") = pid;
    register i64 x1 __asm__("x1") = tid;
    register i64 x2 __asm__("x2") = SIGUSR1;
    register u64 *x20 __asm__("x20") = out;
    __asm__ volatile("mov x9, #0x909\n mov x10, #0x1010\n mov x15, #0x1515\n"
                     "fmov d0, x9\n fmov d7, x15\n"
                     "mov x11, #0x60000000\n msr nzcv, x11\n" /* Z and C */
                     "mov x8, #131\n svc #0\n"                /* tgkill: the handler runs */
                     "str x9, [x20]\n str x10, [x20, #8]\n str x15, [x20, #16]\n"
                     "fmov x11, d0\n str x11, [x20, #24]\n fmov x11, d7\n str x11, [x20, #32]\n"
                     "mrs x11, nzcv\n str x11, [x20, #40]\n str x0, [x20, #48]"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x20)
                     : "x8", "x9", "x10", "x11", "x15", "v0", "v7", "cc", "memory");
    CHECK(handled == 1);
    CHECK(mask_in_handler == 1UL << (SIGUSR1 - 1));
    CHECK(blocked_now() == 0);
    CHECK(out[0] == 0x909 && out[1] == 0x1010 && out[2] == 0x1515);
    CHECK(out[3] == 0x909 && out[4] == 0x1515);
    CHECK(out[5] == 0x60000000);
    CHECK(out[6] == 0); /* tgkill's result */
    put("handled\n");
    return 0;
}

/* ART's implicit null checks: a load through a null pointer faults, and
 * the handler moves the context past it with a value of its choosing. */

#define NULL_CHECKS 1000

static int faults_seen;

static void on_segv_skip(int sig, void *info, void *uc) {
    CHECK(sig == SIGSEGV);
    CHECK(SI_CODE(info) == SEGV_MAPERR);
    CHECK(SI_ADDR(info) == 0x18);
    CHECK(UC_FAULT_ADDRESS(uc) == 0x18);
    CHECK(UC_X(uc, 1) == 0x10);
    UC_X(uc, 0) = 0x5eed;
    UC_PC(uc) += 4;
    faults_seen++;
}

static int null_checks(void) {
    install(SIGSEGV, on_segv_skip, 0);
    for (int i = 0; i < NULL_CHECKS; i++) {
        register u64 x0 __asm__("x0") = 0;
        register u64 x1 __asm__("x1") = 0x10;
        __asm__ volatile("ldr x0, [x1, #8]" : "+r"(x0) : "r"(x1) : "memory");
        CHECK(x0 == 0x5eed);
    }
    CHECK(faults_seen == NULL_CHECKS);
    put("null checks done\n");
    return 0;
}

/* Stack overflow, caught on the alternate stack: the handler cannot run on
 * the exhausted stack, so it needs SA_ONSTACK. It resumes the program
 * elsewhere, with a good stack pointer. */

#define ALT_SIZE (64 * 1024)

static u8 *alt;
static u64 good_sp;

static void recovered(void) {
    put("recovered from stack overflow\n");
    exit_group(0);
}

static void on_overflow(int sig, void *info, void *uc) {
    (void)info;
    u8 here;
    CHECK(sig == SIGSEGV);
    CHECK(&here > alt && &here < alt + ALT_SIZE);
    UC_SP(uc) = good_sp;
    UC_PC(uc) = (u64)recovered;
}

static __attribute__((noinline)) int recurse(int n) {
    volatile u8 frame[4096];
    frame[0] = (u8)n;
    if (n < 0) return 0; /* never: keeps the recursion well-formed */
    return recurse(n + 1) + frame[0];
}

static int stack_overflow(void) {
    alt = (u8 *)sys_mmap(0, ALT_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    struct { u64 sp; i32 flags; i32 pad; u64 size; } ss = {(u64)alt, 0, 0, ALT_SIZE};
    CHECK(syscall2(NR_sigaltstack, (i64)&ss, 0) == 0);
    install(SIGSEGV, on_overflow, SA_ONSTACK);
    __asm__ volatile("mov %0, sp" : "=r"(good_sp));
    good_sp = (good_sp - 1024) & ~15UL;
    return recurse(0);
}

/* A handler that makes its context privileged: returning to it is refused,
 * and with SIGSEGV's default action the process dies. */

static void on_usr1_escalate(int sig, void *info, void *uc) {
    (void)sig;
    (void)info;
    UC_PSTATE(uc) = 0x5; /* EL1h */
}

static int bad_return(void) {
    install(SIGUSR1, on_usr1_escalate, 0);
    raise_self(SIGUSR1);
    put("returned to EL1\n");
    return 1;
}

/* rt_sigsuspend waits with its mask until a handler runs, which sees that
 * mask (and its own signal); the mask from before comes back after. */

static volatile int suspended_handled;
static volatile u64 suspended_mask;

static void on_usr1_suspended(int sig, void *info, void *uc) {
    (void)info;
    (void)uc;
    CHECK(sig == SIGUSR1);
    suspended_mask = blocked_now();
    suspended_handled++;
}

static void pause_ms(i64 ms) {
    i64 ts[2] = {0, ms * 1000000};
    CHECK(syscall2(NR_nanosleep, (i64)ts, 0) == 0);
}

static int sigsuspend(void) {
    install(SIGUSR1, on_usr1_suspended, 0);
    const u64 usr1 = 1UL << (SIGUSR1 - 1), usr2 = 1UL << (SIGUSR2 - 1);
    u64 block = usr1;
    CHECK(syscall4(NR_rt_sigprocmask, 0 /* SIG_BLOCK */, (i64)&block, 0, 8) == 0);
    CHECK(syscall2(NR_rt_sigsuspend, (i64)&block, 4) == -22 /* EINVAL */);

    /* Pending already: the handler runs at once. */
    raise_self(SIGUSR1);
    u64 during = usr2;
    CHECK(syscall2(NR_rt_sigsuspend, (i64)&during, 8) == -EINTR);
    CHECK(suspended_handled == 1);
    CHECK(suspended_mask == (usr2 | usr1));
    CHECK(blocked_now() == usr1);

    /* Sent while it sleeps, after a signal that is ignored, which does not
     * end the wait. */
    i64 parent = syscall0(NR_getpid);
    i64 child = syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (child == 0) {
        pause_ms(50);
        CHECK(syscall2(NR_kill, parent, SIGWINCH) == 0);
        pause_ms(50);
        CHECK(syscall2(NR_kill, parent, SIGUSR1) == 0);
        exit_group(0);
    }
    u64 none = 0;
    CHECK(syscall2(NR_rt_sigsuspend, (i64)&none, 8) == -EINTR);
    CHECK(suspended_handled == 2);
    CHECK(suspended_mask == usr1);
    CHECK(blocked_now() == usr1);
    int status = -1;
    CHECK(syscall4(NR_wait4, child, (i64)&status, 0, 0) == child && status == 0);
    put("suspended\n");
    return 0;
}

/* A seccomp filter fails one call, traps another, whose handler gives the
 * result, and ends a child that makes a third. */

struct sock_filter {
    unsigned short code;
    u8 jt, jf;
    u32 k;
};

static u64 trapped_at;

static void on_sigsys(int sig, void *info, void *uc) {
    CHECK(sig == SIGSYS);
    CHECK(((i32 *)info)[1] == 7);
    CHECK(SI_CODE(info) == 1);
    CHECK(((i32 *)info)[6] == NR_getuid);
    CHECK(((u32 *)info)[7] == 0xc00000b7);
    CHECK(UC_X(uc, 0) == 0x1234 && UC_X(uc, 8) == NR_getuid);
    trapped_at = SI_ADDR(info);
    CHECK(UC_PC(uc) == trapped_at);
    UC_X(uc, 0) = 0x5eed;
}

static int seccomp(void) {
    static const struct sock_filter code[] = {
        {0x20, 0, 0, 0},           /* the call's number */
        {0x15, 0, 1, NR_getppid},  {0x06, 0, 0, 0x0005000d}, /* EACCES */
        {0x15, 0, 1, NR_getuid},   {0x06, 0, 0, 0x00030007}, /* trap */
        {0x15, 0, 1, NR_getgid},   {0x06, 0, 0, 0x80000000}, /* kill */
        {0x06, 0, 0, 0x7fff0000},
    };
    struct {
        unsigned short count;
        const struct sock_filter *code;
    } program = {sizeof code / sizeof *code, code};
    install(SIGSYS, on_sigsys, 0);
    CHECK(syscall5(NR_prctl, 38, 1, 0, 0, 0) == 0); /* no new privileges */
    CHECK(syscall5(NR_prctl, 22, 2, &program, 0, 0) == 0);
    CHECK(syscall0(NR_getpid) > 0);
    CHECK(syscall0(NR_getppid) == -13);
    CHECK(syscall1(NR_getuid, 0x1234) == 0x5eed);
    CHECK(*(u32 *)(trapped_at - 4) == 0xd4000001); /* svc #0 */
    i64 child = syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (child == 0) {
        syscall0(NR_getgid);
        exit_group(0);
    }
    int status = -1;
    CHECK(syscall4(NR_wait4, child, (i64)&status, 0, 0) == child);
    CHECK((status & 0x7f) == SIGSYS);
    put("filtered\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    const char *what = argv[1];
    if (str_eq(what, "handler")) return handler();
    if (str_eq(what, "null-checks")) return null_checks();
    if (str_eq(what, "stack-overflow")) return stack_overflow();
    if (str_eq(what, "bad-return")) return bad_return();
    if (str_eq(what, "sigsuspend")) return sigsuspend();
    if (str_eq(what, "seccomp")) return seccomp();
    put_fd(2, "unknown scenario\n");
    return 2;
}
