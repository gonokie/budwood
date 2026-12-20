/*
 * /dev/binder the way libbinder and servicemanager use it: the version,
 * the receive buffer, the context manager, the looper, and calls between
 * processes.
 */
#include "rt.h"

#define NR_ioctl 29
#define NR_openat 56
#define NR_close 57
#define NR_pipe2 59
#define NR_read 63
#define NR_ppoll 73
#define NR_nanosleep 101
#define NR_kill 129
#define NR_rt_sigaction 134
#define NR_clone 220
#define NR_geteuid 175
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
#define BC_TRANSACTION 0x40406300U
#define BC_REPLY 0x40406301U
#define BC_FREE_BUFFER 0x40086303U
#define BC_ENTER_LOOPER 0x630cU
#define BC_ACQUIRE 0x40046305U
#define BC_RELEASE 0x40046306U
#define BC_INCREFS_DONE 0x40106308U
#define BC_ACQUIRE_DONE 0x40106309U
#define BR_INCREFS 0x80107207U
#define BR_ACQUIRE 0x80107208U
#define BR_RELEASE 0x80107209U
#define BR_DECREFS 0x8010720aU
#define BINDER_GET_NODE_INFO_FOR_REF 0xc018620cUL
#define BC_REQUEST_DEATH_NOTIFICATION 0x400c630eU
#define BC_CLEAR_DEATH_NOTIFICATION 0x400c630fU
#define BC_DEAD_BINDER_DONE 0x40086310U
#define BR_DEAD_REPLY 0x7205U
#define BR_DEAD_BINDER 0x8008720fU
#define BR_CLEAR_DEATH_NOTIFICATION_DONE 0x80087210U
#define BC_INCREFS 0x40046304U
#define BC_DECREFS 0x40046307U
#define SIGKILL 9
#define BINDER_TYPE_HANDLE 0x73682a85U
#define BINDER_TYPE_FD 0x66642a85U
#define FLAT_BINDER_FLAG_ACCEPTS_FDS 0x100U
#define EINVAL 22
#define BR_TRANSACTION 0x80407202U
#define BR_REPLY 0x80407203U
#define BR_TRANSACTION_COMPLETE 0x7206U
#define BR_NOOP 0x720cU
#define TF_ONE_WAY 1
#define BINDER_TYPE_BINDER 0x73622a85U

/* libbinder's ProcessState maps 1 MiB less two pages. */
#define BINDER_VM_SIZE ((1UL << 20) - 2 * PAGE)

struct binder_write_read {
    u64 write_size, write_consumed, write_buffer;
    u64 read_size, read_consumed, read_buffer;
};

struct transaction {
    u64 target, cookie;
    u32 code, flags;
    i32 sender_pid;
    u32 sender_euid;
    u64 data_size, offsets_size, buffer, offsets;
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
    /* A thread's first read returns at once; this one has used it. */
    CHECK(ioctl(nonblocking, BINDER_VERSION, &version) == 0);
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
    i32 version;
    CHECK(ioctl(fd, BINDER_VERSION, &version) == 0);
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

static int mem_eq(const void *a, const void *b, u64 n) {
    const u8 *x = a, *y = b;
    for (u64 i = 0; i < n; i++)
        if (x[i] != y[i]) return 0;
    return 1;
}

/* Commands to write, one after another. */
struct commands {
    u8 bytes[256];
    u64 size;
};

static void add(struct commands *c, u32 command, const void *arg, u64 size) {
    memcpy(c->bytes + c->size, &command, 4);
    memcpy(c->bytes + c->size + 4, arg, size);
    c->size += 4 + size;
}

static void add_transaction(struct commands *c, u32 command, u32 code, u32 flags, const void *data,
                            u64 size) {
    struct transaction tr = {0, 0, code, flags, 0, 0, size, 0, (u64)data, 0};
    add(c, command, &tr, sizeof tr);
}

/* Writes `c` (if any) and reads into `in`: what was read, in bytes. */
static u64 talk(i64 fd, struct commands *c, u8 *in, u64 room) {
    struct binder_write_read bwr = {c ? c->size : 0, 0, (u64)(c ? c->bytes : 0), room, 0, (u64)in};
    CHECK(ioctl(fd, BINDER_WRITE_READ, &bwr) == 0);
    CHECK(bwr.write_consumed == bwr.write_size);
    if (c) c->size = 0;
    return bwr.read_consumed;
}

/* The next return in `in` at `*at`, and the transaction that comes with
 * it, if one does. */
static u32 next_return(const u8 *in, u64 *at, struct transaction *tr) {
    u32 command;
    memcpy(&command, in + *at, 4);
    *at += 4;
    if (command == BR_TRANSACTION || command == BR_REPLY) {
        memcpy(tr, in + *at, sizeof *tr);
        *at += sizeof *tr;
    }
    return command;
}

/* Calls the context manager with `code` and `data`, and returns the reply
 * (or nothing, for a one-way call) once the call is complete. */
static struct transaction call(i64 fd, u32 code, u32 flags, const void *data, u64 size) {
    struct commands c = {.size = 0};
    add_transaction(&c, BC_TRANSACTION, code, flags, data, size);
    int complete = 0;
    for (;;) {
        u8 in[256];
        u64 got = talk(fd, &c, in, sizeof in), at = 0;
        while (at < got) {
            struct transaction tr;
            u32 command = next_return(in, &at, &tr);
            if (command == BR_TRANSACTION_COMPLETE) {
                complete = 1;
                if (flags & TF_ONE_WAY) return tr;
            } else if (command == BR_REPLY) {
                CHECK(complete && tr.sender_pid == 0 && tr.target == 0);
                return tr;
            } else {
                CHECK(command == BR_NOOP);
            }
        }
    }
}

static void free_buffer(i64 fd, u64 buffer) {
    struct commands c = {.size = 0};
    add(&c, BC_FREE_BUFFER, &buffer, 8);
    talk(fd, &c, 0, 0);
}

/* The client: a call, three one-way calls, and a call asking the manager
 * how many one-way calls it had, each into the other's buffer. */
static void client(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    i64 buffer = map_buffer(fd, PROT_READ);
    CHECK(buffer > 0);
    struct transaction reply = call(fd, 1, 0, "ping", 4);
    CHECK(reply.data_size == 4 && mem_eq((void *)reply.buffer, "pong", 4));
    CHECK(reply.buffer >= (u64)buffer && reply.buffer < (u64)buffer + BINDER_VM_SIZE);
    free_buffer(fd, reply.buffer);
    for (u32 i = 0; i < 3; i++) call(fd, 2, TF_ONE_WAY, &i, 4);
    /* One-way calls wait their turn at the node, so a call after them may
     * be served first: ask until all three were. */
    for (u32 seen = 0; seen < 3;) {
        reply = call(fd, 3, 0, 0, 0);
        CHECK(reply.data_size == 4);
        seen = *(u32 *)reply.buffer;
        CHECK(seen <= 3);
        free_buffer(fd, reply.buffer);
    }
    exit_group(0);
}

static int test_calls(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    i64 buffer = map_buffer(fd, PROT_READ);
    CHECK(buffer > 0);
    struct {
        u32 type, flags;
        u64 binder, cookie;
    } manager = {BINDER_TYPE_BINDER, 0, 0x1234, 0x5678};
    CHECK(ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &manager) == 0);
    i64 pid = do_fork();
    if (pid == 0) client();
    u32 euid = (u32)syscall0(NR_geteuid);

    /* Serve as servicemanager does: wait for the device to be readable,
     * then read what came. */
    struct commands c = {.size = 0};
    add(&c, BC_ENTER_LOOPER, 0, 0);
    u32 one_way = 0;
    static const char pong[] = "pong";
    for (int done = 0; !done;) {
        struct {
            i32 fd;
            short events, revents;
        } entry = {(i32)fd, 1 /* POLLIN */, 0};
        CHECK(syscall4(NR_ppoll, &entry, 1, 0, 0) == 1 && entry.revents == 1);
        u8 in[256];
        u64 got = talk(fd, &c, in, sizeof in), at = 0;
        while (at < got) {
            struct transaction tr;
            u32 command = next_return(in, &at, &tr);
            if (command != BR_TRANSACTION) {
                CHECK(command == BR_NOOP || command == BR_TRANSACTION_COMPLETE);
                continue;
            }
            CHECK(tr.target == 0x1234 && tr.cookie == 0x5678 && tr.sender_euid == euid);
            CHECK(tr.offsets_size == 0 && tr.buffer >= (u64)buffer);
            CHECK(tr.sender_pid == ((tr.flags & TF_ONE_WAY) ? 0 : pid));
            add(&c, BC_FREE_BUFFER, &tr.buffer, 8);
            if (tr.code == 1) {
                CHECK(tr.data_size == 4 && mem_eq((void *)tr.buffer, "ping", 4));
                add_transaction(&c, BC_REPLY, 0, 0, pong, 4);
            } else if (tr.code == 2) {
                /* One at a time, in order, each freed before the next. */
                CHECK(tr.flags == TF_ONE_WAY && *(u32 *)tr.buffer == one_way);
                one_way++;
            } else {
                CHECK(tr.code == 3 && tr.data_size == 0);
                add_transaction(&c, BC_REPLY, 0, 0, &one_way, 4);
                done = one_way == 3;
            }
        }
        /* Replies and freed buffers go at once. */
        if (c.size) talk(fd, &c, 0, 0);
    }
    CHECK(wait_child(pid) == 0);
    put("calls ok\n");
    return 0;
}

/* `struct flat_binder_object`: a node, a handle (in `binder`'s low half)
 * or a file descriptor. */
struct object {
    u32 type, flags;
    u64 binder, cookie;
};

#define OBJECT_PTR 0xc0deUL
#define OBJECT_COOKIE 0xc00cUL

static void add_objects(struct commands *c, u32 command, u32 handle, u32 code, u32 flags,
                        const void *data, u64 size, const u64 *offsets, u64 count) {
    struct transaction tr = {handle, 0, code, flags, 0, 0, size, 8 * count, (u64)data, (u64)offsets};
    add(c, command, &tr, sizeof tr);
}

/* The client of `objects`: gives the manager its own object and a pipe to
 * write to, and serves the manager's call back to that object while it
 * waits for the reply, answering the news of its node. */
static void objects_client(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    CHECK(map_buffer(fd, PROT_READ) > 0);
    i32 pipe[2];
    CHECK(syscall2(NR_pipe2, pipe, 0) == 0);
    struct object sent[2] = {
        {BINDER_TYPE_BINDER, 0, OBJECT_PTR, OBJECT_COOKIE},
        {BINDER_TYPE_FD, 0, (u64)pipe[1], 0},
    };
    static const u64 offsets[2] = {0, sizeof(struct object)};
    struct commands c = {.size = 0};
    add_objects(&c, BC_TRANSACTION, 0, 1, 0, sent, sizeof sent, offsets, 2);
    static const char back[] = "back";
    int complete = 0, called_back = 0, increfs = 0, acquire = 0;
    for (int replied = 0; !replied;) {
        u8 in[256];
        u64 got = talk(fd, &c, in, sizeof in), at = 0;
        while (at < got) {
            u32 command;
            memcpy(&command, in + at, 4);
            if (command == BR_INCREFS || command == BR_ACQUIRE || command == BR_RELEASE ||
                command == BR_DECREFS) {
                u64 node[2];
                memcpy(node, in + at + 4, 16);
                at += 20;
                CHECK(node[0] == OBJECT_PTR && node[1] == OBJECT_COOKIE);
                if (command == BR_INCREFS) increfs++, add(&c, BC_INCREFS_DONE, node, 16);
                if (command == BR_ACQUIRE) acquire++, add(&c, BC_ACQUIRE_DONE, node, 16);
                continue;
            }
            struct transaction tr;
            command = next_return(in, &at, &tr);
            if (command == BR_TRANSACTION) {
                /* The manager's call back, through its handle, to this
                 * thread, which waits for its own call's reply. */
                CHECK(complete && !called_back && tr.code == 2);
                CHECK(tr.target == OBJECT_PTR && tr.cookie == OBJECT_COOKIE);
                CHECK(tr.sender_pid == (i32)syscall0(NR_getppid));
                CHECK(tr.data_size == 3 && mem_eq((void *)tr.buffer, "hey", 3));
                called_back = 1;
                add(&c, BC_FREE_BUFFER, &tr.buffer, 8);
                add_transaction(&c, BC_REPLY, 0, 0, back, 4);
            } else if (command == BR_REPLY) {
                CHECK(complete && called_back && tr.data_size == 0);
                add(&c, BC_FREE_BUFFER, &tr.buffer, 8);
                replied = 1;
            } else if (command == BR_TRANSACTION_COMPLETE) {
                complete = 1;
            } else {
                CHECK(command == BR_NOOP);
            }
        }
    }
    talk(fd, &c, 0, 0);
    CHECK(syscall1(NR_close, pipe[1]) == 0);
    CHECK(increfs == 1 && acquire == 1);
    /* The manager wrote to the pipe through the descriptor it was given. */
    char hi[3];
    CHECK(syscall3(NR_read, pipe[0], hi, 3) == 2 && mem_eq(hi, "hi", 2));
    exit_group(0);
}

/* The node's counts behind `handle`, as the context manager asks for them:
 * strong, then weak. */
static i64 node_info(i64 fd, u32 handle, u32 *strong, u32 *weak) {
    struct {
        u32 handle, strong, weak, reserved[3];
    } info = {handle, 0, 0, {0, 0, 0}};
    i64 result = ioctl(fd, BINDER_GET_NODE_INFO_FOR_REF, &info);
    *strong = info.strong;
    *weak = info.weak;
    return result;
}

static int test_objects(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    CHECK(map_buffer(fd, PROT_READ) > 0);
    struct object manager = {BINDER_TYPE_BINDER, FLAT_BINDER_FLAG_ACCEPTS_FDS, 0x1234, 0x5678};
    CHECK(ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &manager) == 0);
    i64 pid = do_fork();
    if (pid == 0) objects_client();

    struct commands c = {.size = 0};
    add(&c, BC_ENTER_LOOPER, 0, 0);
    struct transaction call_tr;
    for (int got_call = 0; !got_call;) {
        u8 in[256];
        u64 got = talk(fd, &c, in, sizeof in), at = 0;
        while (at < got) {
            u32 command = next_return(in, &at, &call_tr);
            if (command == BR_TRANSACTION) got_call = 1;
            else CHECK(command == BR_NOOP);
        }
    }
    CHECK(call_tr.code == 1 && call_tr.data_size == 2 * sizeof(struct object));
    CHECK(call_tr.offsets_size == 16);
    const u64 *offsets = (const u64 *)call_tr.offsets;
    CHECK(offsets[0] == 0 && offsets[1] == sizeof(struct object));
    /* The client's object is a handle here, and its pipe a descriptor of
     * this process. */
    struct object got[2];
    memcpy(got, (void *)call_tr.buffer, sizeof got);
    CHECK(got[0].type == BINDER_TYPE_HANDLE && got[0].cookie == 0);
    u32 handle = (u32)got[0].binder;
    CHECK(handle == 1);
    CHECK(got[1].type == BINDER_TYPE_FD);
    i32 pipe_fd = (i32)got[1].binder;
    CHECK(pipe_fd > 2 && pipe_fd != fd);
    CHECK(syscall3(NR_write, pipe_fd, "hi", 2) == 2);
    CHECK(syscall1(NR_close, pipe_fd) == 0);

    /* Its own strong count keeps the node once the buffer is freed. */
    u32 strong, weak;
    CHECK(node_info(fd, handle, &strong, &weak) == 0 && strong >= 1);
    CHECK(node_info(fd, 7, &strong, &weak) == -EINVAL);
    add(&c, BC_ACQUIRE, &handle, 4);
    add(&c, BC_FREE_BUFFER, &call_tr.buffer, 8);
    talk(fd, &c, 0, 0);
    CHECK(node_info(fd, handle, &strong, &weak) == 0 && strong >= 1);

    /* Call back through the handle: the call goes to the client's thread
     * waiting for this reply. */
    add_objects(&c, BC_TRANSACTION, handle, 2, 0, "hey", 3, 0, 0);
    for (int replied = 0; !replied;) {
        u8 in[256];
        u64 n = talk(fd, &c, in, sizeof in), at = 0;
        while (at < n) {
            struct transaction tr;
            u32 command = next_return(in, &at, &tr);
            if (command == BR_REPLY) {
                CHECK(tr.data_size == 4 && mem_eq((void *)tr.buffer, "back", 4));
                add(&c, BC_FREE_BUFFER, &tr.buffer, 8);
                replied = 1;
            } else {
                CHECK(command == BR_NOOP || command == BR_TRANSACTION_COMPLETE);
            }
        }
    }
    add(&c, BC_RELEASE, &handle, 4);
    add_transaction(&c, BC_REPLY, 0, 0, 0, 0);
    talk(fd, &c, 0, 0);
    CHECK(wait_child(pid) == 0);
    put("objects ok\n");
    return 0;
}

/* The service of `death`: gives the manager its object, then serves
 * nothing until it is killed. */
static void doomed_service(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    CHECK(map_buffer(fd, PROT_READ) > 0);
    struct object me = {BINDER_TYPE_BINDER, 0, OBJECT_PTR, OBJECT_COOKIE};
    static const u64 offsets[1] = {0};
    struct commands c = {.size = 0};
    add_objects(&c, BC_TRANSACTION, 0, 1, TF_ONE_WAY, &me, sizeof me, offsets, 1);
    add(&c, BC_ENTER_LOOPER, 0, 0);
    for (;;) {
        u8 in[256];
        talk(fd, &c, in, sizeof in);
    }
}

/* Adds a command on a `struct binder_handle_cookie`. */
static void add_handle_cookie(struct commands *c, u32 command, u32 handle, u64 cookie) {
    u8 arg[12];
    memcpy(arg, &handle, 4);
    memcpy(arg + 4, &cookie, 8);
    add(c, command, arg, sizeof arg);
}

/* Reads until return `wanted`, with only `BR_NOOP` and
 * `BR_TRANSACTION_COMPLETE` before it: the cookie that comes with it. */
static u64 read_until(i64 fd, struct commands *c, u32 wanted) {
    for (;;) {
        u8 in[256];
        u64 got = talk(fd, c, in, sizeof in), at = 0;
        while (at < got) {
            u32 command;
            memcpy(&command, in + at, 4);
            at += 4;
            if (command == wanted) {
                u64 cookie = 0;
                if (command == BR_DEAD_BINDER || command == BR_CLEAR_DEATH_NOTIFICATION_DONE)
                    memcpy(&cookie, in + at, 8);
                return cookie;
            }
            CHECK(command == BR_NOOP || command == BR_TRANSACTION_COMPLETE);
        }
    }
}

static int test_death(void) {
    i64 fd = open_binder(0);
    CHECK(fd >= 0);
    CHECK(map_buffer(fd, PROT_READ) > 0);
    CHECK(ioctl(fd, BINDER_SET_CONTEXT_MGR, 0) == 0);
    i64 pid = do_fork();
    if (pid == 0) doomed_service();

    struct commands c = {.size = 0};
    add(&c, BC_ENTER_LOOPER, 0, 0);
    struct transaction tr;
    for (int got_call = 0; !got_call;) {
        u8 in[256];
        u64 got = talk(fd, &c, in, sizeof in), at = 0;
        while (at < got) {
            u32 command = next_return(in, &at, &tr);
            if (command == BR_TRANSACTION) got_call = 1;
            else CHECK(command == BR_NOOP);
        }
    }
    struct object service;
    CHECK(tr.flags == TF_ONE_WAY && tr.data_size == sizeof service);
    memcpy(&service, (void *)tr.buffer, sizeof service);
    CHECK(service.type == BINDER_TYPE_HANDLE);
    u32 handle = (u32)service.binder;
    /* Hold it as libbinder does while watching it. */
    add(&c, BC_INCREFS, &handle, 4);
    add_handle_cookie(&c, BC_REQUEST_DEATH_NOTIFICATION, handle, 0xdead);
    add(&c, BC_FREE_BUFFER, &tr.buffer, 8);
    talk(fd, &c, 0, 0);

    CHECK(syscall2(NR_kill, pid, SIGKILL) == 0);
    CHECK(read_until(fd, &c, BR_DEAD_BINDER) == 0xdead);
    CHECK(wait_child(pid) == SIGKILL);
    u64 cookie = 0xdead;
    add(&c, BC_DEAD_BINDER_DONE, &cookie, 8);
    /* Calls to it fail. */
    add_objects(&c, BC_TRANSACTION, handle, 2, 0, 0, 0, 0, 0);
    read_until(fd, &c, BR_DEAD_REPLY);
    add_handle_cookie(&c, BC_CLEAR_DEATH_NOTIFICATION, handle, 0xdead);
    CHECK(read_until(fd, &c, BR_CLEAR_DEATH_NOTIFICATION_DONE) == 0xdead);
    add(&c, BC_DECREFS, &handle, 4);
    talk(fd, &c, 0, 0);
    put("death ok\n");
    return 0;
}

/* Scatter-gather, as HIDL sends it on /dev/hwbinder: a parent buffer, a
 * child buffer whose address is fixed up in it, and an array of
 * descriptors in it. */

#define BC_TRANSACTION_SG 0x40486311U
#define BINDER_TYPE_PTR 0x70742a85U
#define BINDER_TYPE_FDA 0x66646185U
#define BINDER_BUFFER_FLAG_HAS_PARENT 1U

struct buffer_object {
    u32 type, flags;
    u64 buffer, length, parent, parent_offset;
};

struct fd_array_object {
    u32 type, pad;
    u64 num_fds, parent, parent_offset;
};

/* The parent buffer: the child's address, then a descriptor. */
struct parent {
    u64 child;
    u32 fd, pad;
};

static i64 open_hwbinder(void) {
    return syscall4(NR_openat, AT_FDCWD, "/dev/hwbinder", O_RDWR | O_CLOEXEC, 0);
}

/* The client of `scatter`: sends the manager the write end of a pipe in
 * a descriptor array, and waits for what comes through it. */
static void scatter_client(void) {
    i64 fd = open_hwbinder();
    CHECK(fd >= 0);
    CHECK(map_buffer(fd, PROT_READ) > 0);
    int pipe_fds[2];
    CHECK(syscall2(NR_pipe2, pipe_fds, O_CLOEXEC) == 0);
    static char child[5] = "hidl";
    static struct parent parent;
    parent = (struct parent){0x1111, (u32)pipe_fds[1], 0};
    struct {
        struct buffer_object parent, child;
        struct fd_array_object fds;
    } data = {
        {BINDER_TYPE_PTR, 0, (u64)&parent, sizeof parent, 0, 0},
        {BINDER_TYPE_PTR, BINDER_BUFFER_FLAG_HAS_PARENT, (u64)child, sizeof child, 0, 0},
        {BINDER_TYPE_FDA, 0, 1, 0, 8},
    };
    static const u64 offsets[3] = {0, sizeof(struct buffer_object), 2 * sizeof(struct buffer_object)};
    struct {
        struct transaction tr;
        u64 buffers_size;
    } sg = {{0, 0, 3, TF_ONE_WAY, 0, 0, sizeof data, sizeof offsets, (u64)&data, (u64)offsets},
            sizeof parent + 8};
    struct commands c = {.size = 0};
    add(&c, BC_TRANSACTION_SG, &sg, sizeof sg);
    read_until(fd, &c, BR_TRANSACTION_COMPLETE);
    CHECK(syscall1(NR_close, pipe_fds[1]) == 0);
    char got[3] = {0};
    CHECK(syscall3(NR_read, pipe_fds[0], got, 2) == 2);
    CHECK(mem_eq(got, "ok", 2));
    exit_group(0);
}

static int test_scatter(void) {
    i64 fd = open_hwbinder();
    CHECK(fd >= 0);
    CHECK(map_buffer(fd, PROT_READ) > 0);
    struct object manager = {BINDER_TYPE_BINDER, FLAT_BINDER_FLAG_ACCEPTS_FDS, 0x1234, 0x5678};
    CHECK(ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &manager) == 0);
    i64 pid = do_fork();
    if (pid == 0) scatter_client();

    struct commands c = {.size = 0};
    add(&c, BC_ENTER_LOOPER, 0, 0);
    struct transaction tr;
    for (int got_call = 0; !got_call;) {
        u8 in[256];
        u64 got = talk(fd, &c, in, sizeof in), at = 0;
        while (at < got) {
            u32 command = next_return(in, &at, &tr);
            if (command == BR_TRANSACTION) got_call = 1;
            else CHECK(command == BR_NOOP);
        }
    }
    CHECK(tr.code == 3 && tr.offsets_size == 24);
    const struct buffer_object *objects = (const struct buffer_object *)tr.buffer;
    /* Both buffers are in the receive buffer, after the offsets. */
    u64 after = tr.offsets + tr.offsets_size;
    const struct parent *parent = (const struct parent *)objects[0].buffer;
    const char *child = (const char *)objects[1].buffer;
    CHECK(objects[0].buffer == after && objects[0].length == sizeof *parent);
    CHECK(objects[1].buffer == after + sizeof *parent && objects[1].length == 5);
    /* The child's address, fixed up in its parent, and its bytes. */
    CHECK(parent->child == (u64)child && mem_eq(child, "hidl", 5));
    /* The descriptor in the parent is one of this process's now. */
    i32 pipe_fd = (i32)parent->fd;
    CHECK(pipe_fd > 2 && pipe_fd != fd);
    CHECK(syscall3(NR_write, pipe_fd, "ok", 2) == 2);
    CHECK(syscall1(NR_close, pipe_fd) == 0);
    add(&c, BC_FREE_BUFFER, &tr.buffer, 8);
    talk(fd, &c, 0, 0);
    CHECK(wait_child(pid) == 0);
    put("scatter ok\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    if (str_eq(argv[1], "device")) return test_device();
    if (str_eq(argv[1], "interrupted")) return test_interrupted_read();
    if (str_eq(argv[1], "calls")) return test_calls();
    if (str_eq(argv[1], "objects")) return test_objects();
    if (str_eq(argv[1], "death")) return test_death();
    if (str_eq(argv[1], "scatter")) return test_scatter();
    CHECK(!"unknown scenario");
    return 1;
}
