/*
 * Measures the network from inside the guest, against the server of
 * benches/network.rs on 127.0.0.1.
 * Usage: transfer <port> <MiB> <round trips>. Prints "down_ns=<n>" and
 * "up_ns=<n>" for all the bytes, and "tcp_ns=<n>", "udp_ns=<n>",
 * "sendto_ns=<n>" and "sendmmsg_ns=<n>" for each message.
 */
#include "rt.h"

#define NR_close 57
#define NR_read 63
#define NR_socket 198
#define NR_connect 203
#define NR_setsockopt 208
#define NR_shutdown 210
#define NR_sendmmsg 269

#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2

/* What a web page's parts and QUIC's datagrams are read and sent in. */
#define CHUNK (64 * 1024)
#define DATAGRAM 1200
#define BATCH 32

struct address {
    unsigned short family, port;
    u8 ip[4], zero[8];
};

struct part {
    void *base;
    u64 size;
};

struct message {
    void *name;
    u64 name_size;
    struct part *parts;
    u64 part_count, control, control_size, flags, size;
};

static u8 buffer[CHUNK];

static u64 now(void) {
    i64 time[2];
    CHECK(vdso_clock_gettime()(1, time) == 0);
    return (u64)time[0] * 1000000000 + (u64)time[1];
}

static void report(const char *name, u64 start, u64 count) {
    put(name);
    put("=");
    put_dec((i64)((now() - start) / count));
    put("\n");
}

static i64 connected(struct address to, int kind) {
    i64 fd = syscall3(NR_socket, AF_INET, kind, 0);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_connect, fd, &to, sizeof to) == 0);
    return fd;
}

/* A connection that is told what it is for, and how many bytes to send. */
static i64 stream(struct address to, char what, u64 count) {
    struct {
        u64 what, count;
    } ask = {(u64)what, count};
    int on = 1;
    i64 fd = connected(to, SOCK_STREAM);
    CHECK(syscall5(NR_setsockopt, fd, 6, 1, &on, sizeof on) == 0);
    CHECK(syscall3(NR_write, fd, &ask, sizeof ask) == sizeof ask);
    return fd;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 4);
    i64 port = parse_dec(argv[1]);
    u64 bytes = (u64)parse_dec(argv[2]) << 20, trips = (u64)parse_dec(argv[3]);
    struct address to = {
        AF_INET, (unsigned short)(port >> 8 | (port & 0xff) << 8), {127, 0, 0, 1}, {0}};
    CHECK(bytes > 0 && trips >= BATCH);

    i64 fd = stream(to, 'd', bytes);
    u64 start = now();
    for (u64 left = bytes; left > 0;) {
        i64 n = syscall3(NR_read, fd, buffer, CHUNK);
        CHECK(n > 0);
        left -= (u64)n;
    }
    report("down_ns", start, 1);
    syscall1(NR_close, fd);

    fd = stream(to, 'u', 0);
    start = now();
    for (u64 left = bytes; left > 0;) {
        i64 n = syscall3(NR_write, fd, buffer, left < CHUNK ? left : CHUNK);
        CHECK(n > 0);
        left -= (u64)n;
    }
    CHECK(syscall2(NR_shutdown, fd, 1) == 0);
    CHECK(syscall3(NR_read, fd, buffer, 1) == 1);
    report("up_ns", start, 1);
    syscall1(NR_close, fd);

    static const char *const names[] = {"tcp_ns", "udp_ns"};
    for (int udp = 0; udp < 2; udp++) {
        fd = udp ? connected(to, SOCK_DGRAM) : stream(to, 'e', 0);
        start = now();
        for (u64 i = 0; i < trips; i++) {
            CHECK(syscall3(NR_write, fd, buffer, 1) == 1);
            CHECK(syscall3(NR_read, fd, buffer, 1) == 1);
        }
        report(names[udp], start, trips);
        syscall1(NR_close, fd);
    }

    fd = connected(to, SOCK_DGRAM);
    start = now();
    for (u64 i = 0; i < trips; i++) CHECK(syscall3(NR_write, fd, buffer, DATAGRAM) == DATAGRAM);
    report("sendto_ns", start, trips);

    static struct message messages[BATCH];
    struct part part = {buffer, DATAGRAM};
    for (int i = 0; i < BATCH; i++) messages[i] = (struct message){.parts = &part, .part_count = 1};
    start = now();
    for (u64 i = 0; i < trips / BATCH; i++) {
        CHECK(syscall4(NR_sendmmsg, fd, messages, BATCH, 0) == BATCH);
    }
    report("sendmmsg_ns", start, trips / BATCH * BATCH);
    return 0;
}
