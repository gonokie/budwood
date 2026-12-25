/*
 * TCP and UDP to a server on the Mac, and between programs. Arguments: what to
 * do, and the server's port on 127.0.0.1, or how many MiB to send.
 */
#include "rt.h"

#define NR_epoll_create1 20
#define NR_epoll_ctl 21
#define NR_epoll_pwait 22
#define NR_close 57
#define NR_read 63
#define NR_exit 93
#define NR_socket 198
#define NR_bind 200
#define NR_listen 201
#define NR_accept 202
#define NR_connect 203
#define NR_getsockname 204
#define NR_sendto 206
#define NR_recvfrom 207
#define NR_getsockopt 209
#define NR_clone 220
#define NR_wait4 260

#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOCK_NONBLOCK 04000
#define SIGCHLD 17
#define ECONNREFUSED 111
#define EINPROGRESS 115
#define EPOLLIN 1
#define EPOLLOUT 4
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_MOD 3

/* More than a Terminal lets a Mac program open. */
#define MANY 300

struct address {
    unsigned short family, port;
    u8 ip[4], zero[8];
};

struct event {
    u32 events, padding;
    u64 data;
};

static struct address server(const char *port) {
    i64 n = parse_dec(port);
    struct address a = {AF_INET, (unsigned short)(n >> 8 | (n & 0xff) << 8), {127, 0, 0, 1}, {0}};
    return a;
}

/* Asks one question over TCP and one over UDP; each comes back as it was. */
static int echo(struct address to) {
    char got[16] = {0};
    i64 fd = syscall3(NR_socket, AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_connect, fd, &to, sizeof to) == 0);
    CHECK(syscall3(NR_write, fd, "stream", 6) == 6);
    CHECK(syscall3(NR_read, fd, got, sizeof got) == 6);
    CHECK(str_eq(got, "stream"));
    CHECK(syscall1(NR_close, fd) == 0);

    fd = syscall3(NR_socket, AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    CHECK(syscall6(NR_sendto, fd, (i64) "datagram", 8, 0, (i64)&to, sizeof to) == 8);
    CHECK(syscall6(NR_recvfrom, fd, (i64)got, sizeof got, 0, 0, 0) == 8);
    CHECK(str_eq(got, "datagram"));
    put("echo ok\n");
    return 0;
}

/* Starts to connect the socket that is number i, and has epoll tell of it. */
static i64 start_connecting(i64 epoll, int i, struct address *to) {
    i64 fd = syscall3(NR_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    i64 r = syscall3(NR_connect, fd, to, sizeof *to);
    CHECK(r == 0 || r == -EINPROGRESS);
    struct event e = {EPOLLOUT, 0, (u64)i};
    CHECK(syscall4(NR_epoll_ctl, epoll, EPOLL_CTL_ADD, fd, &e) == 0);
    return fd;
}

/*
 * One thread connects many sockets and waits for them all at once. It starts
 * AT_ONCE at a time, and more once the server has answered those: macOS lets
 * 128 connections wait for a server to accept them and resets the others, so
 * more would fail whenever the server is slow. All stay open until the end.
 */
#define AT_ONCE 100
static int many(struct address to) {
    static struct event ready[MANY];
    static u8 asked[MANY + 8], answered[MANY + 8];
    static i64 fds[MANY];
    i64 epoll = syscall1(NR_epoll_create1, 0);
    CHECK(epoll >= 0);
    int started = 0, done = 0;
    while (done < MANY) {
        if (done == started) {
            for (int end = started + AT_ONCE; started < end && started < MANY; started++)
                fds[started] = start_connecting(epoll, started, &to);
        }
        i64 n = syscall6(NR_epoll_pwait, epoll, (i64)ready, MANY, 20000, 0, 0);
        CHECK(n > 0);
        for (i64 k = 0; k < n; k++) {
            int i = (int)ready[k].data;
            u8 message[1] = {(u8)i};
            if (!asked[i]) {
                int error = -1;
                u32 size = sizeof error;
                CHECK(syscall5(NR_getsockopt, fds[i], 1, 4, &error, &size) == 0);
                if (error != 0) {
                    put_fd(2, "not connected: error ");
                    put_dec_fd(2, error);
                    put_fd(2, "\n");
                }
                CHECK(error == 0);
                CHECK(ready[k].events == EPOLLOUT);
                CHECK(syscall3(NR_write, fds[i], message, 1) == 1);
                struct event e = {EPOLLIN, 0, (u64)i};
                CHECK(syscall4(NR_epoll_ctl, epoll, EPOLL_CTL_MOD, fds[i], &e) == 0);
                asked[i] = 1;
            } else {
                CHECK(!answered[i]);
                CHECK(ready[k].events == EPOLLIN);
                message[0] = (u8)~i;
                CHECK(syscall3(NR_read, fds[i], message, 1) == 1);
                CHECK(message[0] == (u8)i);
                answered[i] = 1;
                done++;
            }
        }
    }
    for (int i = 0; i < MANY; i++) CHECK(syscall1(NR_close, fds[i]) == 0);
    put("many ok\n");
    return 0;
}

/* The server is there, but not for this program. */
static int refused(struct address to) {
    i64 fd = syscall3(NR_socket, AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_connect, fd, &to, sizeof to) == -ECONNREFUSED);
    fd = syscall3(NR_socket, AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    CHECK(syscall6(NR_sendto, fd, (i64) "x", 1, 0, (i64)&to, sizeof to) == 1);
    CHECK(syscall3(NR_connect, fd, &to, sizeof to) == 0);
    CHECK(syscall3(NR_write, fd, "x", 1) == -ECONNREFUSED);
    CHECK(syscall3(NR_socket, AF_INET, SOCK_RAW, 1) == -EPERM);
    put("refused ok\n");
    return 0;
}

/* Receives until the server ends, for measuring. */
static int drain(struct address to) {
    static u8 buffer[256 * 1024];
    i64 fd = syscall3(NR_socket, AF_INET, SOCK_STREAM, 0), total = 0, n;
    CHECK(syscall3(NR_connect, fd, &to, sizeof to) == 0);
    while ((n = syscall3(NR_read, fd, buffer, sizeof buffer)) > 0) total += n;
    CHECK(n == 0);
    put_dec(total);
    put("\n");
    return 0;
}

/* A socket bound to a port of its own, whose address goes to `at`. */
static i64 bound(int kind, struct address *at) {
    u32 size = sizeof *at;
    i64 fd = syscall3(NR_socket, AF_INET, kind, 0);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_bind, fd, at, sizeof *at) == 0);
    CHECK(syscall3(NR_getsockname, fd, at, &size) == 0);
    CHECK(size == sizeof *at && at->port != 0);
    return fd;
}

/* The other process: it asks over TCP and UDP, and reads until the end. */
static int ask(struct address tcp, struct address udp) {
    char got[16] = {0};
    i64 fd = syscall3(NR_socket, AF_INET, SOCK_STREAM, 0);
    CHECK(syscall3(NR_connect, fd, &tcp, sizeof tcp) == 0);
    CHECK(syscall3(NR_write, fd, "stream", 6) == 6);
    CHECK(syscall3(NR_read, fd, got, sizeof got) == 6);
    CHECK(str_eq(got, "STREAM"));
    CHECK(syscall3(NR_read, fd, got, sizeof got) == 0);
    fd = syscall3(NR_socket, AF_INET, SOCK_DGRAM, 0);
    CHECK(syscall6(NR_sendto, fd, (i64) "datagram", 8, 0, (i64)&udp, sizeof udp) == 8);
    CHECK(syscall6(NR_recvfrom, fd, (i64)got, sizeof got, 0, 0, 0) == 8);
    CHECK(str_eq(got, "DATAGRAM"));
    return 0;
}

/* Two processes meet on 127.0.0.1. */
static int between(struct address to) {
    char got[16] = {0};
    struct address tcp = to, udp = to, from;
    u32 size = sizeof from;
    int status = -1;
    tcp.port = udp.port = 0;
    i64 listener = bound(SOCK_STREAM, &tcp), server = bound(SOCK_DGRAM, &udp);
    CHECK(syscall2(NR_listen, listener, 5) == 0);
    i64 child = syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    CHECK(child >= 0);
    if (child == 0) syscall1(NR_exit, ask(tcp, udp));

    i64 fd = syscall3(NR_accept, listener, &from, &size);
    CHECK(fd >= 0 && size == sizeof from);
    CHECK(from.ip[0] == 127 && from.port != 0 && from.port != tcp.port);
    CHECK(syscall3(NR_read, fd, got, sizeof got) == 6);
    CHECK(str_eq(got, "stream"));
    CHECK(syscall3(NR_write, fd, "STREAM", 6) == 6);
    CHECK(syscall1(NR_close, fd) == 0);
    CHECK(syscall6(NR_recvfrom, server, (i64)got, sizeof got, 0, (i64)&from, (i64)&size) == 8);
    CHECK(str_eq(got, "datagram"));
    CHECK(syscall6(NR_sendto, server, (i64) "DATAGRAM", 8, 0, (i64)&from, size) == 8);
    CHECK(syscall4(NR_wait4, child, &status, 0, 0) == child);
    CHECK(status == 0);
    put("between ok\n");
    return 0;
}

/* One process sends another some MiB, for measuring. */
static int pour(struct address to, i64 mebibytes) {
    static u8 buffer[256 * 1024];
    i64 left = mebibytes << 20, n;
    to.port = 0;
    i64 listener = bound(SOCK_STREAM, &to);
    CHECK(syscall2(NR_listen, listener, 5) == 0);
    if (syscall6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0) == 0) {
        i64 fd = syscall3(NR_socket, AF_INET, SOCK_STREAM, 0);
        CHECK(syscall3(NR_connect, fd, &to, sizeof to) == 0);
        for (; left > 0; left -= n) {
            n = syscall3(NR_write, fd, buffer, sizeof buffer);
            CHECK(n > 0);
        }
        syscall1(NR_exit, 0);
    }
    i64 fd = syscall3(NR_accept, listener, 0, 0);
    while ((n = syscall3(NR_read, fd, buffer, sizeof buffer)) > 0) left -= n;
    CHECK(n == 0 && left <= 0);
    put("pour ok\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 3);
    struct address to = server(argv[2]);
    if (str_eq(argv[1], "echo")) return echo(to);
    if (str_eq(argv[1], "many")) return many(to);
    if (str_eq(argv[1], "refused")) return refused(to);
    if (str_eq(argv[1], "drain")) return drain(to);
    if (str_eq(argv[1], "between")) return between(to);
    if (str_eq(argv[1], "pour")) return pour(to, parse_dec(argv[2]));
    if (str_eq(argv[1], "none")) {
        CHECK(syscall3(NR_socket, AF_INET, SOCK_STREAM, 0) == -ENOSYS);
        put("none ok\n");
        return 0;
    }
    return 1;
}
