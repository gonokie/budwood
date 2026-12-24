/*
 * TCP and UDP to a server on the Mac. Arguments: what to do, and the server's
 * port on 127.0.0.1.
 */
#include "rt.h"

#define NR_epoll_create1 20
#define NR_epoll_ctl 21
#define NR_epoll_pwait 22
#define NR_close 57
#define NR_read 63
#define NR_socket 198
#define NR_connect 203
#define NR_sendto 206
#define NR_recvfrom 207
#define NR_getsockopt 209

#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOCK_NONBLOCK 04000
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

/* One thread connects many sockets and waits for them all at once. */
static int many(struct address to) {
    static struct event ready[MANY];
    static u8 asked[MANY + 8], answered[MANY + 8];
    static i64 fds[MANY];
    i64 epoll = syscall1(NR_epoll_create1, 0);
    CHECK(epoll >= 0);
    for (int i = 0; i < MANY; i++) {
        fds[i] = syscall3(NR_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        CHECK(fds[i] >= 0);
        i64 r = syscall3(NR_connect, fds[i], &to, sizeof to);
        CHECK(r == 0 || r == -EINPROGRESS);
        struct event e = {EPOLLOUT, 0, (u64)i};
        CHECK(syscall4(NR_epoll_ctl, epoll, EPOLL_CTL_ADD, fds[i], &e) == 0);
    }
    for (int left = MANY; left > 0;) {
        i64 n = syscall6(NR_epoll_pwait, epoll, (i64)ready, MANY, 20000, 0, 0);
        CHECK(n > 0);
        for (i64 k = 0; k < n; k++) {
            int i = (int)ready[k].data;
            u8 message[1] = {(u8)i};
            if (!asked[i]) {
                int error = -1;
                u32 size = sizeof error;
                CHECK(ready[k].events == EPOLLOUT);
                CHECK(syscall5(NR_getsockopt, fds[i], 1, 4, &error, &size) == 0);
                CHECK(error == 0);
                CHECK(syscall3(NR_write, fds[i], message, 1) == 1);
                struct event e = {EPOLLIN, 0, (u64)i};
                CHECK(syscall4(NR_epoll_ctl, epoll, EPOLL_CTL_MOD, fds[i], &e) == 0);
                asked[i] = 1;
            } else if (!answered[i]) {
                message[0] = (u8)~i;
                CHECK(syscall3(NR_read, fds[i], message, 1) == 1);
                CHECK(message[0] == (u8)i);
                CHECK(syscall1(NR_close, fds[i]) == 0);
                answered[i] = 1;
                left--;
            }
        }
    }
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
    CHECK(syscall6(NR_sendto, fd, (i64) "x", 1, 0, (i64)&to, sizeof to) == -ECONNREFUSED);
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

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 3);
    struct address to = server(argv[2]);
    if (str_eq(argv[1], "echo")) return echo(to);
    if (str_eq(argv[1], "many")) return many(to);
    if (str_eq(argv[1], "refused")) return refused(to);
    if (str_eq(argv[1], "drain")) return drain(to);
    if (str_eq(argv[1], "none")) {
        CHECK(syscall3(NR_socket, AF_INET, SOCK_STREAM, 0) == -ENOSYS);
        put("none ok\n");
        return 0;
    }
    return 1;
}
