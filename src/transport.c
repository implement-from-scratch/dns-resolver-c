#include "transport.h"

#include "dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Waits until fd is readable (or writable), up to deadline. */
static int wait_fd(int fd, short events, long deadline)
{
    for (;;) {
        long left = deadline - now_ms();
        if (left <= 0) {
            return -1;
        }
        struct pollfd p = {.fd = fd, .events = events, .revents = 0};
        int r = poll(&p, 1, (int)left);
        if (r > 0) {
            return 0;
        }
        if (r < 0 && errno != EINTR) {
            return -1;
        }
    }
}

/* A response belongs to our query only if it carries the same ID and the
 * same question. Anything else (a late answer to an earlier query, or a
 * forged packet) is ignored; this check is the main defense against
 * spoofed answers, and why the ID should be unpredictable. */
static int matches(const uint8_t *query, size_t qlen, const uint8_t *resp, size_t rlen)
{
    /* The question ends after the name's final zero byte, type, and class.
     * (An OPT record may follow it in the query, but not in the response.) */
    size_t qend = 12;
    while (qend < qlen && query[qend] != 0) {
        qend += 1 + query[qend];
    }
    qend += 5;
    if (qend > qlen || rlen < qend || resp[0] != query[0] || resp[1] != query[1] ||
        !(resp[2] & 0x80)) {
        return 0;
    }
    /* Same question section: the bytes after the 12-byte header. Servers
     * echo it back unchanged, although they may change the letter case. */
    for (size_t i = 12; i < qend; i++) {
        unsigned char a = query[i];
        unsigned char b = resp[i];
        if (a != b && !((a | 0x20) == (b | 0x20) && (a | 0x20) >= 'a' && (a | 0x20) <= 'z')) {
            return 0;
        }
    }
    return 1;
}

static int udp_exchange(transport_t *t,
                        const struct sockaddr_in *addr,
                        const uint8_t *query,
                        size_t qlen,
                        uint8_t *resp,
                        size_t cap)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    /* connect() on a UDP socket filters out datagrams from other sources. */
    if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) != 0) {
        close(fd);
        return -1;
    }
    int result = -1;
    for (int attempt = 0; attempt < t->tries && result < 0; attempt++) {
        if (send(fd, query, qlen, 0) != (ssize_t)qlen) {
            break;
        }
        t->udp_sent++;
        long deadline = now_ms() + t->timeout_ms;
        while (wait_fd(fd, POLLIN, deadline) == 0) {
            ssize_t n = recv(fd, resp, cap, 0);
            if (n > 0 && matches(query, qlen, resp, (size_t)n)) {
                result = (int)n;
                break;
            }
            /* Not ours (or an ICMP error): keep waiting until the deadline. */
        }
    }
    close(fd);
    return result;
}

static int write_all(int fd, const uint8_t *p, size_t n, long deadline)
{
    while (n > 0) {
        if (wait_fd(fd, POLLOUT, deadline) != 0) {
            return -1;
        }
        ssize_t w = send(fd, p, n, 0);
        if (w <= 0) {
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, uint8_t *p, size_t n, long deadline)
{
    while (n > 0) {
        if (wait_fd(fd, POLLIN, deadline) != 0) {
            return -1;
        }
        ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) {
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* Over TCP every message is preceded by its length in two bytes, because a
 * stream has no message boundaries of its own. */
static int tcp_exchange(transport_t *t,
                        const struct sockaddr_in *addr,
                        const uint8_t *query,
                        size_t qlen,
                        uint8_t *resp,
                        size_t cap)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    long deadline = now_ms() + t->timeout_ms;
    int result = -1;
    uint8_t len[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen};
    if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) == 0 &&
        write_all(fd, len, 2, deadline) == 0 && write_all(fd, query, qlen, deadline) == 0 &&
        read_all(fd, len, 2, deadline) == 0) {
        size_t n = (size_t)len[0] << 8 | len[1];
        if (n <= cap && read_all(fd, resp, n, deadline) == 0 && matches(query, qlen, resp, n)) {
            result = (int)n;
            t->tcp_used++;
        }
    }
    close(fd);
    return result;
}

int dns_exchange(transport_t *t,
                 const char *server,
                 const uint8_t *query,
                 size_t qlen,
                 size_t udp_max,
                 uint8_t *resp,
                 size_t cap)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(t->port);
    if (inet_pton(AF_INET, server, &addr.sin_addr) != 1) {
        return -1;
    }
    int n = udp_exchange(t, &addr, query, qlen, resp, cap < udp_max ? cap : udp_max);
    if (n >= 4 && (resp[2] << 8 | resp[3]) & DNS_TC) {
        /* The answer did not fit in a UDP datagram: ask again over TCP. */
        return tcp_exchange(t, &addr, query, qlen, resp, cap);
    }
    return n;
}
