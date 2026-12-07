#ifndef TRANSPORT_H
#define TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Sends one query to one server and returns its response: over UDP first,
 * with retries, and over TCP if the UDP response says it was truncated.
 */

typedef struct {
    uint16_t port;  /* 53, or another port for tests */
    int timeout_ms; /* per attempt */
    int tries;      /* UDP attempts before giving up on a server */
    int udp_sent;   /* statistics */
    int tcp_used;
} transport_t;

/* Returns the response length, or -1 if the server did not answer with a
 * response to this query. */
int dns_exchange(transport_t *t,
                 const char *server,
                 const uint8_t *query,
                 size_t qlen,
                 uint8_t *resp,
                 size_t cap);

#endif /* TRANSPORT_H */
