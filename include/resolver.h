#ifndef RESOLVER_H
#define RESOLVER_H

#include "cache.h"
#include "dns.h"
#include "transport.h"

#include <stdbool.h>
#include <stdio.h>

/*
 * An iterative resolver: it starts at the root servers and follows
 * referrals down the tree (root -> com -> example.com) until a server
 * answers with authority, exactly as a recursive resolver such as BIND or
 * Unbound does on behalf of its clients. It can also just ask one
 * recursive server to do all of that (recursive mode).
 */

#define MAX_ROOTS 16
#define MAX_RESULT 32

typedef struct {
    const char *roots[MAX_ROOTS]; /* IPv4 addresses to start from */
    int nroots;
    transport_t net;
    bool recursive;              /* ask roots[0] with RD set, instead of iterating */
    FILE *trace;                 /* if set, one line per query sent */
    int queries;                 /* statistics */
    uint16_t edns_size;          /* UDP size to advertise with EDNS(0); 0 = no EDNS */
    char no_edns[MAX_ROOTS][16]; /* servers that rejected EDNS this run */
    int no_edns_count;
    cache_t *cache;    /* NULL: no cache */
    long (*now)(void); /* the cache's clock, in seconds */
} resolver_t;

typedef struct {
    int rcode;                    /* NOERROR or NXDOMAIN when status is 0 */
    dns_rr_t records[MAX_RESULT]; /* CNAMEs followed, then the answers */
    int count;
    char error[384]; /* room for a 255-byte name in any message */
} result_t;

/* The root servers' IPv4 addresses (from the root hints file). */
void resolver_init(resolver_t *r);

/* Resolves name/type. Returns 0 (see result->rcode and records), or -1
 * with result->error set. */
int resolve(resolver_t *r, const char *name, uint16_t type, result_t *result);

#endif /* RESOLVER_H */
