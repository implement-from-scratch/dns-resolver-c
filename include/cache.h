#ifndef CACHE_H
#define CACHE_H

#include "dns.h"

/*
 * A cache of DNS answers, kept for their time to live (TTL). Every entry
 * is keyed by a name and a type and holds one of:
 *
 *   an RRset     all the records of that name and type, such as the three
 *                A records of multi.example.test, or the NS records of a zone
 *   NODATA       the name exists, but has no records of that type
 *   NXDOMAIN     the name does not exist (stored under type 0: any type)
 *
 * The table is a hash table with chaining:
 *
 *   buckets[0] -> entry -> entry
 *   buckets[1]
 *   buckets[2] -> entry
 *   ...                     entry: name, type, kind, rank, expires,
 *                                  count, rrs -> [dns_rr_t ...] (heap)
 */

#define CACHE_BUCKETS 256
#define CACHE_MAX_TTL 86400 /* a day: a longer TTL is cut to this */

typedef enum { CACHE_RRSET, CACHE_NODATA, CACHE_NXDOMAIN } cache_kind_t;

/* How far a record can be trusted, by where it came from (RFC 2181 5.4.1).
 * A record never replaces one of a higher rank that is still valid. */
typedef enum {
    RANK_GLUE = 1,      /* an address in a referral's additional section */
    RANK_AUTHORITY = 2, /* NS records of a referral */
    RANK_ANSWER = 3,    /* the answer section of an authoritative answer */
} cache_rank_t;

typedef struct cache_entry {
    struct cache_entry *next;
    char name[DNS_MAX_NAME + 1]; /* lower case, no final dot */
    uint16_t type;
    cache_kind_t kind;
    cache_rank_t rank;
    long expires; /* in the cache's clock, seconds */
    int count;
    dns_rr_t *rrs;
} cache_entry_t;

typedef struct {
    cache_entry_t *buckets[CACHE_BUCKETS];
    int entries;
    int max_entries;
    int hits, misses; /* statistics */
} cache_t;

void cache_init(cache_t *c, int max_entries);
void cache_free(cache_t *c);

/* Stores an RRset: count records that share one name and type. Its TTL is
 * the smallest of theirs. Records with TTL 0 are not stored. */
void cache_put_rrset(cache_t *c, const dns_rr_t *rrs, int count, cache_rank_t rank, long now);

/* Stores a negative answer: NXDOMAIN for name (type 0), or NODATA for
 * name/type, for ttl seconds. */
void cache_put_negative(cache_t *c, const char *name, uint16_t type, uint32_t ttl, long now);

/* The unexpired entry for name/type, or NULL. Use type 0 to ask whether
 * the name is known not to exist. */
const cache_entry_t *cache_get(cache_t *c, const char *name, uint16_t type, long now);

/* Copies an entry's records into out (at most max), with each TTL lowered
 * by the time spent in the cache, as a resolver must. Returns the count. */
int cache_copy(const cache_entry_t *e, dns_rr_t *out, int max, long now);

#endif /* CACHE_H */
