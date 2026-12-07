# Chapter 08: Caching

Every lookup so far started at the root. A real resolver almost never does: it answers most questions from memory. Each record carries a TTL, the number of seconds it may be reused, and the cache keeps it that long. Caching is what lets the DNS work at all. The root servers would collapse if every lookup on the Internet started with them.

`resolve` now takes several names, and keeps one cache for the whole run, so its effect is visible. From CI:

```text
$ resolve -v www.example.test mail.example.test
;; www.example.test A at 127.0.0.1: referral to test. (1 server)
;; www.example.test A at 127.0.0.2: referral to example.test. (1 server)
;; www.example.test A at 127.0.0.3: answer
www.example.test.	300	A	192.0.2.10
;; 3 queries, 0 over TCP
;; mail.example.test A: starting at example.test. from the cache (1 server)
;; mail.example.test A at 127.0.0.3: answer
mail.example.test.	300	A	192.0.2.25
;; 1 query, 0 over TCP
```

The first lookup cached the referrals; the second started at `example.test.`'s server and needed one query instead of three. Asking for `www.example.test` twice needs no query the second time, and nor does a name already known not to exist.

## What is cached

```c
/*
 * A cache of DNS answers, kept for their time to live (TTL). Every entry
 * is keyed by a name and a type and holds one of:
 *
 *   an RRset     all the records of that name and type, such as the three
 *                A records of multi.example.test, or the NS records of a zone
 *   NODATA       the name exists, but has no records of that type
 *   NXDOMAIN     the name does not exist (stored under type 0: any type)
 *
```

The unit of caching is the **RRset**, all records of one name and type together, never a single record. A cache that held two of three A records for a name would give clients a partial answer and no way to know. RFC 2181 says the records of an RRset must have the same TTL; if a server sends different ones, the cache uses the smallest:

```c
    uint32_t ttl = rrs[0].ttl;
    for (int i = 1; i < count; i++) {
        if (rrs[i].ttl < ttl) {
            ttl = rrs[i].ttl;
        }
    }
```

`cache_section` in the resolver groups a response's records into RRsets before storing them, and it stores every section that is useful later: the answer section (records and CNAMEs), the NS records of a referral, and the glue addresses with it.

### Negative answers

"This name does not exist" is worth remembering too: mistyped names and names that applications probe for are asked again and again. RFC 2308 says how long: the response's authority section carries the zone's SOA record, and the negative answer may be kept for the smaller of that record's TTL and its `minimum` field:

```c
    for (int i = 0; i < msg->nscount; i++) {
        if (msg->ns[i].type == DNS_SOA) {
            uint32_t ttl = msg->ns[i].ttl;
            if (msg->ns[i].data.soa.minimum < ttl) {
                ttl = msg->ns[i].data.soa.minimum;
            }
            cache_put_negative(r->cache, name, type, ttl, r->now());
            return;
        }
    }
    /* No SOA: the answer may not be cached at all. */
```

NXDOMAIN is stored under type 0, because it covers every type: if `nothing.example.test` does not exist, it has no MX records either. NODATA is stored under its type.

## Time

The cache does not read the clock itself; every function takes `now`. The resolver passes the seconds of `CLOCK_MONOTONIC`, a clock that never jumps when the system time is set, and the unit tests pass whatever moment they need, so they test expiry without waiting.

An entry stores the moment it expires. When it is read, the records are copied with the TTL that is *left*:

```c
int cache_copy(const cache_entry_t *e, dns_rr_t *out, int max, long now)
{
    int n = e->count < max ? e->count : max;
    uint32_t left = e->expires > now ? (uint32_t)(e->expires - now) : 0;
    for (int i = 0; i < n; i++) {
        out[i] = e->rrs[i];
        out[i].ttl = left;
    }
    return n;
}
```

This matters when a resolver serves clients that have caches of their own. A record with 300 seconds of TTL, handed out after 200 seconds in the cache, must say 100, or the client would keep it 200 seconds past its expiry.

Two TTLs are special. TTL 0 means "use this once, do not cache it", and the cache obeys. A very large TTL (up to 68 years fit in 31 bits) is cut to a day, `CACHE_MAX_TTL`, so that a mistake in a zone does not stick for years.

## Where to start

The resolver checks the cache in two ways before it sends anything. First, `from_cache` looks for the answer itself: an RRset, NODATA, NXDOMAIN, or a CNAME to follow (the integration test resolves an alias twice and sends nothing the second time). Then, if the answer is not there, `cached_servers` looks for the closest zone above the name whose servers it knows, walking up one label at a time:

```c
    const char *p = name;
    while (*p) {
        const cache_entry_t *ns = cache_get(r->cache, p, DNS_NS, now);
        out->count = 0;
        for (int i = 0; ns && ns->kind == CACHE_RRSET && i < ns->count; i++) {
            const cache_entry_t *a = cache_get(r->cache, ns->rrs[i].data.target, DNS_A, now);
            for (int k = 0; a && a->kind == CACHE_RRSET && k < a->count; k++) {
                char addr[16];
                format_a(&a->rrs[k], addr, sizeof(addr));
                add_server(out, addr);
            }
        }
```

For `mail.example.test` it tries `mail.example.test`, then `example.test`, which has cached NS records and an address for `ns.example.test`, and starts there. A zone whose NS records are cached but none of whose servers has a cached address does not count; the walk goes on up. With nothing cached, it ends at the root hints.

The nested lookups for glueless name servers benefit too. In [the glueless trace](./07_iterative_resolution.md), the lookup of `ns.other.test` starts at `test.` because the first query of the outer lookup had just cached that referral.

## Whom to believe

Not every record in a response deserves to be cached, and not every record that is cached deserves to replace another. Two rules guard the cache.

**Bailiwick.** A record is stored only if its name is inside the zone of the server that sent it. [Trust and Spoofing](./09_trust_and_spoofing.md) explains why this is the main defense against cache poisoning.

**Rank.** The same RRset can arrive from different places. The address of `ns.example.test` comes as glue in the referral from `test.`, and also as an authoritative answer from `example.test.` itself, which may differ if the zone was changed and the parent not updated. RFC 2181 (section 5.4.1) ranks data by where it came from, and `resolve` uses three of its ranks:

```c
typedef enum {
    RANK_GLUE = 1,      /* an address in a referral's additional section */
    RANK_AUTHORITY = 2, /* NS records of a referral */
    RANK_ANSWER = 3,    /* the answer section of an authoritative answer */
} cache_rank_t;
```

A record never replaces a cached RRset of a higher rank that is still valid. Glue cannot overwrite an answer; an answer can overwrite glue.

## The table

The cache is a hash table of 256 buckets with chained entries, keyed by the name in lower case and the type (names are case-insensitive, so `WWW.Example.COM` must find the entry for `www.example.com`):

```c
/* FNV-1a, a simple hash that spreads short strings well. */
static unsigned bucket_of(const char *name, uint16_t type)
{
    uint32_t h = 2166136261u;
    for (const char *p = name; *p; p++) {
        h = (h ^ (uint8_t)*p) * 16777619u;
    }
    h = (h ^ type) * 16777619u;
    return h % CACHE_BUCKETS;
}
```

An expired entry is removed when a lookup finds it. When the table is full (4096 entries in `resolve`), `make_room` first drops every expired entry, and if that frees nothing, the one closest to expiring. Real resolvers use a least-recently-used list instead and size the cache in megabytes, but the effect is the same: memory is bounded, whatever the queries.

## Limits of this cache

`resolve` is one process per run, so the cache lives only as long as the names on one command line. A resolver that serves other programs (the "stub server" of [Testing](./10_testing.md)) would keep it between queries, which is where caching pays off. Real resolvers also refresh popular records shortly before they expire ("prefetching"), and RFC 8767 lets them serve expired data for a while when the authoritative servers cannot be reached.
