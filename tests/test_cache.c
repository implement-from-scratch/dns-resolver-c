/* Unit tests for src/cache.c. Time is passed in, so expiry is tested
 * without waiting. */
#include "cache.h"
#include "check.h"

#include <stdio.h>
#include <string.h>

static dns_rr_t a_record(const char *name, const char *ip_last, uint32_t ttl)
{
    dns_rr_t rr;
    memset(&rr, 0, sizeof(rr));
    snprintf(rr.name, sizeof(rr.name), "%s", name);
    rr.type = DNS_A;
    rr.cls = DNS_CLASS_IN;
    rr.ttl = ttl;
    rr.rdlen = 4;
    rr.data.a[0] = 192;
    rr.data.a[3] = (uint8_t)ip_last[0];
    return rr;
}

int main(void)
{
    cache_t c;
    cache_init(&c, 8);

    /* An RRset is stored with the smallest TTL of its records, and found
     * again regardless of case or a final dot. */
    dns_rr_t set[2] = {a_record("www.example.com", "\x01", 300),
                       a_record("www.example.com", "\x02", 120)};
    cache_put_rrset(&c, set, 2, RANK_ANSWER, 1000);
    const cache_entry_t *e = cache_get(&c, "WWW.Example.com.", DNS_A, 1000);
    CHECK(e != NULL && e->kind == CACHE_RRSET && e->count == 2 && e->expires == 1120);
    CHECK(cache_get(&c, "www.example.com", DNS_AAAA, 1000) == NULL);

    /* Copies carry the time left, not the original TTL. */
    dns_rr_t out[4];
    CHECK(cache_copy(e, out, 4, 1100) == 2 && out[0].ttl == 20 && out[1].ttl == 20);
    CHECK(out[1].data.a[3] == 2);

    /* At expiry the entry is gone. */
    CHECK(cache_get(&c, "www.example.com", DNS_A, 1119) != NULL);
    CHECK(cache_get(&c, "www.example.com", DNS_A, 1120) == NULL);
    CHECK(c.entries == 0);

    /* TTL 0 means: do not cache. A huge TTL is cut to a day. */
    dns_rr_t zero = a_record("zero.example.com", "\x03", 0);
    cache_put_rrset(&c, &zero, 1, RANK_ANSWER, 1000);
    CHECK(cache_get(&c, "zero.example.com", DNS_A, 1000) == NULL);
    dns_rr_t forever = a_record("long.example.com", "\x04", 0x7fffffff);
    cache_put_rrset(&c, &forever, 1, RANK_ANSWER, 0);
    CHECK(cache_get(&c, "long.example.com", DNS_A, 0)->expires == CACHE_MAX_TTL);

    /* Negative answers: NXDOMAIN under type 0, NODATA under the type. */
    cache_put_negative(&c, "gone.example.com", 0, 60, 0);
    cache_put_negative(&c, "www.example.org", DNS_MX, 30, 0);
    CHECK(cache_get(&c, "gone.example.com", 0, 59)->kind == CACHE_NXDOMAIN);
    CHECK(cache_get(&c, "www.example.org", DNS_MX, 29)->kind == CACHE_NODATA);
    CHECK(cache_get(&c, "www.example.org", DNS_A, 0) == NULL);

    /* Ranks: glue does not replace an answer that is still valid, but an
     * answer replaces glue. */
    dns_rr_t answer = a_record("ns.example.com", "\x05", 300);
    dns_rr_t glue = a_record("ns.example.com", "\x06", 300);
    cache_put_rrset(&c, &answer, 1, RANK_ANSWER, 0);
    cache_put_rrset(&c, &glue, 1, RANK_GLUE, 0);
    CHECK(cache_get(&c, "ns.example.com", DNS_A, 0)->rrs[0].data.a[3] == 5);
    dns_rr_t glue2 = a_record("ns2.example.com", "\x07", 300);
    dns_rr_t answer2 = a_record("ns2.example.com", "\x08", 300);
    cache_put_rrset(&c, &glue2, 1, RANK_GLUE, 0);
    cache_put_rrset(&c, &answer2, 1, RANK_ANSWER, 0);
    e = cache_get(&c, "ns2.example.com", DNS_A, 0);
    CHECK(e->rrs[0].data.a[3] == 8 && e->rank == RANK_ANSWER);

    /* Full: the entry closest to expiry makes room. */
    int before = c.entries;
    char name[32];
    for (int i = 0; c.entries < 8; i++) {
        snprintf(name, sizeof(name), "fill%d.example.com", i);
        dns_rr_t rr = a_record(name, "\x09", (uint32_t)(1000 + i));
        cache_put_rrset(&c, &rr, 1, RANK_ANSWER, 0);
    }
    CHECK(before < 8);
    dns_rr_t extra = a_record("extra.example.com", "\x0a", 5000);
    cache_put_rrset(&c, &extra, 1, RANK_ANSWER, 0);
    CHECK(c.entries == 8 && cache_get(&c, "extra.example.com", DNS_A, 0) != NULL);
    CHECK(cache_get(&c, "www.example.org", DNS_MX, 0) == NULL); /* expired soonest (30) */

    cache_free(&c);
    CHECK(c.entries == 0);
    printf("cache tests passed\n");
    return 0;
}
