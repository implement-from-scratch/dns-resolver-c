#include "cache.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Names are compared without regard to case, so they are stored in lower
 * case, without a final dot. */
static void normalize(const char *name, char *out)
{
    size_t n = 0;
    for (; n < DNS_MAX_NAME && name[n]; n++) {
        out[n] = (char)tolower((unsigned char)name[n]);
    }
    if (n > 0 && out[n - 1] == '.') {
        n--;
    }
    out[n] = '\0';
}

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

void cache_init(cache_t *c, int max_entries)
{
    memset(c, 0, sizeof(*c));
    c->max_entries = max_entries;
}

static void free_entry(cache_entry_t *e)
{
    free(e->rrs);
    free(e);
}

void cache_free(cache_t *c)
{
    for (int b = 0; b < CACHE_BUCKETS; b++) {
        cache_entry_t *e = c->buckets[b];
        while (e) {
            cache_entry_t *next = e->next;
            free_entry(e);
            e = next;
        }
        c->buckets[b] = NULL;
    }
    c->entries = 0;
}

/* Unlinks and frees the entry that *link points to. */
static void remove_at(cache_t *c, cache_entry_t **link)
{
    cache_entry_t *e = *link;
    *link = e->next;
    free_entry(e);
    c->entries--;
}

/* Makes room for one entry: drop everything expired, and if that frees
 * nothing, the entry closest to expiring. */
static void make_room(cache_t *c, long now)
{
    if (c->entries < c->max_entries) {
        return;
    }
    cache_entry_t **soonest = NULL;
    for (int b = 0; b < CACHE_BUCKETS; b++) {
        cache_entry_t **link = &c->buckets[b];
        while (*link) {
            if ((*link)->expires <= now) {
                remove_at(c, link);
                continue;
            }
            if (soonest == NULL || (*link)->expires < (*soonest)->expires) {
                soonest = link;
            }
            link = &(*link)->next;
        }
    }
    if (c->entries >= c->max_entries && soonest != NULL) {
        remove_at(c, soonest);
    }
}

static cache_entry_t **find(cache_t *c, const char *key, uint16_t type)
{
    cache_entry_t **link = &c->buckets[bucket_of(key, type)];
    while (*link && !((*link)->type == type && strcmp((*link)->name, key) == 0)) {
        link = &(*link)->next;
    }
    return link;
}

/* Inserts or replaces the entry for key/type, taking ownership of rrs.
 * A valid entry of a higher rank is kept instead. */
static void store(cache_t *c,
                  const char *name,
                  uint16_t type,
                  cache_kind_t kind,
                  cache_rank_t rank,
                  uint32_t ttl,
                  dns_rr_t *rrs,
                  int count,
                  long now)
{
    char key[DNS_MAX_NAME + 1];
    normalize(name, key);
    if (ttl == 0) {
        free(rrs);
        return;
    }
    if (ttl > CACHE_MAX_TTL) {
        ttl = CACHE_MAX_TTL;
    }
    cache_entry_t **link = find(c, key, type);
    if (*link) {
        if ((*link)->expires > now && (*link)->rank > rank) {
            free(rrs);
            return;
        }
        remove_at(c, link);
    }
    make_room(c, now);
    cache_entry_t *e = calloc(1, sizeof(*e));
    if (e == NULL) {
        free(rrs);
        return;
    }
    snprintf(e->name, sizeof(e->name), "%s", key);
    e->type = type;
    e->kind = kind;
    e->rank = rank;
    e->expires = now + (long)ttl;
    e->count = count;
    e->rrs = rrs;
    link = &c->buckets[bucket_of(key, type)];
    e->next = *link;
    *link = e;
    c->entries++;
}

void cache_put_rrset(cache_t *c, const dns_rr_t *rrs, int count, cache_rank_t rank, long now)
{
    if (count <= 0) {
        return;
    }
    uint32_t ttl = rrs[0].ttl;
    for (int i = 1; i < count; i++) {
        if (rrs[i].ttl < ttl) {
            ttl = rrs[i].ttl;
        }
    }
    dns_rr_t *copy = malloc(sizeof(*copy) * (size_t)count);
    if (copy == NULL) {
        return;
    }
    memcpy(copy, rrs, sizeof(*copy) * (size_t)count);
    store(c, rrs[0].name, rrs[0].type, CACHE_RRSET, rank, ttl, copy, count, now);
}

void cache_put_negative(cache_t *c, const char *name, uint16_t type, uint32_t ttl, long now)
{
    store(c, name, type, type == 0 ? CACHE_NXDOMAIN : CACHE_NODATA, RANK_ANSWER, ttl, NULL, 0, now);
}

const cache_entry_t *cache_get(cache_t *c, const char *name, uint16_t type, long now)
{
    char key[DNS_MAX_NAME + 1];
    normalize(name, key);
    cache_entry_t **link = find(c, key, type);
    if (*link && (*link)->expires <= now) {
        remove_at(c, link); /* expired: as if it were not there */
    }
    if (*link == NULL) {
        c->misses++;
        return NULL;
    }
    c->hits++;
    return *link;
}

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
