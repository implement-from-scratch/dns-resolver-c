#include "resolver.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_STEPS 40 /* queries for one name, all referrals and CNAMEs included */
#define MAX_CNAMES 8 /* aliases followed before giving up */
#define MAX_DEPTH 4  /* nested lookups of name server addresses */
#define MAX_SERVERS 16

/* Thirteen root server names exist (a to m); these are the IPv4 addresses
 * of several of them, from IANA's root hints file. Any one is enough to
 * start. */
static const char *const ROOT_HINTS[] = {
    "198.41.0.4",    /* a.root-servers.net */
    "192.33.4.12",   /* c.root-servers.net */
    "199.7.91.13",   /* d.root-servers.net */
    "192.5.5.241",   /* f.root-servers.net */
    "192.36.148.17", /* i.root-servers.net */
    "193.0.14.129",  /* k.root-servers.net */
    "202.12.27.33",  /* m.root-servers.net */
};

void resolver_init(resolver_t *r)
{
    memset(r, 0, sizeof(*r));
    for (size_t i = 0; i < sizeof(ROOT_HINTS) / sizeof(ROOT_HINTS[0]); i++) {
        r->roots[r->nroots++] = ROOT_HINTS[i];
    }
    r->net.port = 53;
    r->net.timeout_ms = 2000;
    r->net.tries = 2;
}

/* Query IDs come from the kernel's random number generator: an attacker who
 * could predict them could forge answers (chapter 7). */
static uint16_t random_id(void)
{
    uint16_t id = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        if (read(fd, &id, sizeof(id)) != (ssize_t)sizeof(id)) {
            id = 0;
        }
        close(fd);
    }
    return id ? id : (uint16_t)(getpid() ^ rand());
}

typedef struct {
    char addrs[MAX_SERVERS][16]; /* dotted IPv4 */
    int count;
} servers_t;

static void add_server(servers_t *s, const char *addr)
{
    for (int i = 0; i < s->count; i++) {
        if (strcmp(s->addrs[i], addr) == 0) {
            return;
        }
    }
    if (s->count < MAX_SERVERS) {
        snprintf(s->addrs[s->count++], sizeof(s->addrs[0]), "%s", addr);
    }
}

static void format_a(const dns_rr_t *rr, char *out, size_t len)
{
    snprintf(out, len, "%u.%u.%u.%u", rr->data.a[0], rr->data.a[1], rr->data.a[2], rr->data.a[3]);
}

static void add_result(result_t *res, const dns_rr_t *rr)
{
    if (res->count < MAX_RESULT) {
        res->records[res->count++] = *rr;
    }
}

/* Asks each server in turn until one answers. Returns 0 with the parsed
 * message, or -1. */
static int ask(resolver_t *r,
               const servers_t *servers,
               const char *name,
               uint16_t type,
               bool rd,
               dns_msg_t *msg,
               char *server_used)
{
    uint8_t query[512];
    static uint8_t resp[65535];
    for (int i = 0; i < servers->count; i++) {
        size_t qlen = dns_build_query(query, sizeof(query), random_id(), name, type, rd);
        if (qlen == 0) {
            return -1;
        }
        r->queries++;
        int n = dns_exchange(&r->net, servers->addrs[i], query, qlen, resp, sizeof(resp));
        if (n < 0) {
            if (r->trace) {
                fprintf(r->trace, ";; no answer from %s\n", servers->addrs[i]);
            }
            continue;
        }
        char err[128];
        if (dns_parse(resp, (size_t)n, msg, err, sizeof(err)) != 0) {
            if (r->trace) {
                fprintf(r->trace, ";; bad response from %s: %s\n", servers->addrs[i], err);
            }
            continue;
        }
        int rcode = msg->flags & 0xf;
        if (rcode != DNS_NOERROR && rcode != DNS_NXDOMAIN) {
            if (r->trace) {
                fprintf(r->trace, ";; %s from %s\n", dns_rcode_name(rcode), servers->addrs[i]);
            }
            continue; /* SERVFAIL, REFUSED: another server may do better */
        }
        snprintf(server_used, 16, "%s", servers->addrs[i]);
        return 0;
    }
    return -1;
}

static int iterate(resolver_t *r, const char *name, uint16_t type, result_t *res, int depth);

/* The addresses of a referral's name servers: glue records from the
 * additional section if the parent sent them, otherwise looked up from
 * scratch. */
static void referral_servers(resolver_t *r, const dns_msg_t *msg, servers_t *next, int depth)
{
    next->count = 0;
    for (int i = 0; i < msg->nscount; i++) {
        if (msg->ns[i].type != DNS_NS) {
            continue;
        }
        for (int j = 0; j < msg->arcount; j++) {
            if (msg->ar[j].type == DNS_A &&
                dns_name_equal(msg->ar[j].name, msg->ns[i].data.target)) {
                char addr[16];
                format_a(&msg->ar[j], addr, sizeof(addr));
                add_server(next, addr);
            }
        }
    }
    if (next->count > 0 || depth >= MAX_DEPTH) {
        return;
    }
    /* No glue: the name servers live outside the zone being delegated, so
     * their addresses must be resolved like any other name. Each nested
     * lookup gets its own result: a static one would be overwritten by the
     * lookups nested inside it. */
    result_t *sub = malloc(sizeof(*sub));
    if (sub == NULL) {
        return;
    }
    for (int i = 0; i < msg->nscount && next->count == 0; i++) {
        if (msg->ns[i].type != DNS_NS) {
            continue;
        }
        char ns_name[DNS_MAX_NAME + 1];
        snprintf(ns_name, sizeof(ns_name), "%s", msg->ns[i].data.target);
        memset(sub, 0, sizeof(*sub));
        if (iterate(r, ns_name, DNS_A, sub, depth + 1) == 0) {
            for (int k = 0; k < sub->count; k++) {
                if (sub->records[k].type == DNS_A) {
                    char addr[16];
                    format_a(&sub->records[k], addr, sizeof(addr));
                    add_server(next, addr);
                }
            }
        }
    }
    free(sub);
}

static int iterate(resolver_t *r, const char *name, uint16_t type, result_t *res, int depth)
{
    servers_t servers = {.count = 0};
    for (int i = 0; i < r->nroots; i++) {
        add_server(&servers, r->roots[i]);
    }
    char current[DNS_MAX_NAME + 1];
    snprintf(current, sizeof(current), "%s", name);
    char zone[DNS_MAX_NAME + 1] = ""; /* the zone the servers are for: the root */
    int cnames = 0;
    dns_msg_t *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        snprintf(res->error, sizeof(res->error), "out of memory");
        return -1;
    }
    int status = -1;
    for (int step = 0; step < MAX_STEPS; step++) {
        char server[16];
        if (ask(r, &servers, current, type, false, msg, server) != 0) {
            snprintf(res->error, sizeof(res->error), "no server for zone '%s.' answered", zone);
            break;
        }
        int rcode = msg->flags & 0xf;
        if (rcode == DNS_NXDOMAIN) {
            if (r->trace) {
                fprintf(
                    r->trace, ";; %s %s at %s: NXDOMAIN\n", current, dns_type_name(type), server);
            }
            res->rcode = DNS_NXDOMAIN;
            status = 0;
            break;
        }

        /* An answer: records of the type asked for, perhaps after CNAMEs. */
        const char *cname = NULL;
        bool answered = false;
        for (int i = 0; i < msg->ancount; i++) {
            const dns_rr_t *rr = &msg->an[i];
            if (rr->type == DNS_CNAME && type != DNS_CNAME && dns_name_equal(rr->name, current)) {
                add_result(res, rr);
                cname = rr->data.target;
                snprintf(current, sizeof(current), "%s", cname);
            } else if (rr->type == type && dns_name_equal(rr->name, current)) {
                add_result(res, rr);
                answered = true;
            }
        }
        if (answered) {
            if (r->trace) {
                fprintf(r->trace, ";; %s %s at %s: answer\n", current, dns_type_name(type), server);
            }
            res->rcode = DNS_NOERROR;
            status = 0;
            break;
        }
        if (cname) {
            /* An alias whose target is not in this answer: start over from
             * the root for the target, which may be in a different zone. */
            if (r->trace) {
                fprintf(r->trace, ";; alias at %s: now resolving %s\n", server, current);
            }
            if (++cnames > MAX_CNAMES) {
                snprintf(res->error,
                         sizeof(res->error),
                         "more than %d aliases (a CNAME loop?)",
                         MAX_CNAMES);
                break;
            }
            servers.count = 0;
            for (int i = 0; i < r->nroots; i++) {
                add_server(&servers, r->roots[i]);
            }
            zone[0] = '\0';
            continue;
        }

        /* A referral: no answer, NS records for a zone closer to the name. */
        const char *child = NULL;
        for (int i = 0; i < msg->nscount; i++) {
            if (msg->ns[i].type == DNS_NS) {
                child = msg->ns[i].name;
                break;
            }
        }
        if (child && !(msg->flags & DNS_AA)) {
            /* The new zone must contain the name and be below the current
             * one; anything else is a broken or hostile server sending us
             * sideways or back up, which could loop forever. */
            if (!dns_name_in_zone(current, child) || !dns_name_in_zone(child, zone) ||
                dns_name_equal(child, zone)) {
                snprintf(
                    res->error, sizeof(res->error), "bad referral from %s to '%s.'", server, child);
                break;
            }
            snprintf(zone, sizeof(zone), "%s", child);
            servers_t next;
            referral_servers(r, msg, &next, depth);
            if (r->trace) {
                fprintf(r->trace,
                        ";; %s %s at %s: referral to %s. (%d server%s)\n",
                        current,
                        dns_type_name(type),
                        server,
                        zone,
                        next.count,
                        next.count == 1 ? "" : "s");
            }
            if (next.count == 0) {
                snprintf(res->error,
                         sizeof(res->error),
                         "no address for any name server of '%s.'",
                         zone);
                break;
            }
            servers = next;
            continue;
        }

        /* Authoritative, no error, no records: the name exists but has no
         * records of this type ("NODATA"). */
        if (r->trace) {
            fprintf(r->trace,
                    ";; %s %s at %s: no records of this type\n",
                    current,
                    dns_type_name(type),
                    server);
        }
        res->rcode = DNS_NOERROR;
        status = 0;
        break;
    }
    if (status != 0 && res->error[0] == '\0') {
        snprintf(res->error, sizeof(res->error), "gave up after %d queries", MAX_STEPS);
    }
    free(msg);
    return status;
}

int resolve(resolver_t *r, const char *name, uint16_t type, result_t *result)
{
    memset(result, 0, sizeof(*result));
    if (!r->recursive) {
        return iterate(r, name, type, result, 0);
    }
    /* Recursive mode: one question to one resolver, which does the work. */
    servers_t one = {.count = 0};
    add_server(&one, r->roots[0]);
    dns_msg_t *msg = malloc(sizeof(*msg));
    char server[16];
    if (msg == NULL || ask(r, &one, name, type, true, msg, server) != 0) {
        snprintf(result->error, sizeof(result->error), "no answer from %s", r->roots[0]);
        free(msg);
        return -1;
    }
    result->rcode = msg->flags & 0xf;
    for (int i = 0; i < msg->ancount; i++) {
        add_result(result, &msg->an[i]);
    }
    free(msg);
    return 0;
}
