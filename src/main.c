/* resolve: looks up a DNS name by asking the authoritative servers
 * directly, starting at the root. */
#include "resolver.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [-t TYPE] [-s SERVER]... [-p PORT] [-b SIZE] [-n] [-r] [-v] NAME...\n"
            "  -t  record type: A (default), AAAA, NS, CNAME, MX, TXT, SOA\n"
            "  -s  start at this server instead of the root servers (repeatable)\n"
            "  -p  port to query (default 53)\n"
            "  -b  UDP size to advertise with EDNS(0) (default 1232; 0: no EDNS)\n"
            "  -n  no cache: resolve each name from scratch\n"
            "  -r  recursive: ask the first server to resolve the name for us\n"
            "  -v  trace every query\n",
            prog);
}

/* Resolves one name and prints it as dig would. Returns the exit status
 * for it: 0, 1 for an error, 2 for NXDOMAIN. */
static int lookup(resolver_t *r, const char *name, uint16_t type)
{
    static result_t res;
    int queries = r->queries;
    int tcp = r->net.tcp_used;
    int status = 0;
    if (resolve(r, name, type, &res) != 0) {
        fprintf(stderr, "resolve: %s: %s\n", name, res.error);
        status = 1;
    } else if (res.rcode == DNS_NXDOMAIN) {
        fprintf(stderr, "resolve: %s: no such name (NXDOMAIN)\n", name);
        status = 2;
    } else if (res.rcode != DNS_NOERROR) {
        fprintf(stderr, "resolve: %s: %s\n", name, dns_rcode_name(res.rcode));
        status = 1;
    } else {
        for (int i = 0; i < res.count; i++) {
            char line[1024];
            dns_format_rr(&res.records[i], line, sizeof(line));
            puts(line);
        }
        bool any = false;
        for (int i = 0; i < res.count; i++) {
            any = any || res.records[i].type == type;
        }
        if (!any) {
            printf(";; no %s records for %s\n", dns_type_name(type), name);
        }
    }
    if (r->trace) {
        int n = r->queries - queries;
        printf(";; %d quer%s, %d over TCP\n", n, n == 1 ? "y" : "ies", r->net.tcp_used - tcp);
    }
    return status;
}

int main(int argc, char *argv[])
{
    static resolver_t r;
    static cache_t cache;
    resolver_init(&r);
    cache_init(&cache, 4096);
    r.cache = &cache;
    uint16_t type = DNS_A;
    bool custom_servers = false;
    int opt;
    while ((opt = getopt(argc, argv, "t:s:p:b:nrvh")) != -1) {
        switch (opt) {
            case 't':
                type = dns_type_from_name(optarg);
                if (type == 0) {
                    fprintf(stderr, "unknown record type '%s'\n", optarg);
                    return 64;
                }
                break;
            case 's':
                if (!custom_servers) {
                    r.nroots = 0;
                    custom_servers = true;
                }
                if (r.nroots < MAX_ROOTS) {
                    r.roots[r.nroots++] = optarg;
                }
                break;
            case 'p':
                r.net.port = (uint16_t)atoi(optarg);
                break;
            case 'b': {
                int size = atoi(optarg);
                if (size != 0 && (size < DNS_MAX_UDP || size > 65535)) {
                    fprintf(stderr, "EDNS size must be 0 or 512 to 65535\n");
                    return 64;
                }
                r.edns_size = (uint16_t)size;
                break;
            }
            case 'n':
                r.cache = NULL;
                break;
            case 'r':
                r.recursive = true;
                break;
            case 'v':
                r.trace = stdout;
                break;
            default:
                usage(argv[0]);
                return opt == 'h' ? 0 : 64;
        }
    }
    if (optind >= argc) {
        usage(argv[0]);
        return 64;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    int status = 0;
    for (int i = optind; i < argc; i++) {
        int s = lookup(&r, argv[i], type);
        if (s > status) {
            status = s;
        }
    }
    cache_free(&cache);
    return status;
}
