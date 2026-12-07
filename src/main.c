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
            "Usage: %s [-t TYPE] [-s SERVER]... [-p PORT] [-r] [-v] NAME\n"
            "  -t  record type: A (default), AAAA, NS, CNAME, MX, TXT, SOA\n"
            "  -s  start at this server instead of the root servers (repeatable)\n"
            "  -p  port to query (default 53)\n"
            "  -r  recursive: ask the first server to resolve the name for us\n"
            "  -v  trace every query\n",
            prog);
}

int main(int argc, char *argv[])
{
    static resolver_t r;
    static result_t res;
    resolver_init(&r);
    uint16_t type = DNS_A;
    bool custom_servers = false;
    int opt;
    while ((opt = getopt(argc, argv, "t:s:p:rvh")) != -1) {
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
    if (optind != argc - 1) {
        usage(argv[0]);
        return 64;
    }
    const char *name = argv[optind];
    setvbuf(stdout, NULL, _IOLBF, 0);

    if (resolve(&r, name, type, &res) != 0) {
        fprintf(stderr, "resolve: %s: %s\n", name, res.error);
        return 1;
    }
    if (res.rcode == DNS_NXDOMAIN) {
        fprintf(stderr, "resolve: %s: no such name (NXDOMAIN)\n", name);
        return 2;
    }
    if (res.rcode != DNS_NOERROR) {
        fprintf(stderr, "resolve: %s: %s\n", name, dns_rcode_name(res.rcode));
        return 1;
    }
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
    if (r.trace) {
        printf(";; %d queries, %d over TCP\n", r.queries, r.net.tcp_used);
    }
    return 0;
}
