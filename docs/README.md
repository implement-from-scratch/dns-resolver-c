# dns-resolver-c Documentation

This guide builds `resolve`, an iterative DNS resolver: it builds queries, parses responses (compression included, safely), talks UDP and TCP with EDNS(0), walks from the root servers down through referrals, glue, and aliases, and caches what it learns. Read the chapters in order; each one explains one part of the code and names the file it lives in.

## Part 1: The Protocol

1. [How DNS Works](./01_how_dns_works.md): the tree of zones, referrals, and iterative versus recursive lookups.
2. [The Message Format](./02_the_message_format.md): the header, the sections, and building a query (`src/dns.c`).
3. [Names and Compression](./03_names_and_compression.md): labels, pointers, and reading names from hostile input (`src/dns.c`).
4. [Parsing Responses](./04_parsing_responses.md): resource records, record data, and limits (`src/dns.c`).

## Part 2: Resolving

5. [UDP and TCP](./05_udp_and_tcp.md): retries, matching responses to queries, and truncation (`src/transport.c`).
6. [EDNS(0)](./06_edns.md): the OPT record, larger UDP answers, extended response codes, and old servers (`src/dns.c`, `src/resolver.c`).
7. [Iterative Resolution](./07_iterative_resolution.md): referrals, glue, glueless servers, CNAMEs, and negative answers (`src/resolver.c`).
8. [Caching](./08_caching.md): RRsets, TTLs, negative caching, starting at the closest known zone, and ranks (`src/cache.c`, `src/resolver.c`).
9. [Trust and Spoofing](./09_trust_and_spoofing.md): random IDs, the Kaminsky attack, bailiwick, and DNSSEC (`src/resolver.c`).

## Part 3: Proving It Works

10. [Testing](./10_testing.md): a fake DNS hierarchy on loopback addresses, and attacks on the parser (`tests/`).
