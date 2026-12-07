# DNS Resolver in C

`resolve`, an iterative DNS resolver built from scratch: it starts at the root servers and asks its way down the tree of zones, following referrals and glue, resolving glueless name servers, and chasing CNAMEs, over UDP with EDNS(0) and retries, and over TCP when an answer is truncated. It caches answers, negative answers, and delegations for their TTL, keeping only what each server may speak for. The message parser handles name compression and rejects malformed or hostile responses. It is an educational implementation, not meant for production use.

```text
$ ./resolve -v www.example.test        (against the test suite's fake servers)
;; www.example.test A at 127.0.0.1: referral to test. (1 server)
;; www.example.test A at 127.0.0.2: referral to example.test. (1 server)
;; www.example.test A at 127.0.0.3: answer
www.example.test.	300	A	192.0.2.10
;; 3 queries, 0 over TCP
```

## Architecture Overview

```text
+------------+     +---------------+     +----------------+     +---------+
| main.c     | --> | resolver.c    | --> | transport.c    | --> | network |
| options,   |     | referrals,    |     | UDP, retries,  |     +---------+
| output     |     | CNAMEs, EDNS  |     | TCP fallback   |
+------------+     | fallback      |     +----------------+
                   +---------------+
                      |         |
                      v         v
              +-----------+  +------------------------+
              | cache.c   |  | dns.c                  |
              | RRsets by |  | build queries (OPT),   |
              | name+type |  | parse responses        |
              +-----------+  +------------------------+
```

- **`src/dns.c`**: the RFC 1035 message format: building queries (with an EDNS(0) OPT record), reading compressed names (backward pointers only, 255-byte limit), parsing A, AAAA, NS, CNAME, MX, TXT, SOA, and OPT records, printing them.
- **`src/transport.c`**: one query to one server: UDP on a connected socket with timeouts and retries, responses matched by ID and question, TCP with length prefixes when the TC flag is set.
- **`src/resolver.c`**: the iterative walk from the root hints or the closest cached zone: answers, aliases, referrals with glue, nested lookups for glueless servers, NXDOMAIN and NODATA, retries without EDNS for old servers, and limits that keep every loop finite; also a recursive mode.
- **`src/cache.c`**: a hash table of RRsets and negative answers keyed by name and type, with expiry, remaining-TTL copies, credibility ranks, and bounded size.
- **`src/main.c`**: the `resolve` command.

## Memory Layout

A response is parsed into one `dns_msg_t`, allocated per lookup step. Names are decoded into fixed 256-byte buffers, and record data into a union:

```text
dns_msg_t (about 77 KB, heap)
+------------------------------+
| id, flags                    |
| qname[256], qtype, qclass    |
| an[32]  ns[32]  ar[32]       | -- each a dns_rr_t:
| ancount nscount arcount      |    +--------------------------------------+
+------------------------------+    | name[256]  type  class  ttl  rdlen   |
                                    | data: a[4] | aaaa[16] | target[256]  |
                                    |       | mx {pref, exchange[256]}     |
                                    |       | soa {mname, rname, 5 x u32}  |
                                    |       | txt {len, text[256]}         |
                                    +--------------------------------------+

wire format of a compressed name (reading never follows a pointer forward):
  offset 12:  03 w w w 07 e x a m p l e 03 c o m 00
  offset 33:  c0 0c                        -> "www.example.com"
  offset 45:  03 w e b c0 10               -> "web" + "example.com"
```

A cache entry (`cache_entry_t`, in a 256-bucket hash table with chaining) holds a name, a type, its kind (RRset, NODATA, NXDOMAIN), a rank, its expiry time, and a heap array of `dns_rr_t` copies.

Records past 32 in a section are parsed (to validate them and find the next section) and dropped, so a hostile response cannot make the parser allocate without bound.

## How it Works

1. **Cache first**: an answer, NODATA, NXDOMAIN, or an alias for the name may already be known. If not, start at the closest zone whose servers are cached, or at the root servers' addresses (or `-s` servers).
2. **Ask** each server in turn: a query with a random ID and an OPT record over UDP; retry on timeout; TCP if truncated; ignore anything that does not match; ask again without EDNS if the server rejects it.
3. **Answer**: records of the type asked for, perhaps after CNAMEs, end the lookup. Cache them.
4. **Alias** into another zone: start again for the target (at most 8 times).
5. **Referral**: NS records for a zone strictly below the current one that contains the name; cache them and their in-zone glue; use the glue addresses, or resolve the servers' names first (at most 4 levels deep).
6. **NXDOMAIN** (exit 2) or **NODATA** (exit 0, no records) end the lookup, and are cached for the SOA's negative TTL.

## Building and Testing

Linux. Requires a C11 compiler, `make`, and Python 3 for the integration test (which needs no network).

```bash
make build                     # ./resolve
./resolve -v example.com       # real servers (needs Internet access)
./resolve -t MX gmail.com
./resolve -v example.com www.example.com   # the second starts at example.com's servers
make test                      # unit tests (the message format, hostile inputs, the cache)
make integration-test          # resolve against a fake DNS hierarchy on 127.0.0.1-4
make check                     # format-check, cppcheck, docs-check, unit and integration tests
make sanitize                  # everything under ASan and UBSan
make valgrind                  # everything under valgrind
make docker-check              # check and sanitize inside the Dockerfile's image
```

Formatting uses clang-format 18.1.8 (`pipx install clang-format==18.1.8`), the version CI pins.

## Documentation

The guide in [docs/](docs/README.md) explains the code chapter by chapter:

1. [How DNS Works](docs/01_how_dns_works.md)
2. [The Message Format](docs/02_the_message_format.md)
3. [Names and Compression](docs/03_names_and_compression.md)
4. [Parsing Responses](docs/04_parsing_responses.md)
5. [UDP and TCP](docs/05_udp_and_tcp.md)
6. [EDNS(0)](docs/06_edns.md)
7. [Iterative Resolution](docs/07_iterative_resolution.md)
8. [Caching](docs/08_caching.md)
9. [Trust and Spoofing](docs/09_trust_and_spoofing.md)
10. [Testing](docs/10_testing.md)

## Limitations

IPv4 servers only (AAAA records are fetched and printed). The cache lasts one run (one command line). No EDNS options or DNSSEC validation. Seven record types are decoded; others are skipped.

## License

MIT. See [LICENSE](LICENSE).
