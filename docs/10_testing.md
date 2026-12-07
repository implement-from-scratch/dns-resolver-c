# Chapter 10: Testing

A resolver's job is to talk to servers on the Internet, which makes it awkward to test: the real servers' answers change, CI machines may have no outside DNS access, and the interesting cases (lost packets, truncated answers, loops, hostile responses) cannot be produced on demand. So the tests bring their own DNS.

```bash
make test                 # unit tests: the message format and the cache
make integration-test     # resolve against a fake hierarchy on loopback
make sanitize             # all of it under AddressSanitizer and UBSan
make valgrind             # all of it under valgrind
```

## A fake hierarchy

`tests/integration.py` starts four tiny DNS servers inside the test process, each on its own loopback address and all on one port, over UDP and TCP:

```text
127.0.0.1   root           delegates test. (with glue)
127.0.0.2   test.          delegates example.test. (with glue) and noglue.test. (without);
                           answers for ns.other.test; a referral to an unrelated zone
127.0.0.3   example.test.  A, AAAA, MX, multiple records, CNAMEs (same zone, other zone,
                           a loop), 12 and 30 long TXT records, a name it drops once,
                           a malformed answer
127.0.0.4   noglue.test.   an old server: answers EDNS queries with FORMERR
```

Every address in `127.0.0.0/8` reaches the local machine on Linux, so four servers can share one port, and `resolve -s 127.0.0.1 -p PORT` treats the first as its root. The servers are a few hundred lines of Python that build DNS messages with `struct`: no DNS library, so they send exactly the bytes a test needs, including a compression pointer that points at itself, and a truncated UDP answer that forces TCP. The first three understand EDNS: they answer a query's OPT record with their own and allow UDP answers up to the advertised size, at most 1232 bytes.

The checks cover:

- following two referrals with glue to an answer, and the trace of each step;
- AAAA, MX, and multiple A records;
- a CNAME answered in the same response, and one that sends resolution back to the root;
- a glueless referral, resolved by a nested lookup;
- NXDOMAIN (exit status 2) and NODATA (exit status 0 with a note);
- a truncated UDP answer retried over TCP, with all 30 records arriving;
- a dropped UDP query, retried after the timeout;
- a CNAME loop, a referral to an unrelated zone, and a malformed answer, each stopped with a clear error;
- with EDNS, a 1000-byte answer over UDP; with `-b 0`, the same answer over TCP;
- a server that rejects EDNS, asked again without it;
- with two names in one run: a cached delegation (the second lookup takes one query), a cached answer, NXDOMAIN, NODATA, and alias (no query at all), and `-n`, which turns the cache off;
- recursive mode, an invalid name, and an unknown record type.

## The message format on its own

`tests/test_dns.c` checks the exact bytes of a query, parses a response whose names are compressed three different ways, and then attacks the parser: every prefix of that response, a pointer to itself, a pointer forwards, a reserved label type, an A record of the wrong size, a record count past the end of the message, and a 200-label name built from a chain of backward pointers. Each must be rejected, and AddressSanitizer and valgrind confirm that rejecting them reads nothing outside the message. It also checks the OPT record a query carries, the extended rcode of a response, and the rejection of two OPT records or one with a name.

`tests/test_cache.c` passes the time in as a number, so it tests expiry without waiting: TTLs that count down in copies, entries that vanish at their expiry, TTL 0 not cached, a huge TTL cut to a day, negative entries, ranks (glue cannot replace an answer; an answer replaces glue), and eviction of the entry closest to expiry when the cache is full.

## Trying it for real

On a machine with Internet access, the same program resolves real names from the real root servers:

```bash
./resolve -v example.com
./resolve -t MX -v gmail.com
./resolve -t AAAA www.wikipedia.org
```

The trace shows the root referring to the top-level domain's servers, those referring to the domain's own servers, and so on. Real responses use compression heavily and often include glue for several servers.

## Next steps

- **IPv6 transport**: use AAAA glue and `AF_INET6` sockets when available.
- **A stub server**: listen on port 53 and answer other programs' queries with this resolver, which turns `resolve` into a small recursive resolver, and makes the cache last between queries.
- **DNSSEC validation**, which chapter 9 outlines.
