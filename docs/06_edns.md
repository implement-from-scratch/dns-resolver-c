# Chapter 06: EDNS(0)

The DNS of RFC 1035 was frozen in 1987: 512-byte UDP messages, 4 bits of response code, and no room for new flags. **EDNS(0)**, the Extension Mechanisms for DNS (RFC 6891, first published in 1999), adds all three without changing the message format, by putting a fake record in the additional section.

## The OPT pseudo-record

An OPT record has the shape of any other record (name, type, class, TTL, data length, data) but uses each field for something else:

```text
name     00            always the root
type     00 29         41, OPT
class    04 d0         1232: the largest UDP payload the sender can receive
TTL      00            extended rcode: the upper 8 bits of a 12-bit response code
         00            EDNS version: 0
         00 00         flags: the top bit is DO, "I want DNSSEC records"
rdlen    00 00         options follow here (cookies, client subnet, padding, ...)
```

It is a *pseudo*-record: it describes the message, not anything in the DNS, and must never be cached or passed on. A message may carry at most one, and only in the additional section.

`dns_build_query` adds it when asked to:

```c
    /*
     * EDNS(0), RFC 6891: an OPT pseudo-record in the additional section.
     * Its fields are reused: the name is the root, the class is our UDP
     * payload size, and the TTL holds the extended rcode (8 bits), the
     * EDNS version (8 bits), and flags (16 bits, DO for DNSSEC).
     *
     *   00 | 00 29 | size | 00 | 00 | 00 00 | 00 00
     *  root  OPT          ext   ver  flags   rdlen
     */
    if (len + 11 > cap) {
        return 0;
    }
    uint8_t *opt = buf + len;
    opt[0] = 0;
    put16(opt + 1, DNS_OPT);
    put16(opt + 3, edns_size);
    memset(opt + 5, 0, 6); /* extended rcode, version 0, flags, no options */
    put16(buf + 10, 1);    /* arcount */
    return len + 11;
```

## Why 1232

A server that sees the OPT record may send UDP responses up to the advertised size instead of 512. The size `resolve` advertises, 1232, is the value that DNS Flag Day 2020 settled on: the IPv6 minimum MTU of 1280 bytes, minus 40 for the IPv6 header and 8 for the UDP header. A datagram that size crosses any IPv6 path, and practically any IPv4 one, without being split into IP fragments. Older software advertised 4096, and the resulting fragments caused two problems: many firewalls drop them, so large answers silently vanished, and an attacker who can guess where a response is split can forge the second fragment, which carries no DNS ID to check.

The transport has to accept what was advertised, so the query's size goes down to `dns_exchange`:

```c
        uint16_t edns = rejects_edns(r, server) ? 0 : r->edns_size;
        size_t qlen = dns_build_query(query, sizeof(query), random_id(), name, type, rd, edns);
        if (qlen == 0) {
            return -1;
        }
        r->queries++;
        size_t udp_max = edns ? edns : DNS_MAX_UDP;
        int n = dns_exchange(&r->net, server, query, qlen, udp_max, resp, sizeof(resp));
```

Answers larger than the advertised size are still truncated and retried over TCP. The test suite has a 1000-byte answer of twelve TXT records. From CI, with EDNS (the default) and without (`-b 0`):

```text
$ resolve -v -t TXT medium.example.test
...
;; 3 queries, 0 over TCP
$ resolve -v -b 0 -t TXT medium.example.test
...
;; 3 queries, 1 over TCP
```

## Reading OPT in a response

A server that understands EDNS answers with an OPT record of its own. `dns_parse` checks the rules and takes the fields apart:

```c
            if (rr->type == DNS_OPT && s != 2) {
                FAIL("OPT record outside the additional section");
            }
            if (rr->type == DNS_OPT) {
                if (out->edns) {
                    FAIL("two OPT records");
                }
                if (rr->name[0] != '\0') {
                    FAIL("OPT record with a name other than the root");
                }
                /* The class and TTL fields of OPT hold EDNS data. The upper
                 * 8 bits of the rcode extend the header's 4. */
                out->edns = true;
                out->udp_size = rr->cls;
                out->edns_version = (uint8_t)(rr->ttl >> 16);
                out->rcode = (int)(rr->ttl >> 24) << 4 | (out->flags & 0xf);
            }
```

The response code is now 12 bits: 4 in the header, 8 in the OPT record. That is why `dns_msg_t` has an `rcode` field and the resolver no longer reads `flags & 0xf`. Codes 0 to 15 look the same either way; the first code that needs the extension is 16, `BADVERS`, "I do not speak that EDNS version". The unit test builds such a response.

## Servers that predate EDNS

RFC 6891 asks a server that does not understand OPT to answer `FORMERR` (or `NOTIMP`), and the client to try again without it. `ask_one` does that, and remembers the server for the rest of the run:

```c
        /* A server that predates EDNS may answer an OPT record with
         * FORMERR or NOTIMP; one that knows only another version, with
         * BADVERS. Remember it and ask again without. */
        if (edns &&
            (msg->rcode == DNS_FORMERR || msg->rcode == DNS_NOTIMP || msg->rcode == DNS_BADVERS)) {
```

The test suite's server for `noglue.test.` behaves like such an old server:

```text
;; www.noglue.test A at 127.0.0.2: referral to noglue.test. (1 server)
;; FORMERR from 127.0.0.4 with EDNS; retrying without
;; www.noglue.test A at 127.0.0.4: answer
```

Worse servers did not answer at all when they saw an OPT record, and for years resolvers treated a timeout as a possible EDNS problem and retried without it. That made every real outage slower to detect. On DNS Flag Day 2019 the major resolvers stopped doing it: a server that times out is now simply down. `resolve` follows suit and retries only after an explicit error.

## What EDNS carries besides the size

The OPT record's data holds options, each a code, a length, and a value. Among those in use: **DNS cookies** (RFC 7873), a token that lets a server recognize a client it has seen before and makes off-path forgery much harder; **Client Subnet** (RFC 7871), which tells an authoritative server roughly where the end user is, for content delivery networks; and **padding** (RFC 7830), which hides the length of encrypted queries. The DO flag asks for DNSSEC signatures, which is why a validating resolver cannot work without EDNS. `resolve` sends no options and no flags.
