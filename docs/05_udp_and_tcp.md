# Chapter 05: UDP and TCP

DNS normally runs over UDP: one datagram out, one back, no connection to set up. That makes a lookup a single round trip, but UDP delivers nothing reliably, and a classic DNS message over UDP may be at most 512 bytes. `src/transport.c` handles both problems.

## One server, one query

```c
int dns_exchange(transport_t *t,
                 const char *server,
                 const uint8_t *query,
                 size_t qlen,
                 size_t udp_max,
                 uint8_t *resp,
                 size_t cap)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(t->port);
    if (inet_pton(AF_INET, server, &addr.sin_addr) != 1) {
        return -1;
    }
    int n = udp_exchange(t, &addr, query, qlen, resp, cap < udp_max ? cap : udp_max);
    if (n >= 4 && (resp[2] << 8 | resp[3]) & DNS_TC) {
        /* The answer did not fit in a UDP datagram: ask again over TCP. */
        return tcp_exchange(t, &addr, query, qlen, resp, cap);
    }
    return n;
}
```

## UDP with retries

A query or its response can be lost, so `udp_exchange` waits a bounded time for an answer and sends the query again if none arrives (twice by default, two seconds each). Each wait uses `poll` with a deadline, so a server that never answers costs a known, limited time.

The socket is `connect`ed to the server. For UDP that sets up no connection; it only tells the kernel to discard datagrams from any other address, which removes one easy way to inject a fake answer.

The integration test's fake server drops the first query for one name; `resolve` must time out, retry, and get the answer from the second attempt.

## Is this our answer?

A datagram arriving on the socket is not necessarily the answer to the query just sent. It may be a late answer to an earlier attempt, or a forgery. Before accepting it, the transport compares it with the query:

```c
static int matches(const uint8_t *query, size_t qlen, const uint8_t *resp, size_t rlen)
{
    /* The question ends after the name's final zero byte, type, and class.
     * (An OPT record may follow it in the query, but not in the response.) */
    size_t qend = 12;
    while (qend < qlen && query[qend] != 0) {
        qend += 1 + query[qend];
    }
    qend += 5;
    if (qend > qlen || rlen < qend || resp[0] != query[0] || resp[1] != query[1] ||
        !(resp[2] & 0x80)) {
        return 0;
    }
    /* Same question section: the bytes after the 12-byte header. Servers
     * echo it back unchanged, although they may change the letter case. */
    for (size_t i = 12; i < qend; i++) {
        unsigned char a = query[i];
        unsigned char b = resp[i];
        if (a != b && !((a | 0x20) == (b | 0x20) && (a | 0x20) >= 'a' && (a | 0x20) <= 'z')) {
            return 0;
        }
    }
    return 1;
}
```

The response must carry the same ID, have the QR bit set, and repeat the same question. Letter case may differ, because names are case-insensitive, and some resolvers deliberately randomize the case of queries as extra protection against forgery (chapter 9). Anything that does not match is ignored, and the transport keeps waiting until the deadline.

## Too big for UDP: TCP

Some answers are larger than 512 bytes: many records, long TXT records, DNSSEC signatures. The server then sends what fits, or just the header and question, with the **TC** (truncated) flag set. The client retries the same query over TCP:

```c
    uint8_t len[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen};
    if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) == 0 &&
        write_all(fd, len, 2, deadline) == 0 && write_all(fd, query, qlen, deadline) == 0 &&
        read_all(fd, len, 2, deadline) == 0) {
```

TCP is a byte stream with no message boundaries, so over TCP every DNS message is preceded by its length as a 2-byte integer. A TCP response can be up to 65,535 bytes. The integration test asks for 30 long TXT records (about 2.6 KB), gets a truncated UDP response, and requires all 30 records via TCP.

## What modern resolvers add

512 bytes is the limit only for a client that says nothing more. With **EDNS(0)**, a client advertises that it accepts larger UDP responses, and most answers that would have needed TCP fit in one datagram. That is why `dns_exchange` takes `udp_max`: 512, or the size the query advertised. [The next chapter](./06_edns.md) covers it.

DNS can also run over TLS (port 853) and HTTPS, which encrypt the queries; the message format inside is the same.
