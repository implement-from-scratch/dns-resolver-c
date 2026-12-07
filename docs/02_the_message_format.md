# Chapter 02: The Message Format

Queries and responses use the same binary format, defined in RFC 1035 in 1987 and essentially unchanged since. A message is a fixed header followed by four variable-length sections:

```text
+---------------------+
| header (12 bytes)   |  id, flags, and the number of entries in each section
+---------------------+
| question            |  the name, type, and class asked about
+---------------------+
| answer              |  records answering the question
+---------------------+
| authority           |  records naming the servers for a zone (referrals)
+---------------------+
| additional          |  records that might help, such as those servers' addresses
+---------------------+
```

## The header

```text
 0               1               2               3
+-------------------------------+-------------------------------+
|              ID               |QR| opcode |AA|TC|RD|RA|  0 |rcode|
+-------------------------------+-------------------------------+
|      question count           |       answer count            |
+-------------------------------+-------------------------------+
|      authority count          |       additional count        |
+-------------------------------+-------------------------------+
```

```c
#define DNS_QR 0x8000 /* this is a response */
#define DNS_AA 0x0400 /* authoritative answer */
#define DNS_TC 0x0200 /* truncated: retry over TCP */
#define DNS_RD 0x0100 /* recursion desired */
#define DNS_RA 0x0080 /* recursion available */
```

- **ID**: chosen by the client and copied into the response, so the client can match them up (and, chapter 9, so an attacker cannot easily forge a response).
- **QR**: 0 in a query, 1 in a response.
- **AA**: the responding server is authoritative for the name: this is the final word, not a referral.
- **TC**: the response did not fit and was cut short; ask again over TCP (chapter 5).
- **RD**: the client wants the server to resolve the name fully. `resolve` leaves it off when iterating, because it is doing that work itself.
- **rcode**: 0 for no error, 3 for NXDOMAIN ("no such name"), 2 for SERVFAIL, 5 for REFUSED, among others.

Every integer is **big-endian** ("network byte order"), whatever the machine's own order, so `dns.c` reads and writes them a byte at a time:

```c
static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}
```

## Building a query

A query is a header with one question:

```c
size_t dns_build_query(uint8_t *buf,
                       size_t cap,
                       uint16_t id,
                       const char *name,
                       uint16_t type,
                       bool recursion_desired,
                       uint16_t edns_size)
{
    if (cap < 12) {
        return 0;
    }
    memset(buf, 0, 12);
    put16(buf, id);
    put16(buf + 2, recursion_desired ? DNS_RD : 0);
    put16(buf + 4, 1); /* one question */
    size_t n = encode_name(buf + 12, cap - 12, name);
    if (n == 0 || 12 + n + 4 > cap) {
        return 0;
    }
    put16(buf + 12 + n, type);
    put16(buf + 12 + n + 2, DNS_CLASS_IN);
    size_t len = 12 + n + 4;
    if (edns_size == 0) {
        return len;
    }
    ...
}
```

The question is the name (chapter 3), the record **type** wanted, and the **class**, which is always `IN` (Internet) in practice. With `edns_size` set, an OPT record follows the question ([EDNS(0)](./06_edns.md)); `resolve` sends one by default. The unit test pins the exact bytes for `www.example.com`:

```text
be ef 01 00 00 01 00 00 00 00 00 00   header: id 0xbeef, RD, one question
03 77 77 77 07 65 78 61 6d 70 6c 65   3 www 7 example
03 63 6f 6d 00                        3 com, end
00 01 00 01                           type A, class IN
```

## Record types

```c
#define DNS_A 1
#define DNS_NS 2
#define DNS_CNAME 5
#define DNS_SOA 6
#define DNS_MX 15
#define DNS_TXT 16
#define DNS_AAAA 28
```

| Type | Holds |
| :--- | :--- |
| A | an IPv4 address (4 bytes) |
| AAAA | an IPv6 address (16 bytes) |
| NS | the name of a name server for the zone |
| CNAME | the canonical name this name is an alias for |
| MX | a mail server: a preference number and a name |
| TXT | free-form text strings |
| SOA | "start of authority": zone metadata, sent with negative answers |

There are dozens more (SRV, PTR, CAA, the DNSSEC types); `resolve` parses the record header of any type and decodes the data of these seven.
