# Chapter 04: Parsing Responses

A response carries the question it answers and three lists of **resource records**. Every record has the same envelope, whatever its type:

```text
name | type (2) | class (2) | TTL (4) | data length (2) | data
```

## The record envelope

```c
static int
parse_rr(const uint8_t *msg, size_t len, size_t *pos, dns_rr_t *rr, char *err, size_t errlen)
{
    memset(rr, 0, sizeof(*rr));
    if (dns_read_name(msg, len, pos, rr->name) != 0) {
        FAIL("malformed record name at offset %zu", *pos);
    }
    if (*pos + 10 > len) {
        FAIL("record header cut short");
    }
    rr->type = get16(msg + *pos);
    rr->cls = get16(msg + *pos + 2);
    rr->ttl = get32(msg + *pos + 4);
    rr->rdlen = get16(msg + *pos + 8);
    *pos += 10;
    size_t start = *pos;
    size_t end = start + rr->rdlen;
    if (end > len) {
        FAIL("record data runs past the end of the message");
    }
    ...
}
```

The **TTL** ("time to live") says how many seconds the record may be cached. The **data length** is what makes the format extensible: a parser that does not understand a record type can still skip exactly its data and carry on with the next record. `resolve` decodes seven types and skips the rest.

## Record data

Each type has its own data layout:

```c
        case DNS_A:
            if (rr->rdlen != 4) {
                FAIL("A record with %u bytes of data", rr->rdlen);
            }
            memcpy(rr->data.a, msg + start, 4);
            break;
```

```c
        case DNS_NS:
        case DNS_CNAME:
            if (dns_read_name(msg, len, &p, rr->data.target) != 0 || p > end) {
                FAIL("malformed name in %s record", dns_type_name(rr->type));
            }
            break;
```

A name inside record data can be compressed with pointers anywhere earlier in the message, so it is read from the whole message, and must then end within the record's declared length. An A record must be exactly 4 bytes, an AAAA exactly 16. Anything else is an error: a resolver that copied "an address" of whatever length it was given would have a buffer overflow.

An SOA record's data is two names followed by five 32-bit numbers; the last, the `minimum`, is how long a negative answer may be cached.

## Sections and limits

```c
    for (int s = 0; s < 3; s++) {
        for (unsigned i = 0; i < sections[s].count; i++) {
            dns_rr_t scratch;
            dns_rr_t *rr =
                *sections[s].kept < DNS_MAX_RRS ? &sections[s].rrs[*sections[s].kept] : &scratch;
            if (parse_rr(msg, len, &pos, rr, err, errlen) != 0) {
                return -1;
            }
            ...
            if (rr != &scratch) {
                (*sections[s].kept)++;
            }
        }
    }
```

The header's counts say how many records each section holds, and the parser believes them only as far as the message bytes go: a count larger than the records actually present makes the parse fail (the unit test sets the answer count to 3 when only 2 records follow). At most 32 records per section are kept; the rest are parsed (to validate them and find where the next section starts) and dropped. A legitimate response rarely comes close, and a fixed limit means a hostile one cannot make the parser allocate without bound.

## Printing

`dns_format_rr` prints a record in the zone-file style that `dig` uses: name with its final dot, TTL, type, and data.

```text
web.example.com.	300	A	192.0.2.1
www.example.com.	3600	CNAME	web.example.com.
```

The unit test checks these two lines exactly. AAAA addresses are printed as eight groups without the `::` shortening (`2001:db8:0:0:0:0:0:10`), which is valid if not the shortest form; `inet_ntop` would shorten it.
