#include "dns.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* ---- names ---------------------------------------------------------------- */

/*
 * On the wire a name is a sequence of labels, each a length byte and that
 * many bytes, ended by a zero byte:
 *
 *   www.example.com  ->  03 'w' 'w' 'w' 07 'e' 'x' 'a' 'm' 'p' 'l' 'e' 03 'c' 'o' 'm' 00
 *
 * Writes the encoded name and returns its length, or 0 if it is invalid.
 */
static size_t encode_name(uint8_t *out, size_t cap, const char *name)
{
    size_t n = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0) {
            if (dot && dot[1] == '\0') {
                break; /* a final dot: "example.com." */
            }
            return 0; /* an empty label: "a..b" */
        }
        if (len > DNS_MAX_LABEL || n + 1 + len + 1 > cap || n + 1 + len + 1 > DNS_MAX_NAME) {
            return 0;
        }
        out[n++] = (uint8_t)len;
        memcpy(out + n, p, len);
        n += len;
        p += len + (dot ? 1 : 0);
    }
    if (n + 1 > cap) {
        return 0;
    }
    out[n++] = 0;
    return n;
}

int dns_read_name(const uint8_t *msg, size_t len, size_t *pos, char *out)
{
    size_t p = *pos;
    size_t out_len = 0;
    size_t wire_len = 0;
    bool jumped = false;
    out[0] = '\0';
    for (;;) {
        if (p >= len) {
            return -1; /* runs off the end of the message */
        }
        uint8_t b = msg[p];
        if ((b & 0xc0) == 0xc0) {
            /*
             * Compression: the two top bits mark a pointer, and the other 14
             * bits are an offset where the rest of the name was already
             * written. A pointer must point strictly backwards, to a name
             * that started earlier; otherwise a hostile message could make
             * two pointers point at each other and loop forever.
             */
            if (p + 1 >= len) {
                return -1;
            }
            size_t target = (size_t)(b & 0x3f) << 8 | msg[p + 1];
            if (target >= p) {
                return -1;
            }
            if (!jumped) {
                *pos = p + 2; /* the name ends here in the original stream */
                jumped = true;
            }
            p = target;
            continue;
        }
        if ((b & 0xc0) != 0) {
            return -1; /* 0x40 and 0x80 are reserved label types */
        }
        if (b == 0) {
            if (!jumped) {
                *pos = p + 1;
            }
            out[out_len] = '\0';
            return 0;
        }
        /* b <= 63 here: the top two bits are clear. */
        wire_len += 1 + b;
        if (p + 1 + b > len || wire_len + 1 > DNS_MAX_NAME) {
            return -1;
        }
        if (out_len > 0) {
            out[out_len++] = '.';
        }
        memcpy(out + out_len, msg + p + 1, b);
        out_len += b;
        p += 1 + (size_t)b;
    }
}

static size_t strip_dot(const char *s)
{
    size_t n = strlen(s);
    return n > 0 && s[n - 1] == '.' ? n - 1 : n;
}

bool dns_name_equal(const char *a, const char *b)
{
    size_t la = strip_dot(a);
    size_t lb = strip_dot(b);
    return la == lb && strncasecmp(a, b, la) == 0;
}

bool dns_name_in_zone(const char *name, const char *zone)
{
    size_t ln = strip_dot(name);
    size_t lz = strip_dot(zone);
    if (lz == 0) {
        return true; /* everything is in the root zone */
    }
    if (ln < lz || strncasecmp(name + ln - lz, zone, lz) != 0) {
        return false;
    }
    return ln == lz || name[ln - lz - 1] == '.'; /* "xample.com" is not in "ample.com" */
}

/* ---- building a query ----------------------------------------------------- */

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
}

/* ---- parsing -------------------------------------------------------------- */

#define FAIL(...)                           \
    do {                                    \
        snprintf(err, errlen, __VA_ARGS__); \
        return -1;                          \
    } while (0)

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
    /* Names inside record data may be compressed too, pointing anywhere
     * earlier in the message, so they are read from the whole message. */
    size_t p = start;
    switch (rr->type) {
        case DNS_A:
            if (rr->rdlen != 4) {
                FAIL("A record with %u bytes of data", rr->rdlen);
            }
            memcpy(rr->data.a, msg + start, 4);
            break;
        case DNS_AAAA:
            if (rr->rdlen != 16) {
                FAIL("AAAA record with %u bytes of data", rr->rdlen);
            }
            memcpy(rr->data.aaaa, msg + start, 16);
            break;
        case DNS_NS:
        case DNS_CNAME:
            if (dns_read_name(msg, len, &p, rr->data.target) != 0 || p > end) {
                FAIL("malformed name in %s record", dns_type_name(rr->type));
            }
            break;
        case DNS_MX:
            if (rr->rdlen < 3) {
                FAIL("MX record too short");
            }
            rr->data.mx.preference = get16(msg + start);
            p = start + 2;
            if (dns_read_name(msg, len, &p, rr->data.mx.exchange) != 0 || p > end) {
                FAIL("malformed name in MX record");
            }
            break;
        case DNS_SOA:
            if (dns_read_name(msg, len, &p, rr->data.soa.mname) != 0 ||
                dns_read_name(msg, len, &p, rr->data.soa.rname) != 0 || p + 20 > end) {
                FAIL("malformed SOA record");
            }
            rr->data.soa.serial = get32(msg + p);
            rr->data.soa.refresh = get32(msg + p + 4);
            rr->data.soa.retry = get32(msg + p + 8);
            rr->data.soa.expire = get32(msg + p + 12);
            rr->data.soa.minimum = get32(msg + p + 16);
            break;
        case DNS_TXT:
            if (rr->rdlen >= 1 && (size_t)msg[start] + 1 <= rr->rdlen) {
                rr->data.txt.len = msg[start];
                memcpy(rr->data.txt.text, msg + start + 1, msg[start]);
                rr->data.txt.text[msg[start]] = '\0';
            }
            break;
        default:
            break; /* other types are kept with their header only */
    }
    *pos = end;
    return 0;
}

int dns_parse(const uint8_t *msg, size_t len, dns_msg_t *out, char *err, size_t errlen)
{
    memset(out, 0, sizeof(*out));
    if (len < 12) {
        FAIL("message shorter than a header (%zu bytes)", len);
    }
    out->id = get16(msg);
    out->flags = get16(msg + 2);
    out->rcode = out->flags & 0xf;
    unsigned qd = get16(msg + 4);
    unsigned an = get16(msg + 6);
    unsigned ns = get16(msg + 8);
    unsigned ar = get16(msg + 10);
    size_t pos = 12;
    if (qd > 1) {
        FAIL("%u questions; only one is supported", qd);
    }
    if (qd == 1) {
        if (dns_read_name(msg, len, &pos, out->qname) != 0 || pos + 4 > len) {
            FAIL("malformed question");
        }
        out->qtype = get16(msg + pos);
        out->qclass = get16(msg + pos + 2);
        pos += 4;
    }
    struct {
        unsigned count;
        dns_rr_t *rrs;
        int *kept;
    } sections[3] = {
        {an, out->an, &out->ancount}, {ns, out->ns, &out->nscount}, {ar, out->ar, &out->arcount}};
    for (int s = 0; s < 3; s++) {
        for (unsigned i = 0; i < sections[s].count; i++) {
            dns_rr_t scratch;
            dns_rr_t *rr =
                *sections[s].kept < DNS_MAX_RRS ? &sections[s].rrs[*sections[s].kept] : &scratch;
            if (parse_rr(msg, len, &pos, rr, err, errlen) != 0) {
                return -1;
            }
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
            if (rr != &scratch) {
                (*sections[s].kept)++;
            }
        }
    }
    return 0;
}

/* ---- names for people ----------------------------------------------------- */

static const struct {
    uint16_t type;
    const char *name;
} TYPES[] = {
    {DNS_A, "A"},
    {DNS_NS, "NS"},
    {DNS_CNAME, "CNAME"},
    {DNS_SOA, "SOA"},
    {DNS_MX, "MX"},
    {DNS_TXT, "TXT"},
    {DNS_AAAA, "AAAA"},
    {DNS_OPT, "OPT"},
};

const char *dns_type_name(uint16_t type)
{
    for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
        if (TYPES[i].type == type) {
            return TYPES[i].name;
        }
    }
    return "TYPE?";
}

uint16_t dns_type_from_name(const char *name)
{
    for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
        if (strcasecmp(TYPES[i].name, name) == 0) {
            return TYPES[i].type;
        }
    }
    return 0;
}

const char *dns_rcode_name(int rcode)
{
    static const char *const NAMES[] = {
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
    if (rcode == DNS_BADVERS) {
        return "BADVERS";
    }
    return rcode >= 0 && rcode < 6 ? NAMES[rcode] : "RCODE?";
}

void dns_format_rr(const dns_rr_t *rr, char *out, size_t len)
{
    int n = snprintf(out, len, "%s.\t%u\t%s\t", rr->name, rr->ttl, dns_type_name(rr->type));
    if (n < 0 || (size_t)n >= len) {
        return;
    }
    char *p = out + n;
    size_t left = len - (size_t)n;
    const uint8_t *a = rr->data.aaaa;
    switch (rr->type) {
        case DNS_A:
            snprintf(
                p, left, "%u.%u.%u.%u", rr->data.a[0], rr->data.a[1], rr->data.a[2], rr->data.a[3]);
            break;
        case DNS_AAAA:
            snprintf(p,
                     left,
                     "%x:%x:%x:%x:%x:%x:%x:%x",
                     a[0] << 8 | a[1],
                     a[2] << 8 | a[3],
                     a[4] << 8 | a[5],
                     a[6] << 8 | a[7],
                     a[8] << 8 | a[9],
                     a[10] << 8 | a[11],
                     a[12] << 8 | a[13],
                     a[14] << 8 | a[15]);
            break;
        case DNS_NS:
        case DNS_CNAME:
            snprintf(p, left, "%s.", rr->data.target);
            break;
        case DNS_MX:
            snprintf(p, left, "%u %s.", rr->data.mx.preference, rr->data.mx.exchange);
            break;
        case DNS_SOA:
            snprintf(p,
                     left,
                     "%s. %s. %u %u %u %u %u",
                     rr->data.soa.mname,
                     rr->data.soa.rname,
                     rr->data.soa.serial,
                     rr->data.soa.refresh,
                     rr->data.soa.retry,
                     rr->data.soa.expire,
                     rr->data.soa.minimum);
            break;
        case DNS_TXT:
            snprintf(p, left, "\"%s\"", rr->data.txt.text);
            break;
        default:
            snprintf(p, left, "(%u bytes)", rr->rdlen);
            break;
    }
}
