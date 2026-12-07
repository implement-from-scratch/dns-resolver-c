#ifndef DNS_H
#define DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * DNS messages (RFC 1035). Every message, query or response, is:
 *
 *   header      12 bytes: id, flags, and four section counts
 *   question    the name, type, and class asked about
 *   answer      resource records answering it
 *   authority   records pointing at the servers responsible (referrals)
 *   additional  extra records, such as those servers' addresses ("glue")
 *
 * All integers are big-endian ("network order").
 */

#define DNS_MAX_NAME 255 /* bytes in a name on the wire */
#define DNS_MAX_LABEL 63
#define DNS_MAX_UDP 512    /* classic UDP payload limit; larger answers use TCP */
#define DNS_EDNS_SIZE 1232 /* the UDP size we advertise with EDNS(0) (DNS Flag Day 2020) */
#define DNS_MAX_RRS 32     /* records kept per section */

/* Record types. */
#define DNS_A 1
#define DNS_NS 2
#define DNS_CNAME 5
#define DNS_SOA 6
#define DNS_MX 15
#define DNS_TXT 16
#define DNS_AAAA 28
#define DNS_OPT 41 /* EDNS(0) pseudo-record, additional section only */

#define DNS_CLASS_IN 1

/* Header flag bits. */
#define DNS_QR 0x8000 /* this is a response */
#define DNS_AA 0x0400 /* authoritative answer */
#define DNS_TC 0x0200 /* truncated: retry over TCP */
#define DNS_RD 0x0100 /* recursion desired */
#define DNS_RA 0x0080 /* recursion available */

/* Response codes (low 4 bits of the flags). */
#define DNS_NOERROR 0
#define DNS_FORMERR 1
#define DNS_SERVFAIL 2
#define DNS_NXDOMAIN 3
#define DNS_NOTIMP 4
#define DNS_REFUSED 5
#define DNS_BADVERS 16 /* EDNS version not supported (needs the extended rcode) */

typedef struct {
    char name[DNS_MAX_NAME + 1]; /* dotted, without the final dot; "" is the root */
    uint16_t type;
    uint16_t cls;
    uint32_t ttl;
    uint16_t rdlen;
    union {
        uint8_t a[4];
        uint8_t aaaa[16];
        char target[DNS_MAX_NAME + 1]; /* NS, CNAME */
        struct {
            uint16_t preference;
            char exchange[DNS_MAX_NAME + 1];
        } mx;
        struct {
            char mname[DNS_MAX_NAME + 1];
            char rname[DNS_MAX_NAME + 1];
            uint32_t serial, refresh, retry, expire, minimum;
        } soa;
        struct {
            uint8_t len;
            char text[256]; /* the first string of the record */
        } txt;
    } data;
} dns_rr_t;

typedef struct {
    uint16_t id;
    uint16_t flags;
    char qname[DNS_MAX_NAME + 1];
    uint16_t qtype;
    uint16_t qclass;
    int rcode;                     /* full response code: header bits, plus EDNS's upper 8 */
    bool edns;                     /* the message carried an OPT record */
    uint16_t udp_size;             /* the sender's UDP payload size, from OPT */
    uint8_t edns_version;          /* from OPT */
    int ancount, nscount, arcount; /* records kept (at most DNS_MAX_RRS each) */
    dns_rr_t an[DNS_MAX_RRS];
    dns_rr_t ns[DNS_MAX_RRS];
    dns_rr_t ar[DNS_MAX_RRS];
} dns_msg_t;

/* Builds a query for name/type into buf. With edns_size > 0 it carries an
 * OPT record advertising that UDP payload size. Returns its length, or 0
 * if the name is invalid or buf is too small. */
size_t dns_build_query(uint8_t *buf,
                       size_t cap,
                       uint16_t id,
                       const char *name,
                       uint16_t type,
                       bool recursion_desired,
                       uint16_t edns_size);

/* Parses a whole message. Returns 0, or -1 with the reason in err. */
int dns_parse(const uint8_t *msg, size_t len, dns_msg_t *out, char *err, size_t errlen);

/*
 * Reads a possibly compressed name starting at *pos into out (dotted, no
 * final dot), and advances *pos past it. Returns 0, or -1 for a malformed
 * name: truncated, a label over 63 bytes, a name over 255 bytes, or a
 * compression pointer that does not point backwards.
 */
int dns_read_name(const uint8_t *msg, size_t len, size_t *pos, char *out);

/* Case-insensitive name comparison, ignoring a final dot. */
bool dns_name_equal(const char *a, const char *b);

/* True if name is zone or inside it ("www.example.com" is in "com"). */
bool dns_name_in_zone(const char *name, const char *zone);

const char *dns_type_name(uint16_t type);
uint16_t dns_type_from_name(const char *name); /* 0 if unknown */
const char *dns_rcode_name(int rcode);

/* One line of "name. ttl TYPE data", as dig prints records. */
void dns_format_rr(const dns_rr_t *rr, char *out, size_t len);

#endif /* DNS_H */
