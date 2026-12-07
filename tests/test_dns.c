/* Unit tests for src/dns.c: building, parsing, and rejecting messages. */
#include "check.h"
#include "dns.h"

#include <stdio.h>
#include <string.h>

static dns_msg_t g_msg; /* large: keep it off the stack */
static char g_err[160];

static void test_build_query(void)
{
    uint8_t buf[512];
    size_t n = dns_build_query(buf, sizeof(buf), 0xbeef, "www.example.com", DNS_A, true, 0);
    const uint8_t want[] = {
        0xbe, 0xef, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* header */
        3,    'w',  'w',  'w',  7,    'e',  'x',  'a',  'm',  'p',  'l',  'e',
        3,    'c',  'o',  'm',  0,    0x00, 0x01, 0x00, 0x01, /* type A, class IN */
    };
    CHECK(n == sizeof(want) && memcmp(buf, want, n) == 0);

    /* A final dot changes nothing; the root is a single zero byte. */
    uint8_t buf2[512];
    CHECK(dns_build_query(buf2, sizeof(buf2), 0xbeef, "www.example.com.", DNS_A, true, 0) == n);
    CHECK(memcmp(buf, buf2, n) == 0);
    CHECK(dns_build_query(buf2, sizeof(buf2), 1, "", DNS_NS, false, 0) == 12 + 1 + 4);

    /* Invalid names: an empty label, a label over 63 bytes, a name over 255. */
    char longlabel[80];
    memset(longlabel, 'a', 64);
    longlabel[64] = '\0';
    char longname[300];
    for (int i = 0; i < 290; i += 2) {
        longname[i] = 'a';
        longname[i + 1] = '.';
    }
    longname[290] = '\0';
    CHECK(dns_build_query(buf, sizeof(buf), 1, "a..b", DNS_A, false, 0) == 0);
    CHECK(dns_build_query(buf, sizeof(buf), 1, longlabel, DNS_A, false, 0) == 0);
    CHECK(dns_build_query(buf, sizeof(buf), 1, longname, DNS_A, false, 0) == 0);
}

/* A response for www.example.com: a CNAME to web.example.com and its A
 * record, both names compressed with pointers to the question. */
static const uint8_t RESPONSE[] = {
    0x12,
    0x34,
    0x81,
    0x80,
    0x00,
    0x01,
    0x00,
    0x02,
    0x00,
    0x00,
    0x00,
    0x00,
    /* 12: question */
    3,
    'w',
    'w',
    'w',
    7,
    'e',
    'x',
    'a',
    'm',
    'p',
    'l',
    'e',
    3,
    'c',
    'o',
    'm',
    0,
    0x00,
    0x01,
    0x00,
    0x01,
    /* 33: answer 1: pointer to offset 12 (www.example.com), CNAME */
    0xc0,
    0x0c,
    0x00,
    0x05,
    0x00,
    0x01,
    0x00,
    0x00,
    0x0e,
    0x10,
    0x00,
    0x06,
    /* 45: rdata: "web" + pointer to offset 16 (example.com) */
    3,
    'w',
    'e',
    'b',
    0xc0,
    0x10,
    /* 51: answer 2: pointer to offset 45 (web.example.com), A 192.0.2.1 */
    0xc0,
    0x2d,
    0x00,
    0x01,
    0x00,
    0x01,
    0x00,
    0x00,
    0x01,
    0x2c,
    0x00,
    0x04,
    192,
    0,
    2,
    1,
};

static void test_parse_compressed_response(void)
{
    CHECK(dns_parse(RESPONSE, sizeof(RESPONSE), &g_msg, g_err, sizeof(g_err)) == 0);
    CHECK(g_msg.id == 0x1234 && (g_msg.flags & DNS_QR) && (g_msg.flags & 0xf) == DNS_NOERROR);
    CHECK(strcmp(g_msg.qname, "www.example.com") == 0 && g_msg.qtype == DNS_A);
    CHECK(g_msg.ancount == 2 && g_msg.nscount == 0 && g_msg.arcount == 0);
    CHECK(g_msg.an[0].type == DNS_CNAME && g_msg.an[0].ttl == 3600);
    CHECK(strcmp(g_msg.an[0].name, "www.example.com") == 0);
    CHECK(strcmp(g_msg.an[0].data.target, "web.example.com") == 0);
    CHECK(strcmp(g_msg.an[1].name, "web.example.com") == 0 && g_msg.an[1].ttl == 300);
    CHECK(memcmp(g_msg.an[1].data.a, "\xc0\x00\x02\x01", 4) == 0);

    char line[256];
    dns_format_rr(&g_msg.an[1], line, sizeof(line));
    CHECK(strcmp(line, "web.example.com.\t300\tA\t192.0.2.1") == 0);
    dns_format_rr(&g_msg.an[0], line, sizeof(line));
    CHECK(strcmp(line, "www.example.com.\t3600\tCNAME\tweb.example.com.") == 0);
}

static void expect_rejected(const uint8_t *msg, size_t len, const char *what)
{
    if (dns_parse(msg, len, &g_msg, g_err, sizeof(g_err)) == 0) {
        fprintf(stderr, "accepted a malformed message: %s\n", what);
        CHECK(false);
    }
}

static void test_malformed(void)
{
    /* Every prefix of a valid response is rejected, never over-read. */
    for (size_t n = 0; n < sizeof(RESPONSE); n++) {
        expect_rejected(RESPONSE, n, "a truncated response");
    }

    uint8_t m[sizeof(RESPONSE)];
    /* A pointer to itself: a loop if pointers could point anywhere. */
    memcpy(m, RESPONSE, sizeof(m));
    m[33] = 0xc0;
    m[34] = 33;
    expect_rejected(m, sizeof(m), "a self-pointer");
    /* A pointer forwards. */
    memcpy(m, RESPONSE, sizeof(m));
    m[33] = 0xc0;
    m[34] = 51;
    expect_rejected(m, sizeof(m), "a forward pointer");
    /* A reserved label type (top bits 01). */
    memcpy(m, RESPONSE, sizeof(m));
    m[12] = 0x40;
    expect_rejected(m, sizeof(m), "label type 0x40");
    /* An A record with the wrong data length. */
    memcpy(m, RESPONSE, sizeof(m));
    m[62] = 5;
    expect_rejected(m, sizeof(m), "a 5-byte A record");
    /* More records than the message holds. */
    memcpy(m, RESPONSE, sizeof(m));
    m[7] = 3;
    expect_rejected(m, sizeof(m), "a count past the end");

    /* A name made of many backward pointers is still bounded by 255 bytes.
     * The first name is "a"; each later one is "a" plus a pointer to the one
     * before, so the last one spells 200 labels: far too long. */
    uint8_t chain[12 + 3 + 4 * 200];
    memset(chain, 0, sizeof(chain));
    size_t p = 12;
    size_t prev = p;
    chain[p++] = 1;
    chain[p++] = 'a';
    chain[p++] = 0;
    for (int i = 1; i < 200; i++) {
        size_t start = p;
        chain[p++] = 1;
        chain[p++] = 'a';
        chain[p++] = (uint8_t)(0xc0 | (prev >> 8));
        chain[p++] = (uint8_t)(prev & 0xff);
        prev = start;
    }
    size_t pos = prev;
    char name[DNS_MAX_NAME + 1];
    CHECK(dns_read_name(chain, p, &pos, name) == -1);
}

static void test_names(void)
{
    CHECK(dns_name_equal("WWW.Example.COM", "www.example.com."));
    CHECK(!dns_name_equal("www.example.com", "example.com"));
    CHECK(dns_name_in_zone("www.example.com", "example.com"));
    CHECK(dns_name_in_zone("example.com", "example.com."));
    CHECK(dns_name_in_zone("anything", ""));
    CHECK(!dns_name_in_zone("www.xample.com", "ample.com"));
    CHECK(!dns_name_in_zone("com", "example.com"));
    CHECK(dns_type_from_name("aaaa") == DNS_AAAA && dns_type_from_name("BOGUS") == 0);
    CHECK(strcmp(dns_type_name(DNS_MX), "MX") == 0);
    CHECK(strcmp(dns_rcode_name(DNS_NXDOMAIN), "NXDOMAIN") == 0);
}

static void test_edns(void)
{
    /* The query ends with an 11-byte OPT record; arcount is 1. */
    uint8_t q[512];
    size_t n = dns_build_query(q, sizeof(q), 7, "example.com", DNS_A, false, 1232);
    size_t plain = 12 + 13 + 4;
    const uint8_t opt[] = {0, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0};
    CHECK(n == plain + 11 && memcmp(q + plain, opt, 11) == 0);
    CHECK(q[10] == 0 && q[11] == 1);
    CHECK(dns_build_query(q, plain + 10, 7, "example.com", DNS_A, false, 1232) == 0);

    /* A response with OPT: its class is the server's UDP size, and the top
     * byte of its TTL extends the rcode. 1 << 4 | 0 is 16, BADVERS. */
    uint8_t r[64] = {0, 7, 0x80, 0x00, 0, 1, 0, 0, 0, 0, 0, 1};
    size_t len = 12;
    memcpy(r + len, q + 12, 13 + 4);
    len += 17;
    const uint8_t ropt[] = {0, 0x00, 0x29, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0, 0};
    memcpy(r + len, ropt, sizeof(ropt));
    len += sizeof(ropt);
    CHECK(dns_parse(r, len, &g_msg, g_err, sizeof(g_err)) == 0);
    CHECK(g_msg.edns && g_msg.udp_size == 4096 && g_msg.edns_version == 0);
    CHECK(g_msg.rcode == DNS_BADVERS && strcmp(dns_rcode_name(g_msg.rcode), "BADVERS") == 0);

    /* Without OPT the rcode is the header's 4 bits. */
    r[3] = DNS_NXDOMAIN;
    CHECK(dns_parse(r, len - sizeof(ropt), &g_msg, g_err, sizeof(g_err)) != 0); /* arcount 1 */
    r[11] = 0;
    CHECK(dns_parse(r, len - sizeof(ropt), &g_msg, g_err, sizeof(g_err)) == 0);
    CHECK(!g_msg.edns && g_msg.rcode == DNS_NXDOMAIN);

    /* Two OPT records, or one with a name, are malformed. */
    r[3] = 0;
    r[11] = 2;
    memcpy(r + len, ropt, sizeof(ropt));
    CHECK(dns_parse(r, len + sizeof(ropt), &g_msg, g_err, sizeof(g_err)) != 0);
    CHECK(strstr(g_err, "two OPT") != NULL);
    uint8_t named[64];
    memcpy(named, r, len - sizeof(ropt));
    named[11] = 1;
    const uint8_t badopt[] = {1, 'x', 0, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0, 0};
    memcpy(named + len - sizeof(ropt), badopt, sizeof(badopt));
    CHECK(dns_parse(named, len - sizeof(ropt) + sizeof(badopt), &g_msg, g_err, sizeof(g_err)) != 0);
}

int main(void)
{
    test_edns();
    test_build_query();
    test_parse_compressed_response();
    test_malformed();
    test_names();
    printf("dns tests passed\n");
    return 0;
}
