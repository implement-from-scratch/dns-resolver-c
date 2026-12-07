# Chapter 07: Iterative Resolution

`iterate` in `src/resolver.c` is the loop a recursive resolver runs for every name it has not cached: ask the servers for the closest known zone, and act on what comes back.

## The loop

It starts with the root servers' addresses, built in from IANA's root hints file:

```c
static const char *const ROOT_HINTS[] = {
    "198.41.0.4",    /* a.root-servers.net */
    "192.33.4.12",   /* c.root-servers.net */
    ...
};
```

Each step sends the question (with recursion **not** desired) to the current servers, trying them in turn until one answers, and then looks at the response. There are five possibilities, checked in order:

| Response | Meaning | Action |
| :--- | :--- | :--- |
| rcode NXDOMAIN | the name does not exist | done: negative answer |
| records of the requested type for the name | an answer | done |
| a CNAME for the name, target not answered | an alias into somewhere else | start again from the root for the target |
| NS records in the authority section, not authoritative | a referral | move to those servers |
| authoritative, no records | the name exists, but not with this type (NODATA) | done: empty answer |

## Answers and aliases

```c
        /* An answer: records of the type asked for, perhaps after CNAMEs. */
        cache_section(r, msg->an, msg->ancount, zone, 0, RANK_ANSWER);
        const char *cname = NULL;
        bool answered = false;
        for (int i = 0; i < msg->ancount; i++) {
            const dns_rr_t *rr = &msg->an[i];
            if (rr->type == DNS_CNAME && type != DNS_CNAME && dns_name_equal(rr->name, current)) {
                add_result(res, rr);
                cname = rr->data.target;
                snprintf(current, sizeof(current), "%s", cname);
            } else if (rr->type == type && dns_name_equal(rr->name, current)) {
                add_result(res, rr);
                answered = true;
            }
        }
```

A CNAME says "this name is an alias; ask about that one instead". The name being looked for changes as the answer section is read, so a response containing both the CNAME and the target's records (common when both are in the same zone) is answered in one step:

```text
alias.example.test.	300	CNAME	www.example.test.
www.example.test.	300	A	192.0.2.10
```

When the target lives in another zone, the server cannot answer for it, and the resolver starts over from the root with the new name. Following aliases is limited to 8: two CNAMEs pointing at each other would otherwise loop forever, and the integration test has exactly such a pair.

## Referrals and glue

A referral names the servers for a zone closer to the name, by name:

```text
authority:   example.test.     NS   ns.example.test.
additional:  ns.example.test.  A    127.0.0.3          <- glue
```

To query `ns.example.test` the resolver needs its address, and finding that would mean asking the very servers being looked for. So the parent zone includes the address in the additional section: **glue**. `referral_servers` collects the glue addresses that belong to the named servers:

```c
        for (int j = 0; j < msg->arcount; j++) {
            if (msg->ar[j].type == DNS_A && dns_name_in_zone(msg->ar[j].name, zone) &&
                dns_name_equal(msg->ar[j].name, msg->ns[i].data.target)) {
                char addr[16];
                format_a(&msg->ar[j], addr, sizeof(addr));
                add_server(next, addr);
            }
        }
```

## Glueless referrals

When a zone's name servers are in a different zone (`noglue.test` served by `ns.other.test`), the parent may give no glue, and the resolver must resolve the server's name first, as a separate lookup that starts at the root. That nesting is visible in a trace from CI:

```text
;; www.noglue.test A at 127.0.0.1: referral to test. (1 server)
;; ns.other.test A: starting at test. from the cache (1 server)
;; ns.other.test A at 127.0.0.2: answer
;; www.noglue.test A at 127.0.0.2: referral to noglue.test. (1 server)
;; FORMERR from 127.0.0.4 with EDNS; retrying without
;; www.noglue.test A at 127.0.0.4: answer
www.noglue.test.	300	A	192.0.2.20
;; 5 queries, 0 over TCP
```

The second and third lines are the nested lookup for `ns.other.test`. It is printed before the referral that caused it, because the referral line is written once the referral's servers are known. The nested lookup does not start at the root: the first referral, to `test.`, is already in the cache ([Caching](./08_caching.md)). The fifth line is the old server of the test suite rejecting EDNS ([EDNS(0)](./06_edns.md)).

The glue check above also tests `dns_name_in_zone(msg->ar[j].name, zone)`: an address counts only if its name is inside the zone of the server that sent it. [Trust and Spoofing](./09_trust_and_spoofing.md) explains why. Nested lookups are limited to 4 levels: a zone whose name server can only be found through itself would otherwise recurse forever.

## Keeping it finite

Every loop in resolution has a bound, because each one can be made to loop by a misconfigured or hostile zone:

```c
#define MAX_STEPS 40   /* queries for one name, all referrals and CNAMEs included */
#define MAX_CNAMES 8   /* aliases followed before giving up */
#define MAX_DEPTH 4    /* nested lookups of name server addresses */
```

And every referral must make progress:

```c
            if (!dns_name_in_zone(current, child) || !dns_name_in_zone(child, zone) ||
                dns_name_equal(child, zone)) {
```

The new zone must contain the name being looked up and be strictly below the current zone. A referral back up, sideways, or to a zone unrelated to the name is refused (the integration test sends one to `elsewhere.invalid`). Chapter 9 explains why this check is also a security measure.

## Negative answers

NXDOMAIN means the name does not exist at all; `resolve` exits with status 2. An authoritative "no error" response with no records means the name exists without records of the requested type, called NODATA; `resolve` prints `;; no MX records for www.example.test` and exits with 0. Both responses carry the zone's SOA record in the authority section, whose `minimum` field says how long the negative answer may be cached (RFC 2308, and [Caching](./08_caching.md)).

## What a production resolver adds

A real resolver also picks the fastest of several servers by measuring response times, asks for the addresses of all name servers in parallel, follows IPv6 as well as IPv4, validates DNSSEC signatures, and minimizes the names it sends to upper levels (asking the root only about `test.`, not the full name, per RFC 9156).
