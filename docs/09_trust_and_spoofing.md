# Chapter 09: Trust and Spoofing

A resolver believes what servers tell it, over a protocol with no authentication, mostly over UDP, where anyone can send a packet with a forged source address. Several of the checks in `resolve` exist because attackers have used their absence.

## Forging an answer

To make a resolver accept a fake answer, an attacker who cannot see the real query must send a datagram that:

- comes from the address of the server that was asked (easy to forge over UDP),
- arrives at the resolver's source port,
- carries the query's 16-bit ID,
- repeats the question,

and arrives before the real answer.

The transport (chapter 5) checks the last two, and the connected UDP socket checks the first. The ID and the port are the secrets. So the ID must be unpredictable:

```c
/* Query IDs come from the kernel's random number generator: an attacker who
 * could predict them could forge answers (chapter 9). */
static uint16_t random_id(void)
{
    uint16_t id = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    ...
}
```

A counter, or a weak random generator seeded with the time, lets an attacker guess. Each query also comes from a fresh socket, so the kernel picks a random source port, adding about 16 more bits for the attacker to guess.

## The Kaminsky attack

In 2008, Dan Kaminsky showed that 16 bits of ID were not enough. An attacker makes the resolver look up many nonexistent names (`a1.example.com`, `a2.example.com`, ...), each a fresh chance, and floods it with forged referrals for each. One forgery eventually matches an ID, and its referral claims "example.com is served by my server", with glue pointing there. From then on, the resolver sends every query for the zone to the attacker.

The response was to randomize source ports in every resolver, multiplying the attacker's work by tens of thousands, plus stricter checks on what a response may contain.

## Bailiwick: only believe what a server is responsible for

A server for `test.` may legitimately tell you who serves `example.test.`. It has no business telling you who serves `example.com.`, or the address of `www.bank.com`. Records outside a server's own zone are **out of bailiwick**, and accepting them was the heart of many cache-poisoning attacks.

`resolve` applies this rule to referrals:

```c
            if (!dns_name_in_zone(current, child) || !dns_name_in_zone(child, zone) ||
                dns_name_equal(child, zone)) {
```

A referral must be for a zone inside the zone the asked servers are responsible for, and the name must be inside it. Glue is used only for the name servers the referral names, and only if its name is inside the referring server's zone.

With a cache, the rule matters far more, because a record that is believed is also remembered, and served to every later lookup for its TTL. A forged record that wins once poisons the cache for hours. So `cache_section` stores a record only if its name is inside the zone of the server that sent it:

```c
        if (done[i] || (only_type && rrs[i].type != only_type) || rrs[i].type == DNS_OPT ||
            !dns_name_in_zone(rrs[i].name, zone)) {
            continue;
        }
```

The server for `example.test.` can fill the cache with records for `example.test.` and its subdomains, and nothing else. It could still lie about its own zone, but that it controls anyway.

Ranks are the second guard ([Caching](./08_caching.md)): glue, which a parent zone sends about its child's servers, ranks below the child's own authoritative answer, so a referral cannot overwrite an answer that is still valid.

## Hostile messages

A response is untrusted input. Chapter 3's checks (backward-only pointers, the 255-byte name limit, bounds checks on every read) and chapter 4's (exact address lengths, counts that must match the message) mean a malformed response is rejected, never followed. The integration test has a server that answers with a compression pointer to itself; `resolve` reports `bad response from 127.0.0.3`, moves on, and gives up cleanly when no other server answers.

## DNSSEC

None of these checks proves that an answer is genuine; they only make forging one harder. **DNSSEC** adds signatures: each zone signs its records (RRSIG), publishes its public key (DNSKEY), and its parent vouches for that key (DS), all the way up to the root, whose key resolvers have built in. A validating resolver checks the chain and rejects anything unsigned in a signed zone. It is a substantial extension, mostly cryptography and careful handling of the new record types.

## Privacy

Classic DNS sends every query in clear text, so anyone on the path sees every name looked up. DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484) encrypt the link between a client and its recursive resolver; query name minimization (RFC 9156) limits what upper-level servers learn. The message format is the same in all of them.
