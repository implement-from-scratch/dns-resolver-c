# Source Code

`main.c` holds `main`; every other file here is linked into the unit tests as well.

| File | What it does |
| :--- | :--- |
| `dns.c` | the message format: building queries (with EDNS), reading compressed names, parsing and printing records |
| `transport.c` | one query to one server: UDP with retries and response matching, TCP when truncated |
| `resolver.c` | iterative resolution from the root or the closest cached zone: referrals, glue, glueless servers, CNAMEs, the EDNS fallback, limits |
| `cache.c` | the TTL cache: RRsets and negative answers by name and type |
| `main.c` | the `resolve` command |
