# Chapter 01: How DNS Works

Every connection to a named host starts with a question: what address does this name have? The **Domain Name System** answers it, billions of times a day, with a distributed database that no single machine holds. This guide builds `resolve`, a program that finds the answer the way a resolver such as BIND or Unbound does: by starting at the root of the namespace and asking its way down.

```bash
make build
./resolve -v example.com          # on a machine with Internet access
```

Every test in this repository runs against a fake set of servers on the loopback interface (chapter 10), so the trace below is real output from CI:

```text
$ ./resolve -s 127.0.0.1 -p PORT -v www.example.test
;; www.example.test A at 127.0.0.1: referral to test. (1 server)
;; www.example.test A at 127.0.0.2: referral to example.test. (1 server)
;; www.example.test A at 127.0.0.3: answer
www.example.test.	300	A	192.0.2.10
;; 3 queries, 0 over TCP
```

## A tree of zones

DNS names form a tree, read right to left. `www.example.test` sits under `example.test`, under `test`, under the **root** (written as a single dot, or nothing):

```text
                    . (root)
            /        |         \
         com        org        test
        /   \                 /     \
  example   google      example     noglue
     |                     |           |
    www                   www         www
```

Responsibility for the tree is split into **zones**, each served by its own **authoritative** name servers. The root servers know nothing about `www.example.test`, but they know which servers are responsible for `test`. Those know who serves `example.test`, and those know the answer. Each level hands the question down with a **referral**: "I don't know, but these servers do".

## Iterative and recursive

There are two ways to get an answer:

- **Recursive**: send the question to a recursive resolver (your ISP's, or `1.1.1.1`, `8.8.8.8`), set the "recursion desired" flag, and let it do all the work. This is what nearly every program does through the C library's `getaddrinfo`. `resolve -r` works this way.
- **Iterative**: ask a root server, follow its referral to the next servers, and repeat until an authoritative server answers. This is what the recursive resolver itself does, and it is what `resolve` does by default.

The iterative process has to handle more than the happy path in the trace above:

- **Glue**: a referral names its servers (`ns1.test`), and usually includes their addresses too, because otherwise you would need DNS to find the DNS server.
- **Glueless referrals**: when the servers are in a different zone, their addresses must be resolved first (chapter 6).
- **CNAMEs**: an alias may point into another zone, where the search starts again.
- **Negative answers**: the name does not exist (NXDOMAIN), or it exists without records of the requested type (NODATA).
- **Failures**: servers that do not answer, answers too big for UDP, malformed or hostile responses.

## How the code is laid out

```text
+------------+     +---------------+     +----------------+     +---------+
| main.c     | --> | resolver.c    | --> | transport.c    | --> | network |
| options,   |     | referrals,    |     | UDP, retries,  |     +---------+
| output     |     | CNAMEs, limits|     | TCP fallback   |
+------------+     +---------------+     +----------------+
                           |
                           v
                   +---------------+
                   | dns.c         |  build queries, parse responses
                   +---------------+
```

| File | Responsibility | Chapter |
| :--- | :--- | :--- |
| `src/dns.c` | the message format: building queries, parsing responses, names | 2 to 4 |
| `src/transport.c` | sending a query and receiving the matching response | 5 |
| `src/resolver.c` | iterative resolution from the root | 6, 7 |
| `src/main.c` | the `resolve` command | 1 |

## The command

```text
resolve [-t TYPE] [-s SERVER]... [-p PORT] [-r] [-v] NAME
  -t  record type: A (default), AAAA, NS, CNAME, MX, TXT, SOA
  -s  start at this server instead of the root servers (repeatable)
  -p  port to query (default 53)
  -r  recursive: ask the first server to resolve the name for us
  -v  trace every query
```

It exits with 0 when the name exists (even with no records of that type), 2 for NXDOMAIN, 1 when resolution failed, and 64 for bad arguments. Only IPv4 servers are contacted; AAAA records are fetched and printed like any other.
