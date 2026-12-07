# Chapter 03: Names and Compression

Names are the most intricate part of the DNS format, and the most dangerous to parse: a response is data from the network, and a resolver that trusts it can be crashed or hung.

## Labels

On the wire, a name is a sequence of **labels**, each a length byte followed by that many bytes, ending with a zero-length label for the root:

```text
www.example.com  ->  03 w w w 07 e x a m p l e 03 c o m 00
```

There are no dots on the wire, which is why a label could in principle contain a dot (it cannot in a hostname). The rules are short and strict:

- A label holds 1 to 63 bytes: the length byte's top two bits must be zero.
- A whole name, length bytes included, is at most 255 bytes.

Building a query enforces them, rejecting empty labels (`a..b`), 64-byte labels, and names over 255 bytes:

```c
        if (len > DNS_MAX_LABEL || n + 1 + len + 1 > cap || n + 1 + len + 1 > DNS_MAX_NAME) {
            return 0;
        }
```

Names compare without regard to letter case: `WWW.Example.COM` and `www.example.com` are the same name.

## Compression

A response repeats names constantly: the question's name in every answer, the zone's name in every NS record. To save space, a name can end with a **pointer** to a place earlier in the message where the rest of it was already written:

```text
offset 12:  03 w w w 07 e x a m p l e 03 c o m 00     question: www.example.com
offset 33:  c0 0c                                     answer name: "see offset 12"
offset 45:  03 w e b c0 10                            "web" + "see offset 16" = web.example.com
```

A byte whose top two bits are `11` starts a pointer; the other 14 bits are the offset. (`01` and `10` are reserved, and are errors.) Pointers can appear anywhere a name can, including inside record data such as the target of a CNAME. The unit test parses exactly the response above: a CNAME and an A record whose names, and the CNAME's target, are all compressed.

## Reading a name safely

```c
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
        ...
    }
}
```

Each check closes a known attack or bug:

- **Every read is bounds-checked** against the message length. A truncated message ends with an error, never a read past the buffer. The unit test feeds every prefix of a valid response and requires each to be rejected.
- **Pointers must point strictly backwards.** A pointer to itself, or two pointers pointing at each other, would otherwise loop forever. Since every jump moves to a lower offset, the loop must end. This is a real class of bug: several DNS libraries have shipped with exactly this infinite loop.
- **The total length is capped at 255 bytes** even across pointers. Backward pointers still allow a long chain of short names, each pointing at the previous one; the unit test builds a 200-label name that way and requires it to be rejected.
- **The position after the name** is where the name ended in the original stream: just after the first pointer, not wherever the pointers led. The rest of the record follows there.

`resolve` reads names but never writes compressed ones: its queries contain one name, which has nothing earlier to point at.
