"""Integration tests for resolve, against a fake DNS hierarchy.

Four fake name servers listen on 127.0.0.1 to 127.0.0.4 (all of 127/8 is
loopback on Linux), on one port, over UDP and TCP:

  127.0.0.1  the root: delegates test. to ns1.test (glue 127.0.0.2)
  127.0.0.2  test.: delegates example.test. (glue 127.0.0.3) and noglue.test.
             (name server ns.other.test, no glue); answers for other.test.
  127.0.0.3  example.test.: the interesting records
  127.0.0.4  noglue.test., an old server that answers EDNS queries with FORMERR

The others understand EDNS(0): they answer an OPT record with one of their
own and send UDP responses up to the size it advertises (at most 1232).

Usage: python3 tests/integration.py ./resolve [wrapper...]
"""
import random
import re
import socket
import struct
import subprocess
import sys
import threading

APP = sys.argv[1]
WRAPPER = sys.argv[2:]
failures = []
A, NS, CNAME, SOA, MX, TXT, AAAA = 1, 2, 5, 6, 15, 16, 28


def check(name, ok, detail=""):
    print(("ok:   " if ok else "FAIL: ") + name + ("" if ok else f"\n{detail}"))
    if not ok:
        failures.append(name)


# ---- encoding (no compression; the resolver must handle both) -------------

def enc_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def rr(name, rtype, rdata, ttl=300):
    return enc_name(name) + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def a(ip):
    return socket.inet_aton(ip)


def soa(zone):
    return enc_name("ns." + zone) + enc_name("admin." + zone) + struct.pack("!IIIII", 1, 3600, 600, 86400, 60)


ZONE_DATA = {
    # (name, type): list of (type, rdata)
    ("www.example.test", A): [(A, a("192.0.2.10"))],
    ("www.example.test", AAAA): [(AAAA, socket.inet_pton(socket.AF_INET6, "2001:db8::10"))],
    ("multi.example.test", A): [(A, a("192.0.2.1")), (A, a("192.0.2.2")), (A, a("192.0.2.3"))],
    ("mail.example.test", A): [(A, a("192.0.2.25"))],
    ("example.test", MX): [(MX, struct.pack("!H", 10) + enc_name("mail.example.test"))],
    ("www.noglue.test", A): [(A, a("192.0.2.20"))],
    ("ns.other.test", A): [(A, a("127.0.0.4"))],
}
CNAMES = {
    "alias.example.test": "www.example.test",       # target in the same zone
    "outside.example.test": "www.noglue.test",      # target in another zone
    "loop1.example.test": "loop2.example.test",
    "loop2.example.test": "loop1.example.test",
}
EXISTING = {"medium.example.test", "www.example.test", "multi.example.test", "mail.example.test", "example.test",
            "big.example.test", "flaky.example.test", "www.noglue.test", "ns.other.test"}

flaky_seen = set()


def answer(server, qname, qtype, query_id, question, transport, edns=None):
    """Returns the response bytes this fake server sends. edns is the UDP
    size from the query's OPT record, or None."""
    if edns is not None and server == "127.0.0.4":
        # Too old to know EDNS: a format error, with no OPT of its own.
        return struct.pack("!HHHHHH", query_id, 0x8000 | 1, 1, 0, 0, 0) + question
    name = qname.lower().strip(".")
    flags = 0x8000  # QR
    an, ns, ar = [], [], []
    rcode = 0

    def under(zone):
        return name == zone or name.endswith("." + zone)

    if server == "127.0.0.1":                     # the root
        if under("test"):
            ns.append(rr("test", NS, enc_name("ns1.test")))
            ar.append(rr("ns1.test", A, a("127.0.0.2")))
        else:
            flags |= 0x0400
            rcode = 3
            ns.append(rr("", SOA, soa("root")))
    elif server == "127.0.0.2":                   # test.
        if under("example.test"):
            ns.append(rr("example.test", NS, enc_name("ns.example.test")))
            ar.append(rr("ns.example.test", A, a("127.0.0.3")))
        elif under("noglue.test"):
            ns.append(rr("noglue.test", NS, enc_name("ns.other.test")))  # no glue on purpose
        elif under("sideways.test"):
            ns.append(rr("elsewhere.invalid", NS, enc_name("ns.elsewhere.invalid")))
            ar.append(rr("ns.elsewhere.invalid", A, a("127.0.0.3")))
        elif (name, qtype) in ZONE_DATA:
            flags |= 0x0400
            an = [rr(name, t, d) for t, d in ZONE_DATA[(name, qtype)]]
        else:
            flags |= 0x0400
            rcode = 3
            ns.append(rr("test", SOA, soa("test")))
    else:                                         # example.test. and noglue.test.
        zone = "example.test" if server == "127.0.0.3" else "noglue.test"
        flags |= 0x0400
        if name == "evil.example.test":
            # A compression pointer that points at itself.
            body = question + b"\xc0" + bytes([12 + len(question)]) + struct.pack("!HHIH", A, 1, 1, 4) + a("1.2.3.4")
            return struct.pack("!HHHHHH", query_id, flags, 1, 1, 0, 0) + body
        if name == "flaky.example.test" and transport == "udp" and name not in flaky_seen:
            flaky_seen.add(name)
            return None  # drop the first query: the resolver must retry
        if name == "flaky.example.test":
            an.append(rr(name, A, a("192.0.2.77")))
        elif name in CNAMES:
            target = CNAMES[name]
            an.append(rr(name, CNAME, enc_name(target)))
            if target.endswith(zone) and (target, qtype) in ZONE_DATA:
                an += [rr(target, t, d) for t, d in ZONE_DATA[(target, qtype)]]
        elif name == "medium.example.test" and qtype == TXT:
            # About 1000 bytes: over 512, under 1232.
            for i in range(12):
                text = f"record {i:02d} " + "y" * 40
                an.append(rr(name, TXT, bytes([len(text)]) + text.encode()))
        elif name == "big.example.test" and qtype == TXT:
            for i in range(30):
                text = f"record {i:02d} " + "x" * 50
                an.append(rr(name, TXT, bytes([len(text)]) + text.encode()))
        elif (name, qtype) in ZONE_DATA:
            an = [rr(name, t, d) for t, d in ZONE_DATA[(name, qtype)]]
        elif name in EXISTING:
            ns.append(rr(zone, SOA, soa(zone)))   # NODATA
        else:
            rcode = 3
            ns.append(rr(zone, SOA, soa(zone)))
    flags |= rcode
    opt = []
    if edns is not None:
        opt = [b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)]  # our own OPT
    body = question + b"".join(an) + b"".join(ns) + b"".join(ar + opt)
    msg = struct.pack("!HHHHHH", query_id, flags, 1, len(an), len(ns), len(ar) + len(opt)) + body
    limit = 512 if edns is None else min(max(edns, 512), 1232)
    if transport == "udp" and len(msg) > limit:
        # Too big for UDP: send the header and question with TC set.
        trunc = struct.pack("!HHHHHH", query_id, flags | 0x0200, 1, 0, 0, len(opt))
        return trunc + question + b"".join(opt)
    return msg


def parse_question(data):
    query_id, _flags, qd = struct.unpack("!HHH", data[:6])
    pos, labels = 12, []
    while data[pos]:
        n = data[pos]
        labels.append(data[pos + 1:pos + 1 + n].decode())
        pos += 1 + n
    pos += 1
    qtype, = struct.unpack("!H", data[pos:pos + 2])
    question = data[12:pos + 4]
    # An OPT record right after the question: root name, type 41, and the
    # UDP size in the class field.
    edns = None
    arcount, = struct.unpack("!H", data[10:12])
    opt = data[pos + 4:]
    if arcount == 1 and len(opt) >= 11 and opt[0] == 0 and struct.unpack("!H", opt[1:3])[0] == 41:
        edns, = struct.unpack("!H", opt[3:5])
    return query_id, ".".join(labels), qtype, question, edns


def udp_server(sock, server):
    while True:
        data, peer = sock.recvfrom(4096)
        try:
            qid, qname, qtype, question, edns = parse_question(data)
            resp = answer(server, qname, qtype, qid, question, "udp", edns)
            if resp:
                sock.sendto(resp, peer)
        except Exception as e:  # keep serving
            print(f"fake server {server}: {e}", file=sys.stderr)


def tcp_server(sock, server):
    while True:
        conn, _ = sock.accept()
        with conn:
            try:
                n, = struct.unpack("!H", conn.recv(2, socket.MSG_WAITALL))
                data = conn.recv(n, socket.MSG_WAITALL)
                qid, qname, qtype, question, edns = parse_question(data)
                resp = answer(server, qname, qtype, qid, question, "tcp", edns)
                conn.sendall(struct.pack("!H", len(resp)) + resp)
            except Exception as e:
                print(f"fake server {server} (tcp): {e}", file=sys.stderr)


def start_servers():
    for attempt in range(10):
        port = random.randint(20000, 60000)
        socks = []
        try:
            for i in range(1, 5):
                addr = f"127.0.0.{i}"
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.bind((addr, port))
                t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                t.bind((addr, port))
                t.listen(8)
                socks.append((addr, u, t))
        except OSError:
            for _, u, t in socks:
                u.close()
                t.close()
            continue
        for addr, u, t in socks:
            threading.Thread(target=udp_server, args=(u, addr), daemon=True).start()
            threading.Thread(target=tcp_server, args=(t, addr), daemon=True).start()
        return port
    raise SystemExit("could not bind the fake servers")


PORT = start_servers()


def resolve(*args):
    p = subprocess.run(WRAPPER + [APP, "-s", "127.0.0.1", "-p", str(PORT), *args],
                       capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


rc, out, err = resolve("www.example.test")
check("follows two referrals to an answer",
      rc == 0 and out.strip() == "www.example.test.\t300\tA\t192.0.2.10", out + err)

rc, out, err = resolve("-v", "www.example.test")
check("trace shows each step",
      re.search(r"at 127\.0\.0\.1: referral to test\. \(1 server\)", out) and
      re.search(r"at 127\.0\.0\.2: referral to example\.test\. \(1 server\)", out) and
      re.search(r"at 127\.0\.0\.3: answer", out) and ";; 3 queries, 0 over TCP" in out, out)

rc, out, _ = resolve("-t", "AAAA", "www.example.test")
check("AAAA records", rc == 0 and "AAAA\t2001:db8:0:0:0:0:0:10" in out, out)

rc, out, _ = resolve("multi.example.test")
check("several records", rc == 0 and len(out.splitlines()) == 3, out)

rc, out, _ = resolve("-t", "MX", "example.test")
check("MX records", rc == 0 and "MX\t10 mail.example.test." in out, out)

rc, out, _ = resolve("alias.example.test")
lines = out.splitlines()
check("a CNAME answered in one response",
      rc == 0 and len(lines) == 2 and "CNAME\twww.example.test." in lines[0] and
      lines[1].endswith("A\t192.0.2.10"), out)

rc, out, err = resolve("-v", "outside.example.test")
check("a CNAME into another zone restarts from the root",
      rc == 0 and "CNAME\twww.noglue.test." in out and "A\t192.0.2.20" in out and
      "now resolving www.noglue.test" in out, out + err)

rc, out, err = resolve("-v", "www.noglue.test")
check("a referral without glue resolves the name server first",
      rc == 0 and out.splitlines()[-2].endswith("A\t192.0.2.20") and
      "ns.other.test A at 127.0.0.2: answer" in out, out + err)

rc, out, err = resolve("nothing.example.test")
check("NXDOMAIN", rc == 2 and "no such name (NXDOMAIN)" in err, out + err)

rc, out, err = resolve("-t", "MX", "www.example.test")
check("NODATA", rc == 0 and ";; no MX records for www.example.test" in out, out + err)

rc, out, err = resolve("-t", "TXT", "-v", "big.example.test")
check("a truncated UDP answer is retried over TCP",
      rc == 0 and out.count("TXT\t\"record") == 30 and "1 over TCP" in out, out[:300] + err)

rc, out, err = resolve("flaky.example.test")
check("a lost UDP query is retried", rc == 0 and "192.0.2.77" in out, out + err)

rc, out, err = resolve("loop1.example.test")
check("a CNAME loop is stopped", rc == 1 and "aliases (a CNAME loop?)" in err, out + err)

rc, out, err = resolve("www.sideways.test")
check("a referral outside the name is refused", rc == 1 and "bad referral" in err, out + err)

rc, out, err = resolve("-v", "evil.example.test")
check("a malformed answer is rejected, not trusted",
      rc == 1 and "bad response from 127.0.0.3" in out, out + err)

rc, out, err = resolve("-r", "www.example.test")
check("recursive mode asks one server (a root here, so no answer records)",
      rc == 0 and ";; no A records" in out, out + err)

rc, out, err = resolve("a..b")
check("an invalid name is an error", rc == 1, out + err)

# EDNS(0)

rc, out, err = resolve("-t", "TXT", "-v", "medium.example.test")
check("with EDNS a 1000-byte answer comes over UDP",
      rc == 0 and out.count("TXT\t\"record") == 12 and ";; 3 queries, 0 over TCP" in out, out[-300:] + err)

rc, out, err = resolve("-t", "TXT", "-v", "-b", "0", "medium.example.test")
check("without EDNS the same answer needs TCP",
      rc == 0 and out.count("TXT\t\"record") == 12 and "1 over TCP" in out, out[-300:] + err)

rc, out, err = resolve("-v", "www.noglue.test")
check("a server that rejects EDNS is asked again without it",
      rc == 0 and ";; FORMERR from 127.0.0.4 with EDNS; retrying without" in out and
      "A\t192.0.2.20" in out, out + err)

# The cache, within one run.

rc, out, err = resolve("-v", "www.example.test", "mail.example.test")
check("a cached delegation skips the root and test.",
      rc == 0 and "mail.example.test A: starting at example.test. from the cache (1 server)" in out and
      out.rstrip().endswith(";; 1 query, 0 over TCP") and "A\t192.0.2.25" in out, out + err)

rc, out, err = resolve("-v", "www.example.test", "www.example.test")
check("a cached answer needs no query",
      rc == 0 and "www.example.test A: answer from the cache" in out and
      out.rstrip().endswith(";; 0 queries, 0 over TCP") and out.count("A\t192.0.2.10") == 2,
      out + err)

rc, out, err = resolve("-v", "nothing.example.test", "nothing.example.test")
check("a cached NXDOMAIN needs no query",
      rc == 2 and "nothing.example.test: NXDOMAIN from the cache" in out and
      out.rstrip().endswith(";; 0 queries, 0 over TCP"), out + err)

rc, out, err = resolve("-v", "-t", "MX", "www.example.test", "www.example.test")
check("a cached NODATA needs no query",
      rc == 0 and "www.example.test MX: no records from the cache" in out and
      out.rstrip().endswith(";; 0 queries, 0 over TCP"), out + err)

rc, out, err = resolve("-v", "alias.example.test", "alias.example.test")
second = out.split(";; 3 queries")[-1]
check("a cached alias and its target need no query",
      rc == 0 and "alias.example.test: alias from the cache" in second and
      "CNAME\twww.example.test." in second and "A\t192.0.2.10" in second and
      out.rstrip().endswith(";; 0 queries, 0 over TCP"), out + err)

rc, out, err = resolve("-v", "-n", "www.example.test", "www.example.test")
check("-n turns the cache off", out.count(";; 3 queries, 0 over TCP") == 2, out + err)

p = subprocess.run(WRAPPER + [APP, "-t", "BOGUS", "x"], capture_output=True, text=True)
check("an unknown type is a usage error", p.returncode == 64, p.stderr)

# Two full traces, printed for the record (the guide quotes them).
for args in (["www.example.test"], ["www.noglue.test"], ["www.example.test", "mail.example.test"],
             ["-t", "TXT", "medium.example.test"], ["-b", "0", "-t", "TXT", "medium.example.test"]):
    _, out, _ = resolve("-v", *args)
    print(f"---- resolve -v {' '.join(args)} ----")
    print(out[:2000], end="")
print("---- end of samples ----")

if failures:
    print(f"{len(failures)} integration test(s) failed.")
    sys.exit(1)
print("All integration tests passed.")
