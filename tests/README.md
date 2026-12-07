# Tests

- `test_dns.c`: the message format: exact query bytes, a compressed response,
  and malformed messages that must be rejected (every prefix, pointer loops,
  forward pointers, reserved labels, wrong record sizes, bad counts, a name
  longer than 255 bytes built from pointers). It uses `CHECK` from `check.h`.
- `integration.sh` and `integration.py`: four fake DNS servers on 127.0.0.1 to
  127.0.0.4 (UDP and TCP, one port) forming a root, `test.`, `example.test.`,
  and `noglue.test.`, and checks of `resolve` against them: referrals, glue and
  glueless servers, CNAMEs, NXDOMAIN, NODATA, TCP after truncation, retries,
  loops, bad referrals, and a malformed answer. No network access is needed.

```bash
make test                 # unit tests
make test-one T=dns       # only tests/test_dns.c
make integration-test     # tests/integration.sh
```
