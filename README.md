A saved host string can identify different addresses to different readers.

[![Checks](https://github.com/bde-labs/host-literal-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/host-literal-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/host-literal-check host-literal-check read 127.0.0.1
pipx install git+https://github.com/bde-labs/host-literal-check
python3 -B -m host_literal_check read 127.0.0.1
```

From a checkout, read the saved sample:

```sh
python3 -B -m host_literal_check read "$(cat samples/clean.txt)"
```

```text
whatwg 127.0.0.1
inet_aton 127.0.0.1
rfc3986 127.0.0.1
careless-decimal 127.0.0.1
class loopback
```

## why one host can mean two machines

Some readers treat a leading zero as a sign that a number is octal. Others treat the same digits as decimal or reject the address. For example, `012.0.0.1` can mean `10.0.0.1` or `12.0.0.1`. A filter using one interpretation can miss the target used by another.

The last column records measurements of Node v24.13.1 and glibc on 2026-12-07; they are observations on one machine, not a claim about every version. Values are Node / glibc. The reader columns show this tool's modeled results. A dash means no address.

| Host | whatwg | inet_aton | rfc3986 | careless-decimal | class | Node v24.13.1 and glibc on 2026-12-07 |
|---|---|---|---|---|---|---|
| `012.0.0.1` | 10.0.0.1 | 10.0.0.1 | — | 12.0.0.1 | private | 10.0.0.1 / 10.0.0.1 |
| `010.0.0.1` | 8.0.0.1 | 8.0.0.1 | — | 10.0.0.1 | public | 8.0.0.1 / 8.0.0.1 |
| `0177.0.0.1` | 127.0.0.1 | 127.0.0.1 | — | 177.0.0.1 | loopback | 127.0.0.1 / 127.0.0.1 |
| `0x7f.0.0.1` | 127.0.0.1 | 127.0.0.1 | — | — | loopback | 127.0.0.1 / 127.0.0.1 |
| `127.1` | 127.0.0.1 | 127.0.0.1 | — | — | loopback | 127.0.0.1 / 127.0.0.1 |
| `2130706433` | 127.0.0.1 | 127.0.0.1 | — | — | loopback | 127.0.0.1 / 127.0.0.1 |
| `0x7f000001` | 127.0.0.1 | 127.0.0.1 | — | — | loopback | 127.0.0.1 / 127.0.0.1 |
| `127.0.0.1.` | 127.0.0.1 | — | — | — | loopback | 127.0.0.1 / error |
| `09.0.0.1` | — | — | — | 9.0.0.1 | none | error / error |
| `127.0.1` | 127.0.0.1 | 127.0.0.1 | — | — | loopback | 127.0.0.1 / 127.0.0.1 |
| `0x7f.1` | 127.0.0.1 | 127.0.0.1 | — | — | loopback | 127.0.0.1 / 127.0.0.1 |
| `012.012.012.012` | 10.10.10.10 | 10.10.10.10 | — | 12.12.12.12 | private | 10.10.10.10 / 10.10.10.10 |
| `256.1.1.1` | — | — | — | — | none | error / error |

## What it checks

`read HOST` compares four IPv4 readers and reports the effective class and findings. `read --json HOST` emits the same information as JSON. `classify HOST` shows only the class and findings. Each accepts `--url` to cut a host from a URL-shaped string. `guard --deny private,loopback HOST...` compares a careless decimal filter with the effective class. It reports `bypass`, `over-block`, or `agree` for each host. A link-local denial also covers the cloud metadata address.

Read and classify exit 1 on an error finding. Guard exits 1 for a bypass. Usage errors exit 2; otherwise the exit is 0.

## Scope and non-goals

This tool works offline on saved strings. It does not open sockets or resolve names. URL host cutting is deliberately limited; it does not implement full URL parsing, IDNA, DNS, redirects, or proxy handling. Bracketed IPv6 addresses and embedded IPv4 targets are classified; IPv6 zones are reported as errors.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` from the project directory; it uses the Python standard library and requires no network.
