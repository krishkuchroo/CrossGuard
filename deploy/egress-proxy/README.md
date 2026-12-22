# Egress proxy

A tinyproxy configuration that lets the model worker reach one hostname and nothing else. It
is a hostname allowlist on `CONNECT`: the proxy matches the host named in the `CONNECT` line
against `allowlist` and refuses everything else, for every port except 443. It does not
inspect TLS.

## What it does not stop

- Data sent to the allowed host. Anything the worker can put in a request to
  `api.anthropic.com` leaves through it.
- Plain HTTP to the allowed host, if the host ever answers on a port the file allows.
- A TLS server name that differs from the `CONNECT` host. The proxy never sees inside the
  tunnel, so it cannot tell.
- Anything the worker can reach without the proxy. The proxy is only useful when the worker's
  networks have no other route out. `deploy/docker-compose.yml` puts the worker on internal
  networks only, and fixes the addresses in `tinyproxy.conf` (`172.30.0.2`, `172.30.0.0/24`).

## Not verified

- The list of hosts is a guess. It has not been checked against a live `claude -p` run, which
  may contact other hosts.
- The directive spellings have not been run against a live tinyproxy. Newer tinyproxy
  releases spell the regular-expression switch `FilterType ere`; this file uses
  `FilterExtended On`. The image has not been built here.

## Checked in tests

`services/sandbox/tests/test_sandbox_egress_proxy.py` reads these files and refuses a loosened
version: another `ConnectPort`, a wider `Allow`, an `Upstream`, default deny turned off, an
unanchored or unescaped pattern, a root user. That test checks the text of the files, not a
running proxy. The same file compares the two addresses with the compose network.
