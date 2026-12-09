# Security Policy

## Supported versions

Security fixes are provided for the current Nowhere 3.6.1 baseline recorded in
`UPSTREAM.lock` and for the latest Nowhere 2 line pinned in `UPSTREAM-nw2.lock`.
The v2.0 and older lines are unsupported after host adapters migrate.

The 3.6.1 Morph TCP replay registry is process memory only. It limits a tagged
prelude to 16384 identities and a 1024-counter window, with no TTL or disk
record. A tag that does not match is rejected and does not reach ClientHello
parsing, so altering a captured prelude no longer bypasses the registry. The
tag still does not cover the whole ClientHello. A leaked Shared Key reveals
historical identity and counter values and does not provide forward secrecy for
those fields. FIFO eviction and a Portal restart discard the registry. Each
Morph TCP direction permits 2^38 - 64 bytes with ChaCha20-IETF or 2^48 bytes
(256 TiB) with AES-128-CTR across both Full and Core grades (skipped payload
bytes still advance the absolute stream offset toward the limit).

UDP Socket mode is not negotiated. A mismatched UDP mode fails as invalid
request/data rather than being converted, and every Vector, Portal, and Egress
hop must be configured with the same `udp=socket` or `udp=target` mode. Direct
UDP retains at most 64 domain endpoints per Flow with no TTL and releases them
when the Flow closes.

Hosts must pin an explicit tagged release and upgrade the Rust Portal and every
Nowhere client together when the documented protocol baseline changes.

## Reporting

Do not file public issues for authentication bypasses, resource-exhaustion
paths, allocation bombs, or connection ownership vulnerabilities. Use the
repository's private vulnerability reporting channel, or another private
maintainer contact when that channel is unavailable. Include a minimal
reproducer, the affected commit or tag, the expected impact, and whether the
Rust reference implementation is also affected.

The library intentionally returns generic authentication failures to peers.
Detailed causes are local diagnostic events only. Do not include production
credentials, TLS keys, session identifiers, or user traffic in a report.
