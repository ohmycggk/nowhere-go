# Changelog

All notable user-visible changes to `nowhere-go` are recorded here. This
project follows semantic versioning for its Go API, while protocol
compatibility is also tied to the explicit Nowhere version named in each
release.

A wire-protocol baseline change requires a lockstep upgrade of the Rust Portal
and all clients.

## v3.7.1

### Changed

- Protocol baseline is Nowhere 3.7.1
  (`00000dfec4f1c6529f9aa26b32895cc1a274d551`); NW3 Core framing is unchanged.
- Native Vector TLS now enables Ember by default (`vector.Config.Ember`). Ember
  shares a bounded FIFO of authenticated TLS 1.3 standby connections between TCP
  and UDP, with demand credit, per-connection setup deadlines, a 27-second TTL,
  exponential failure backoff, one cold retry after an invalid claimed request,
  publication-scoped invalidation, and bounded background/socket cleanup.
- QUIC publishes a newly authenticated session immediately after the first
  AuthFrame and FlowStart instead of waiting for its SetupResult. Concurrent
  flows reuse it in parallel; pre-confirmation cancellation drains the session,
  while post-confirmation failures affect only their own stream and UDP route.
- Core Morph TCP writes use vectored header/payload output at clean TLS-record
  boundaries, including correct record and stream-offset accounting on partial
  writes. UDP target decoding and single-frame DATAGRAM encoding allocate less.
- IPv4-mapped IPv6 targets are accepted and preserved by the NW3 target codec,
  matching Rust; Direct dials them through the IPv4 family.
- The CLI version is 3.7.1. Native Vector probes disable Ember.

### Fixed

- Backported the complete v3.6.2 transport fixes: validate Egress socket-UDP
  target prefixes before forwarding, drain a QUIC Egress registration when its
  UDP stream IDs are exhausted, preserve already-ready UDP routes during drain,
  promptly release TCP streams when the underlying QUIC connection closes,
  retry transient Portal accept errors, and verify TLS UoT packet writes leave
  no buffered bytes behind.
- `probe` now appends a sanitized `Reason` for `TRANSPORT_FAILED` and
  `CLEANUP_FAILED`, distinguishing dial timeouts, EOF, TLS/certificate/pin,
  handshake, and protocol failures without exposing secrets.

## v3.6.1

### Changed

- Protocol baseline is Nowhere 3.6.1 (`00000a0f5706767a4a8dc2f662934ec4af282df6`).
  NW3 now uses Addressed UDP Socket Flows: the UDP request is the single byte
  `01`, and every UoT or QUIC datagram body is `Address || Payload` with a
  65,535-byte limit. TCP requests remain `00 || Target`.
- `morph.Cipher` and `morph.Grade` zero values are now `CipherAES` and
  `GradeCore`. `morph.Derive` defaults to AES-128-CTR + Core, and
  `DeriveWithCipher` defaults to Core. `ApplyDatagram` remains explicitly Full.
- `vector.Config`, `portal.Config`, and `egress.Config` accept `UDPMode`;
  the zero value is `UDPSocket`. `cmd/nowhere` exposes `udp=socket|target`
  with `socket` as the default and `target` as the explicit v3.5 compatibility
  mode. UDP mode is not negotiated and must match on every hop.
- `vector.Client.OpenUDP(ctx)` now opens an addressed Socket Flow.
  `OpenUDPTarget(ctx, target)` and `Upstream.DialUDP(ctx, target)` retain the
  fixed-target request and bare-payload format. `portal.Upstream` and the
  Egress upstream interface now also require `OpenUDP(ctx)`.
- Added the optional `flowio.PacketWriter` result interface so relays can
  distinguish a consumed packet drop from successful forwarding while preserving
  the existing `net.Conn.Write` compatibility behavior.
- `wire.WriteFlowRequest` / `ReadFlowRequest` default to the v3.6 UDP request
  shape. Mode-aware helpers preserve the target format explicitly.
- `portal.Direct` now provides dual-stack unconnected UDP, optional source and
  family policy, configurable timeouts/resolver, and a 64-entry per-Flow LRU
  domain endpoint cache. `cmd/nowhere` reuses it for Portal and Egress.
- UDP forwarding drops invalid addresses, oversize bodies, fragment-limit
  failures, and per-target delivery failures without ending the Flow. UoT
  truncation, control shutdown, transport failure, and idle timeout still end
  the Flow. UDP idle timeout refreshes on successful traffic in both directions.
- Portal Egress bridges now apply upload/download limits in the correct
  direction, including QUIC-to-QUIC bridging, and honor `udp_idle_timeout`.
- SOCKS5 Socket mode uses one addressed Association per Flow, preserves Domain
  reply addresses, discards fragmented frames, and monitors the control
  connection. Vector opens one lazy Socket Flow per SOCKS UDP Association and
  rebuilds it after upstream termination.
- `fingerprint` no longer requires an explicit `morph` option and defaults to
  TCP/TLS with `morph=1&grade=core&cipher=aes`; `net=udp` still inspects TCP/TLS.
- Refreshed only NW3 vector provenance metadata and `UPSTREAM.lock`; vector
  payloads and the NW2 lock/generated constants are unchanged.
- The CLI version is 3.6.1.

### Fixed

- Distinguished consumed UDP packet drops from successful sends so invalid,
  unresolvable, oversized, fragment-limited, and undeliverable packets no longer
  refresh UDP idle timers as if they had been forwarded.
- Applied `NOW_FLOW_SETUP_TIMEOUT` across Vector TLS/QUIC Flow setup and bounded
  Egress TLS/QUIC registration and QUIC FlowStart reads.
- Closed claimed TLS Egress slots on every claim exit, including FlowStart write
  failure, so standby goroutines cannot leak until server shutdown.
- Made `portal.Direct.SetWriteDeadline` bound domain resolution and wake blocked
  lookups when the deadline changes.
- Made SOCKS UDP control EOF, unexpected data, and parent cancellation promptly
  close active NW3 Flows and unblock relay readers/writers.
- Used `NOW_TCP_DIAL_TIMEOUT` / `NOW_UDP_DIAL_TIMEOUT` for Portal network outlet
  dials while retaining `NOW_FLOW_SETUP_TIMEOUT` for Egress setup.
- Enforced NW3 vector provenance in `nowhere-check`, pinned the NW3 protocol hash
  in tests, and completed the Morph source list in the vector manifest.
- Fixed the UoT frame buffer boundary so 65,534/65,535-byte packets no longer
  panic, and preserved partial TCP write counts through `limitedConn`.
- Restored the NW2 fingerprint default of Morph disabled while keeping NW3
  default Morph enabled with Core/AES.
- Classified Winsock transient errors explicitly on Windows and narrowed Unix
  transient receive handling to the Rust `udp_packet_error` set.
- Made Direct treat per-packet send errors, short writes, and single-family
  close races as dropped datagrams while preserving fatal whole-Flow errors.
- Enlarged SOCKS UDP receive buffers to include the three-byte header and made
  CLI/SOCKS receive loops ignore transient UDP errors.
- Made invalid DATAGRAM capacities return droppable sentinel errors, subtracted
  overhead consistently, and translated quic-go DATAGRAM-too-large errors.
- Avoided resetting Direct write deadlines for every QUIC UDP packet and removed
  an unused non-Egress Portal setup timer.

### Breaking API changes

- `vector.Client.OpenUDP` no longer takes a target; use `OpenUDP` for Socket
  mode or `OpenUDPTarget` for target mode.
- Custom `portal.Upstream` and Egress upstream implementations must add
  `OpenUDP(ctx) (net.Conn, error)`.
- UDP `wire.WriteFlowRequest` / `ReadFlowRequest` now use the v3.6 single-byte
  request; callers that need v3.5 target semantics must use the mode-aware API.

## v3.5.0 - 2026-11-26

### Changed

- Protocol baseline was Nowhere 3.5.0 (`000008d143d44688e9ed92363bd7fb1061f2cf06`).
  NW3 Core framing, ALPN `nw3`, AuthFrame, FlowStart, SetupResult, and the
  authenticated TCP/UDP Prelude envelopes were unchanged.
- Added the Morph Grade Extension (`morph.Grade`: `GradeFull` default,
  `GradeCore` for Core Morph) across `morph`, `portal`, `vector`, `egress`, and
  `cmd/nowhere` (`grade=full|core` independent of `morph=0|1` and
  `cipher=chacha|aes`):
  - Core Morph TCP masked every 5-byte TLS Record header and passed through only
    outer content type `23` with legacy version `0x0303` and big-endian payload
    length `<= 18432`, advancing absolute stream offsets (and Cipher limits)
    across skipped bytes and committing only accepted prefixes on partial writes.
  - Core Morph QUIC/UDP masked the entire datagram when the high bit (`0x80`) was
    set or length was `<= 41` bytes, and masked `[0, 25)` and `[len-16, len)` at
    absolute datagram offsets for short headers over 41 bytes.
- Aligned `cmd/nowhere` and client constructors with Nowhere 3.5.0 validation:
  `grade` and `cipher` validated even when `morph=0`, `fingerprint` required an
  explicit `morph=0` or `morph=1` on `nw3` share links, and Morph-enabled
  TCP/UDP clients validated `NOW_MORPH_TCP_PRELUDE` / `NOW_MORPH_UDP_PRELUDE`
  according to their active carrier before network access.
- Added Core Morph conformance vectors in `testdata/vectors/nw3/grade.json`,
  wired `checkNW3Grade` into `nowhere-check`, and regenerated `UPSTREAM.lock`
  (`protocol_sha256` and `vector_tree_sha256`).
- The CLI version was 3.5.0.

## v3.4.0 - 2026-11-25

### Changed

- Protocol baseline is Nowhere 3.4.0 (`000001c866b0c9fada350c84bdc11702473564a6`).
  NW3 Core framing, ALPN `nw3`, AuthFrame, FlowStart, SetupResult, and the
  authenticated TCP/UDP Prelude envelopes are unchanged.
- Added the Morph Cipher Extension (`morph.Cipher`: `CipherChaCha` default,
  `CipherAES` for AES-128-CTR) across `morph`, `portal`, `vector`, `egress`,
  and `cmd/nowhere` (`cipher=chacha|aes` on service URLs and `fingerprint`
  share links). AES-128-CTR derives each TCP direction key from
  `HMAC-SHA256(direction, nonce)[0:16]` with a zero 128-bit big-endian initial
  counter and a 2^48 byte (256 TiB) per-direction limit, and uses
  `direction[0:16]` with `nonce || 0x00000000` for UDP datagrams.
- Updated `runtime` QUIC transport memory profile windows to match Nowhere 3.4:
  `memory` (4/16/8 MiB), `balanced` (4/16/16 MiB), and `throughput`
  (4/32/32 MiB) for stream receive, connection receive, and send windows.
- Aligned `cmd/nowhere` nw3 URL query parsing with Nowhere 3.4 literal-key
  first-value semantics and validated `cipher` even when `morph=0`.
- Exported the Nowhere 3.4.0 AES-128-CTR interoperability vectors in
  `testdata/vectors/nw3/cipher.json`, added verification to `nowhere-check`,
  and regenerated `UPSTREAM.lock` (`protocol_sha256` and `vector_tree_sha256`).
- The CLI version is 3.4.0.

### Fixed

- Wrapped TLS Egress connections in `egress.Run` with `morph.WrapTCPClient`
  using a shared per-process prelude identity and monotonic counter when
  `Morph` is enabled, matching Nowhere 3.4 TLS Egress behavior for both
  ChaCha20-IETF and AES-128-CTR.
- Rewound `morph` TCP write cipher state on partial or failed underlying socket
  writes so retried writes stay aligned with the wire offset for both ciphers.
- Hardened memory management across `portal`, `dgram`, `egress`, `vector`,
  `morph`, `flowio`, `wire`, and `cmd/nowhere`:
  - Replaced `portal` Egress FIFO slice shifting with a zeroing/shrinking ring
    buffer and removed superfluous helper goroutines in `registry.push`,
    `registry.claim`, and `admit.wait`; made `parkUntil` cancel with `ctx`.
  - Enforced the connection-wide `NOW_QUIC_UDP_QUEUE_BYTES` byte budget in
    `dgram.Router` (including `vector.Client`), guarded `wire.Reassembler`
    access against concurrent flow teardown, and cleaned up state on exit.
  - Closed orphaned TCP connections on `egress` dial timeout races and fixed
    SOCKS5 UDP associate map/goroutine leaks in `cmd/nowhere`.
  - Pooled hot-path TCP/UDP relay buffers, wired `NOW_TCP_DATA_BUF_SIZE` into
    `flowio.RelaySize`, switched `wire.WriteUoT`/`ReadUoTInto` to single-write
    pooled framing, pooled `morph` TCP/UDP write buffers with a ChaCha20 UDP
    nonce generator, and replaced `morph` replay pointer entries with a
    pointer-free slot ring.
- Regenerated `UPSTREAM.lock` from the Nowhere 3.3.0 checkout (superseded by
  3.4.0 above).

## v3.3.0 - 2026-10-31

### Changed

- Protocol baseline is Nowhere 3.3.0 (`000007b2482b8acf3a609888921fd847cad56c33`).
  NW3 Core framing, ALPN `nw3`, AuthFrame, FlowStart, and SetupResult are
  unchanged. No service URL or Shared Key migration is required.
- Egress registers over TLS or QUIC. Portal keeps one FIFO across both.
  Claiming a QUIC connection returns it to the tail. Claiming a TLS connection
  removes it and that connection carries one flow. An empty FIFO waits inside
  `NOW_FLOW_SETUP_TIMEOUT` instead of failing immediately. After a connection
  is selected, setup failure does not try another Egress.
- TLS Egress keeps a standby pool. It starts with one seed and adds up to two
  connections after FlowStart, bounded by `NOW_EGRESS_TLS_POOL_MAX` (default
  128). Portal pending TLS registrations are bounded by
  `NOW_PORTAL_TLS_IDLE_MAX` (default 128, maximum 1023). Unused standby
  expires after 120 seconds. Kernel keepalive uses a 15-second idle and a
  15-second probe interval.
- Morph-enabled QUIC clients send one independent 12-byte UDP Prelude on each
  socket before the first QUIC datagram. `NOW_MORPH_UDP_PRELUDE` selects
  `fade` (default), `full8`, or `low7`. Receivers discard datagrams of 12
  bytes or fewer and do not require a Prelude.
- When `NOW_HANDSHAKE_TIMEOUT` is unset, the timeout is
  HMAC-SHA256(SharedKey, `nowhere/handshake-timeout`), then
  `(3000 + 100 * (value % 271))` milliseconds. The key
  `0123456789abcdef0123456789abcdef` derives 9100ms. An explicit duration
  overrides it and may fall outside 3–30 seconds.
- The CLI version is 3.3.0.
- The library module requires Go 1.21. CI drops the EOL `1.20.x` leg, which
  could not build `context.AfterFunc`, and tests the library on `1.21.x`.
  The CLI still requires Go 1.26 and is not built on the `1.21.x` leg.

### Unchanged hashes

`UPSTREAM.lock` records the 3.3.0 commit. `protocol_sha256` and
`vector_tree_sha256` still describe the 3.2 corpus until a Nowhere 3.3
checkout is available to regenerate them. NW3 Core vectors did not change
in this release.

## v3.2.0 - 2026-10-27

### Changed

- Protocol baseline is Nowhere 3.2.0 (`00000e23a0a131dd04fd7aec340b8d523a13ae51`).
  This is a lockstep upgrade for Morph TCP. A 3.2 Portal requires an
  authenticated prelude with a counter in `1..=2^48-1`. A tag mismatch, counter
  0, a replay, or a counter outside the window is rejected before ClientHello
  parsing and does not consult the replay registry. The Nowhere 3.0 fallback is
  gone: a 3.0.x Vector, or any sender that omits prelude authentication, cannot
  enter this Portal. An authenticated 3.1 Vector still can. A 3.2 Vector still
  reaches a 3.0.x Portal, which ignores prelude contents. No service URL,
  32-character Shared Key, ALPN `nw3`, or `NOW_MORPH_TCP_PRELUDE` migration is
  required. The default prelude policy remains `fade`.
- Replay is now checked on every Morph TCP connection that reaches ClientHello
  parsing. The registry is still process memory only: at most 16384 identities
  in strict FIFO order, a 1024-counter window, no TTL, and nothing survives a
  Portal restart. The tag still does not cover the whole ClientHello.
- Zero linger is set when a Morph TCP connection is accepted and stays set
  through prelude validation, TLS, ALPN, and the AuthFrame. Normal linger is
  restored only after a complete Vector AuthFrame, and only while the handshake
  deadline captured at accept has not expired. Rejected prelude and ClientHello
  input is not drained; the read stays parked until that deadline.
- A Morph TCP connection waits for an unauthenticated-admission slot until the
  handshake deadline instead of being closed immediately. Non-Morph TCP is still
  closed when admission is full.
- A Morph UDP server drops a long-header datagram whose version is not in the
  quinn 0.11.19 set (`0x00000001` and drafts `0xff00001d` through `0xff000022`)
  before the host QUIC stack can answer it. Short headers pass. Clients and
  `morph=0` do not filter, so an unsupported version on plain UDP still receives
  a Version Negotiation packet. QUIC v2 (`0x6b3343cf`) is not in that set.
- The CLI version is 3.2.0.

### Fixed

- The Morph UDP version filter reads through the wrapped socket. It does not
  open a loopback socket or a socket per source address. A rejected Morph TCP
  handshake releases its unauthenticated-admission slot before it holds the
  socket until the deadline, and a waiter cannot miss the release that frees
  that slot.

### Security

- Replay protection now applies to every Morph TCP connection that presents a
  matching tag. Changing a captured prelude so its tag no longer matches does
  not bypass the registry; that connection is rejected. A leaked Shared Key
  still exposes historical prelude metadata. There is no forward secrecy for
  that metadata, and FIFO eviction or a restart still discards history.

## v3.1.0 - 2026-10-24

### Added

- Protocol baseline is Nowhere 3.1.0 (`000006531ca60321a02b50d270ab2e22f37701e3`).
  Morph TCP now carries an authenticated prelude. Each Vector lazily generates
  one random 64-bit identity and spends a shared 48-bit counter, starting at 1,
  on every Morph TCP connection. Failed or cancelled handshakes consume the
  counter. It never wraps; exhaustion rejects the next connection. QUIC and
  `morph=0` do not allocate one.
- A 3.1 Portal keeps an in-process replay registry: at most 16384 identities in
  strict FIFO order and a 1024-counter window per identity. There is no TTL,
  persistence, or separate nonce cache. A matching tag is prechecked, the
  ClientHello is parsed, and the counter is committed only after that parse
  succeeds and before any TLS response. Counter 0, a repeat, or a counter
  outside the window is silently rejected and is not retried as a legacy
  prelude.
- `testdata/vectors/nw3/prelude.json` pins the upstream fixed authenticated
  prelude vectors. `nowhere-check` verifies them. `UPSTREAM.lock` now covers
  `src/portal/replay.rs` and `src/portal/prehello.rs` in addition to the Morph
  sources.

### Changed

- A tag mismatch still uses the Nowhere 3.0 Morph TCP path and does not touch
  the replay registry. This is an intentional transitional fallback: a 3.1
  Vector can reach a 3.0.0 or 3.0.1 Portal, and a 3.0.x Vector can reach a 3.1
  Portal. A later Nowhere version may remove the fallback. No service URL,
  32-character Shared Key, ALPN `nw3`, or `NOW_MORPH_TCP_PRELUDE` migration is
  required. The default prelude policy remains `fade`.
- The CLI version is 3.1.0. Release builds that inject a `v` prefix no longer
  print it twice.

### Security

- The authenticated tag covers the nonce, prelude prefix, preserved high bits,
  identity, and counter. It does not bind the full ClientHello or the later TLS
  stream. Changing a captured prelude so its tag no longer matches bypasses the
  registry through the legacy path, so this release does not enforce replay
  protection on every Morph TCP connection. A leaked Shared Key also exposes
  historical prelude metadata; there is no forward secrecy for that metadata.
- Go's `crypto/tls` has no rustls `Acceptor`. Before any TLS byte is delivered,
  the Portal buffers a structurally complete ClientHello and stays silent on
  incomplete or malformed input. A structurally valid but semantically rejected
  ClientHello can still produce a normal TLS alert after that point. That is a
  known gap with Nowhere's Silent PreHello.

## v3.0.1 - 2026-10-22


### Changed

- Protocol baseline is Nowhere 3.0.1 (`00000e06554e3f8119dace184967bee46138209f`),
  matching the upstream release. This is a wire-contract change for nw3 peers
  and requires a lockstep upgrade of the Rust Portal and all nw3 clients.
  - FlowStart is one byte: bit 0 identifies the Flow type (`0` TCP, `1` UDP).
    Senders MUST set bits 1–7 to zero; receivers MUST now ignore them instead
    of rejecting the Flow. The type is taken from the low bit (`value & 1`), so
    a reserved bit no longer invalidates an otherwise well-formed request.
  - The nw3 TCP Morph prelude defaults to `fade` when `NOW_MORPH_TCP_PRELUDE`
    is unset: each flow independently samples uniform boundaries A in `[8,12]`
    and B in `[16,32]`, then writes printable ASCII (`0x20`–`0x7E`) on `[0,A)`,
    low7 on `[A,B)` and full8 on `[B,64)`. Boundary and printable draws use
    rejection sampling so no modulo bias is introduced. `full8` and `low7`
    remain selectable. The prelude stays 64 bytes and is still not interpreted
    by the receiver.
  - nw2 keeps its 2.2 default of `full8`, still accepts only `low7`/`full8`,
    and rejects `fade`.
- Release builds run on a Go toolchain carrying the CVE-2026-111943 `crypto/x509`
  mitigation (Red Hat RHSB-2026-012, golang/go#82345): certificate-chain
  verification rejects the compromised eMudhra intermediate certificates.
  `v3.0.0` and earlier release binaries were built with a pre-fix toolchain.
  The exposed code path is the unpinned client TLS mode (`pin` unset or
  `none`), which verifies against the system CA pool; pinned links verify a
  leaf SHA-256 and were never exposed, and server-side TLS is unaffected.
  `release.yml` fails dist builds on toolchains older than `go1.26.10` /
  `go1.27.3`, and `nowhere-check` reports (and enforces on supported series)
  whether the build toolchain carries the fix.
- CI: annotate the `1.20.x` matrix leg as EOL regression testing only — it
  never receives security fixes and is not used for release builds. setup-go
  now uses `check-latest: true` so the `1.26.x` leg resolves against the live
  version manifest instead of the runner's stale toolcache (which still held
  the vulnerable go1.26.9 and was correctly rejected by `nowhere-check`).

### Fixed

- `UPSTREAM.lock` `protocol_sha256` is now reproducible. The value was computed
  over the wire-defining Rust sources in filesystem order, which is not stable
  across machines (it could place `src/transport/morph/tcp.rs` before
  `src/transport/morph.rs`), so the pinned hash did not match the documented
  `sha256-tree-v1` definition and could not be regenerated. The file list is
  now sorted before hashing. Both locks are re-pinned:
  `UPSTREAM.lock` `5ac8a882` (nw3, Nowhere 3.0.1) and `UPSTREAM-nw2.lock`
  `786755c9` (nw2, Nowhere 2.2.1).

### Added

- nw3 conformance corpus under `testdata/vectors/nw3`, exported from the
  pinned Nowhere commit's `src/tests/protocol/vectors.json` plus Morph KDF
  vectors. `nowhere-check` validates both corpora and both locks. Both locks
  now define `vector_tree_sha256` the same way: `sha256-tree-v1` over the
  files of their own corpus directory (`testdata/vectors/nw3` for nw3,
  `testdata/vectors` excluding `nw3/` for nw2).
- `scripts/generate-upstream-lock.sh` regenerates both lock files from a local
  Nowhere checkout; `internal/upstreamlock/tool.go` gained `-lock UPSTREAM.lock`
  for the nw3 pin and `ProtocolHashNW3` for its Mux-free coverage set.

## v3.0.0 - 2026-10-14

### Added

- Nowhere 3 (`nw3`) Portal, Vector, and Egress beside the existing Nowhere 2
  stack. A URL with no `up`, `down`, `mux`, `next`, or `socks` parameter starts
  nw3 and offers only ALPN `nw3`. A URL that uses any of those parameters starts
  nw2 and offers only ALPN `nw2`. The two versions do not share a handshake,
  and one process runs only the selected version. nw3 follows Nowhere 3.0
  (`501138f`): 16-byte role authentication, one-byte FlowStart, Egress slot
  registration, and HMAC Morph under `nowhere/nw3/morph`. `UPSTREAM.lock` pins
  that Nowhere 3 commit. The previous nw2 pin lives in `UPSTREAM-nw2.lock`.
- Alignment with upstream Nowhere v2.2.1
  (commit `0000696910dc9ee56c3ec87995a0b1ca8e4fc11b`). The `nw2` wire contract
  is unchanged, so `nowhere-go` stays interoperable with Nowhere 2.0.x–2.2.x
  peers; `UPSTREAM-nw2.lock` and the vector manifest are re-pinned.
- Toolbox subcommands: `nowhere generate-key` prints one 32-character lowercase
  hex key; `nowhere fingerprint` accepts `nowhere://` share links and prints the
  leaf certificate SHA-256 suitable for `pin=`; `nowhere probe <vector-url>
  <host:port>` opens one real TCP flow through the full client stack and exits 0
  only when the setup result is `OK`. Upstream's `nowhere status` and the TUI
  are deliberately not ported because the Go build has no telemetry registry or
  IPC (recorded as a known divergence).
- `dial4=<ipv4|auto>` and `dial6=<ipv6|auto>` Portal URL parameters for
  dual-stack outbound source binding, covering Portal direct dials, SOCKS5
  outbound control and relay sockets, and `next` hops. `dial` stays mutually
  exclusive with them.
- `scripts/generate-upstream-lock.sh` and `make upstream-lock` regenerate
  `UPSTREAM-nw2.lock` and `internal/upstreamlock/generated.go` from a local
  Nowhere checkout, with the protocol-hash coverage set documented.
- Portal SOCKS5 outbound (`portal://...?socks=host:port`) for TCP CONNECT and
  UDP ASSOCIATE. There is no direct fallback; `socks` and `next` stay mutually
  exclusive.
- Run library and Portal CLI tests on FreeBSD 15.1 amd64, and publish
  `nowhere` and `nowhere-check` FreeBSD `amd64` and `arm64` binaries from
  `make dist`.

### Changed

- Releases no longer ship the `nowhere-check` conformance binary: `make dist`
  and the release workflow publish the `nowhere` Portal/Vector binaries and
  `SHA256SUMS` only. The tool still exists for local protocol verification
  (`make nowhere-check`, `go run ./cmd/nowhere-check`) and CI keeps running it
  on every push and pull request.
- **Breaking (CLI default):** `nowhere <url>` with no nw2-only option (`up`,
  `down`, `mux`, `next`, `socks`) is Nowhere 3. Morph defaults to on and the
  shared key must be exactly 32 lowercase hex characters. Keep an nw2-only
  option, for example `socks=` or `up=tcp`, to start the previous stack.
- **Breaking (client trust):** client carriers now verify the Portal
  certificate against the system trust roots and the endpoint host name unless
  `pin=` is set; `sni=none` no longer disables verification, and missing system
  roots fail startup. Connections to the default self-signed Portal fail unless
  pinned; the Portal logs `TLS certificate SHA-256 fingerprint: <hex>` at
  startup as the canonical way to obtain a `pin=`.
- **Breaking (configuration):** Portal listener keys and every `next` hop key
  must be 32–64 lowercase hexadecimal characters after percent-decoding, or
  startup fails before listen. Vector client keys remain free-form.
- The TCP Morph prelude default policy is now `full8` (unset
  `NOW_MORPH_TCP_PRELUDE`); a set-but-empty value now errors; `low7` stays
  selectable. Receivers never interpret prelude contents, so interop with
  2.1.x peers is unaffected in both directions.
- `log=event` is rejected; log levels are `none`, `debug`, `info`, `warn`,
  `error`, and the Portal reports the TLS certificate fingerprint at info.
- Mux robustness aligned with upstream 2.1.2: per-flow protocol failures reset
  the offending flow instead of tearing down the carrier; carriers record a
  first close reason (application close, idle timeout, unexpected EOF, reader
  or writer failure, protocol violation); outbound frames carry per-flow
  generations so a reused flow ID cannot receive a previous generation's bytes;
  a stream open cancelled between reservation and commit rolls back; the pooled
  TCP carrier retires as soon as its last acquisition closes; TLS Mux pools
  reject acquires after `Close` and join their monitors; QUIC session and UDP
  route setup paths cancel cleanly during shutdown; the CLI races pending
  SOCKS5 setups against shutdown.
- `nowhere-check -version` reports the aligned upstream release as 2.2.1.
- Upgrade the Portal CLI to [quic-go](https://github.com/quic-go/quic-go)
  v0.62.0 (`*quic.Conn` / `*quic.Stream`). The CLI module now requires Go 1.26.
  Library tests still run on Go 1.20; CI skips the CLI on that matrix entry.

### Removed

- The `mix` client carrier policy. `BundleOptions` no longer accepts
  `MixUp`, `MixDown`, or `MixFallbackTimeout`; `CarrierMode` no longer has
  `ModeMix`; `ParseCarrierMode` accepts only `tcp` or `udp`;
  `(*CarrierBundle).MixEnabled`, `CarrierMode.IsMix`,
  `CarrierMode.Selectors` (now returning a single `wire.Carrier`), and
  `DefaultMixFallbackTimeout` are gone. Vector and Portal URLs reject
  `up=mix` / `down=mix`. `tcp`/`udp` pairs and the tcp/udp dual-stack server
  listener are unchanged; the wire format never carried mix.

### Fixed

- QUIC sessions flush uplink UDP drops on shutdown again. The datagram pump is
  now stopped before the session closes, so every datagram already received is
  handled and its drop recorded before `flushUDPDrop` emits the aggregate
  `udp_queue_drop_total` event. Previously a datagram handled during the
  shutdown window was counted but never reported.
- The nw3 Vector SOCKS5 server accepts a UDP ASSOCIATE request again. The
  request address is a source constraint, not a dial target, so the standard
  `0.0.0.0:0` form no longer fails target validation and drop the connection
  without a reply. A domain or foreign source IP is refused with reply `0x02`,
  and datagrams must come from the control peer, pinned to the requested port
  when the request names one. The same unchecked request parse applies to the
  nw2 Vector path.
- A failed pooled-carrier dial no longer leaves the failed shard registered in
  the pool while the `Open` call falls back to a live carrier.
- Deliver Mux DATA, FIN, and RESET when the inbound queue is full instead of
  dropping frames. Silent drops truncated payloads and stalled credit-window
  tests under load.

## v2.1.0 - 2026-09-23

### Changed

- Align the Morph transform, Mux flow semantics, and lock metadata with
  Nowhere v2.1.0 at upstream commit
  `568031335b72a925e4904f15f8e39053ffc32866`. `morph=1` hops are
  wire-incompatible with Nowhere 2.0.x peers; upgrade both ends of every
  Morph-enabled hop together. `morph=0` connections keep their existing
  wire contract.
- Send a 64-byte opaque TCP prelude before the 12-byte Morph nonce, for a
  76-byte client bootstrap. The default `low7` policy clears each prelude
  byte's high bit; `NOW_MORPH_TCP_PRELUDE=full8` keeps all eight random
  bits. Servers consume the prelude without interpreting it.
- Derive directional UDP keys `udp c2s` and `udp s2c` from the Morph root
  instead of one shared `udp` key; `WrapPacketConn` now keys datagrams by
  client/server role.
- Retain Mux flow state after the local application fully releases a stream
  until both directions terminate. Peer DATA on retained flows is
  window-checked, debited, and discarded while only connection credit
  returns, so in-flight bytes stay bounded by the stream debit.
- Report DATA for never-established, FIN-received, or fully retired flows as
  a carrier error instead of silently ignoring it.
- Mark local FIN state only after the FIN frame reaches the wire and retire
  retained state as soon as both sides finish.
- Count only application-owned flows for `ActiveStreams`, idle detection,
  and pool pressure; the 4,096-state ceiling covers active plus retained
  states.
- Skip Mux carriers that still retain a requested flow ID, and retire an
  idle carrier when the pool is full with no eligible carrier, so flow-ID
  reuse cannot reopen retired protocol state.

### Documentation

- Re-pin the vector manifest metadata and tree hash for the Nowhere v2.1.0
  corpus; the nw2 auth, flow, datagram, UoT, result, and mux vectors are
  byte-identical to v2.0.0.

## v2.0.0 - 2026-09-16

### Changed

- Align the protocol oracle, vectors, Mux engine, and lock metadata with
  Nowhere v2.0.0 at upstream commit `0453efd28659468a4be5cccc7a16d1cd67bbb1ff`.
  The sole ALPN is `nw2`.
- Derive AuthFrame keys from salt `nowhere/nw2/auth-root`.
- Constrain flow IDs to `1..=0x3fffffff` on FlowHeader, Mux, and QUIC UDP.
- Replace the 8-byte STREAM/WINDOW/DATAGRAM Mux header with the 7-byte
  OPEN/DATA/WINDOW/FIN/RESET layout. WINDOW/OPEN values are 1 KiB units.
- Pack QUIC UDP DATA/CLOSE into 4-byte headers and FRAGMENT into 12 bytes.
- Default Mux windows to 16/32 MiB with a 4,096-stream resource ceiling.
- Share at most eight full-duplex Mux TLS carriers per session and place
  flows by occupancy instead of a 4-stream shard density.
- Raise Portal claim admission to 4,096 per session and 65,536 globally.

### Added

- Add the Morph socket transform (`carrier/morph`) with HKDF-SHA256 keys and
  ChaCha20-XOR wrappers for TCP and UDP. Enable it with `TCPOptions.MorphSharedKey`
  and `server.ConfigOptions.MorphSharedKey`.
- Add a standalone `nowhere` Portal/Vector CLI (`cmd/nowhere`) that speaks
  `portal://` and `vector://` URLs, including TLS, QUIC, Morph, mix/mux, SOCKS5,
  and native `next` chaining.
- Publish `nowhere` and `nowhere-check` Linux, Windows, and macOS binaries from
  GitHub Actions on `v*.*.*` tags (`make dist`).

### Documentation

- Document the nw2 ALPN, 7-byte Mux frames, packed QUIC UDP headers, 30-bit
  flow IDs, occupancy Mux pool, Morph shared-key option, and release artifacts.
