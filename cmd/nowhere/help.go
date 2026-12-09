package main

const helpText = `Usage:
  nowhere
  nowhere <nw3-url>
  nowhere <nw2-url>
  nowhere generate-key
  nowhere fingerprint <nowhere-url>
  nowhere probe <vector-url> <target>
  nowhere -h | --help
  nowhere -v | --version

A URL without up, down, mux, next, or socks starts Nowhere 3 (ALPN nw3 only).
A URL that uses any of those options starts Nowhere 2 (ALPN nw2 only).
The udp option is Nowhere 3-only and cannot be combined with Nowhere 2 options.
The two versions do not handshake with each other. One process runs one version.

Commands:
  <portal-url>     Run the Portal relay.
  <vector-url>     Run the Vector SOCKS5 client.
  <egress-url>     Run a Nowhere 3 Egress exit (TLS or QUIC).
  generate-key     Print 16 random bytes as 32 lowercase hex characters.
  fingerprint      Print the leaf certificate SHA-256 over TCP.
  probe            End-to-end TCP flow setup; sends no application payload.
  -h, --help       Print this help message.
  -v, --version    Print version and target platform.

Nowhere 3 (default), shared key exactly 32 lowercase hex, morph defaults on:
  portal://<key>@<host>:<port>[?out=direct|egress|<socks>]
  portal://<key>@<host>/<carrier>:<port>[/<carrier>:<port>]
  vector://<key>@<host>:<port>?in=<socks-listen>
  vector://<key>@<host>/udp:<port>?in=<socks-listen>
  egress://<key>@<host>:<port>                 QUIC
  egress://<key>@<host>/tcp:<port>            TLS
  nowhere://<key>@<host>:<port>[?morph=0|1&net=tcp|udp&grade=full|core&cipher=chacha|aes]   fingerprint

Nowhere 2, selected only by up/down/mux/next/socks. Morph defaults off:
  portal://<key>@<host>:<port>?socks=<proxy>
  portal://<key>@<host>:<port>?next=<key>@<upstream>
  vector://<key>@<host>:<port>?up=tcp&down=tcp&socks=<listen>

Examples:
  nowhere generate-key
  nowhere 'portal://<generated-key>@*:2000'
  nowhere 'vector://<generated-key>@127.0.0.1:2000?in=127.0.0.1:1080&morph=0'
  nowhere 'portal://<generated-key>@*:2000/udp:2001?out=egress'
  nowhere 'egress://<generated-key>@127.0.0.1:2001?pin=<sha256>'
  nowhere 'vector://<generated-key>@127.0.0.1:2000?socks=:1080'

Nowhere 3 options:
  in=<socks>          Vector SOCKS5 listener. Required except for probe.
  out=direct|egress|<socks>
                      Portal exit. Default: direct. egress accepts TLS and QUIC.
  morph=0|1           Morph switch. Default: 1. Peers must agree. Not negotiated.
  grade=full|core     Morph masking grade. Default: core. Enabled peers must agree.
  cipher=chacha|aes   Morph algorithm. Default: aes. Enabled peers must agree.
  udp=socket|target   UDP request shape. Default: socket. Peers must agree.
                      socket carries Address||Payload for multiple destinations;
                      target keeps one bare-payload association per destination.
  rate, etar          Upload and download caps in Mbps. Default: 0 (unlimited).
  sni, pin            Vector and Egress certificate checks.
  tls, crt, key       Portal certificate. tls=1 is generated. tls=2 needs files.
  dial, dial4, dial6  Outbound source bind. Conflicts with out=egress.

Fingerprint share links default to morph=1, grade=core, cipher=aes, and net=tcp.
morph, net, grade, and cipher are optional. net=udp still reads the leaf
certificate over TCP/TLS; udp= is ignored.

Nowhere 2 options (unchanged): morph default 0, up/down/mux, socks, next,
Portal keys of 32-64 lowercase hex, and free-form Vector keys.

Environment:
  NOW_MORPH_TCP_PRELUDE          nw3 TCP Morph prelude: fade (default), full8, or low7.
                                 A 3.6.1 Portal requires an authenticated prelude.
                                 A tag mismatch is rejected. Peers do not negotiate
                                 the policy. nw2 stays full8 (default) or low7 and
                                 rejects fade.
  NOW_MORPH_UDP_PRELUDE          nw3 Morph QUIC client prelude: fade (default),
                                 full8, or low7. One 12-byte datagram per socket.
  NOW_HANDSHAKE_TIMEOUT          Unset derives 3–30s from the Shared Key.
                                 An explicit duration overrides it.

The TUI and status observer are not included in this Go binary.
`
