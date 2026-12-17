# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/glyphscan/security/advisories/new)
rather than a public issue.

## What glyphscan touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a raw socket, never connects to a server and never sends a
  packet. It writes nothing except the files `glyphscan demo` and
  `glyphscan learn -o` are asked to create.
- It never decrypts anything and never needs a key. It reads the parts of
  the handshake TLS sends in the clear and stops where encryption starts.
- Capture files are untrusted input, and scanners, fuzzers and malware are
  exactly what they record. Every length is checked before it is used: a
  pcap record larger than 256 KiB, an IP header that claims more than the
  frame holds, a TCP header longer than the segment, a TLS record over
  16 KiB plus 2 KiB, a handshake message over 64 KiB, or an extension or
  list whose length runs past its parent stops that message, never a large
  allocation or a panic. The decoders are covered by tests with cut and
  malformed messages.
- Application data is never kept. Each direction of a connection keeps at
  most the first 64 KiB of its handshake and 32 out-of-order segments, and
  drops them once the handshake is read.
- Certificates are parsed with `crypto/x509` and never verified against
  system roots; glyphscan reports what a server showed and decides nothing
  about trust.
- Fragments are counted and skipped, not reassembled.
- Memory is bounded per capture: at most 65 536 connections, 20 000
  sessions and 2 048 findings. Beyond that, what arrives is counted, not
  stored, so a flood cannot exhaust memory.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded. A line is at most 64 KiB.

## The panel

- A capture shows which hosts connected to which names and when, and the
  software each of them runs. The panel listens on `127.0.0.1:8767`. An
  address outside loopback needs `-listen-any`, and then also a token
  (`-token` or `$GLYPHSCAN_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- Server names, ALPN values, certificate subjects, issuers and names come
  from the network and may hold anything. They are shown as text, never as
  HTML; the pages are served under a strict content security policy:
  scripts and styles come from the binary itself, nothing inline, no
  third-party hosts.
