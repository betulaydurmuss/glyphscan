# Architecture

glyphscan is one binary in plain Go with no dependencies. A packet goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[packet.Decode<br/>link, IP, TCP]
    DE --> SC[scan.Scanner<br/>connections, reassembly]
    SC --> HP[hello.Parse<br/>records, handshake messages]
    HP --> FP[fingerprint<br/>JA3, JA4, JA3S, JA4S]
    HP --> X5[crypto/x509<br/>certificates]
    FP --> SC
    X5 --> SC
    PO[policy.Policy] --> SC
    SC --> V[views<br/>sessions, fingerprints, clients,<br/>servers, activity, findings]
    V --> RE[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream; writes pcap for the demo. |
| `internal/packet` | Decodes Ethernet (with VLAN tags), Linux cooked v1 and v2, BSD loopback and raw IP down to TCP; builds segments with correct checksums for tests and the demo. |
| `internal/hello` | Reads TLS records and the handshake messages in them: ClientHello with every extension glyphscan names, ServerHello and HelloRetryRequest, Certificate, ServerHelloDone and alerts. Writes them for tests and the demo. |
| `internal/fingerprint` | JA3, JA4, JA3S and JA4S, and the table of cipher suites with the weak ones marked. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/scan` | The engine: follows connections, puts handshakes back together, builds sessions and raises findings. |
| `internal/capture` | Ties a source of frames to a scanner; safe for the server to read while frames arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | Ten minutes of an office's TLS with every problem glyphscan knows. |

## From frames to streams

A frame is decoded down to TCP. Anything that is not TCP, a fragment, cut
short or of an unknown link type is counted by reason and skipped. An IPv4
header whose total length is zero (as segmentation offload writes it) is
trusted to the end of the frame; Ethernet padding is cut off by the IP
length.

A connection is keyed by its two address and port pairs in a fixed order,
so both directions land in the same place. A SYN on a pair that already
carried data starts a new connection. The SYN tells which side is the
client and where its sequence numbers start, and the SYN-ACK does the same
for the server; without them (a capture that began mid-connection) the
first data on a direction sets its start, and the side that sends a
ClientHello is the client.

Each direction keeps the start of its byte stream. A segment that lands
right after what is held is appended, one that overlaps is trimmed, a
retransmission adds nothing, and one that arrives early waits, at most 32
segments, until the gap before it is filled. Sequence numbers are compared
with wrapping arithmetic. Only the first 64 KiB of a direction are kept:
the handshake is over long before that.

Whenever a direction grows, its bytes are parsed again from the start. The
first record decides: a content type other than handshake, alert or change
cipher spec, or a version outside SSL 3.0 to TLS 1.3, means the connection
is not TLS, and glyphscan forgets it and ignores the rest. That is how TLS
is found on any port. A direction is done, and its buffer dropped, at the
first thing that cannot be read any more or ends the handshake: a change
cipher spec before TLS 1.3, application data, a fatal alert, a
ServerHelloDone, or a TLS 1.3 ServerHello, after which everything is
encrypted.

## The handshake

Records are reassembled into handshake messages, which may span records or
share one. A record is at most 16 KiB plus 2 KiB of expansion, a
handshake message at most 64 KiB; anything that does not add up is
`ErrMalformed`, counted against the host that sent it and raised as
`malformed`. It never stops the capture.

From the ClientHello glyphscan keeps the legacy version, the cipher
suites, compression methods and extensions in order, and reads the
extensions that matter for fingerprints and checks: server name, ALPN,
supported versions, supported groups, point formats, signature algorithms
and key shares. TLS 1.3 change cipher spec records from middlebox
compatibility mode are skipped. A HelloRetryRequest (a ServerHello with
the special random) is followed by a second ClientHello; the session keeps
the first hello for its fingerprint and the final ServerHello for what was
agreed.

Certificates are parsed with `crypto/x509`, which never verifies against
system roots here: glyphscan reports what was shown, it does not decide
trust. A certificate is self-signed when its own key checks its signature.

A session's state is `established` when the server answered with a hello,
`refused by server` or `refused by client` after a fatal alert from that
side, `reset` after an RST, and `no answer` otherwise.

## Fingerprints

**JA3** is the MD5 of five decimal fields joined by commas: the legacy
version, then the cipher suites, extensions, groups and point formats,
each list joined by dashes in the order sent, with GREASE values left out.

**JA4** has three parts joined by underscores:

- `a`: the transport (`t` for TCP), the best version offered (from
  supported_versions when present, `13`, `12`, `11`, `10` or `s3`), `d` if
  the hello names a server or `i` if not, the number of cipher suites and
  of extensions as two digits each (GREASE left out, at most 99), and the
  first and last character of the first ALPN value (`00` without ALPN);
- `b`: the first 12 hex digits of the SHA-256 of the cipher suites as
  four-digit hex, sorted, joined by commas;
- `c`: the same over the extensions, sorted, leaving out server_name and
  ALPN, then an underscore and the signature algorithms in the order sent.
  An empty list hashes to twelve zeros.

`JA4_r` is the same with the lists in the clear instead of hashed. Sorting
is what makes JA4 stable for browsers that shuffle their extensions.

**JA3S** is the MD5 of the version, the chosen suite and the extensions in
order. **JA4S** is `t`, the negotiated version, the number of extensions,
the ALPN characters, the chosen suite in hex, and the 12-digit SHA-256 of
the extensions in order.

The glyph in the panel is drawn from the hex digits of parts `b` and `c`:
each digit gives four bits, which fill one half of a 5 by 5 grid that is
mirrored onto the other half. It is a picture of the hash, nothing more.

## Checks

Checks look at three things: one fingerprint across the capture, one
server across the capture, and one client across the capture. Each finding
names its subject, the hosts involved, how many times it was seen and when.

- A fingerprint is matched against the policy's `deny` and `client` lists
  by JA4 or JA3. Without `client` lines, `unknown-client` is off.
- `rare-fingerprint` needs five client hosts in the capture before it says
  anything, and then flags a fingerprint sent by exactly one of them.
- A cipher is weak when it is NULL, export grade, anonymous, RC4, single
  DES or 3DES. Offered, it is `weak-ciphers-offered`; chosen by a server,
  `weak-cipher-chosen`. A server that chooses RSA key exchange gets
  `no-forward-secrecy`.
- Versions are compared with the policy's `min-version` (TLS 1.2 by
  default): the best a client offers (`old-client`) and what a server
  agreed to (`old-version-chosen`).
- Certificates are checked at the time of the session: outside their
  validity (`expired-certificate`), within `expiry-warning` of the end
  (`expiring-soon`), self-signed, or not covering the name the client asked
  for, by the rules `crypto/x509` uses for host names (`cert-name-mismatch`).
- `interception` groups sessions by server name and flags a name whose
  leaf certificates come from more than one issuer, with the clients that
  saw the odd one.
- `beaconing` groups a client's sessions by server and fingerprint. Six or
  more whose intervals stay within 10% of their mean are a beat.
- `fingerprint-churn` flags a client that sent five or more different JA4s.
- `odd-port` compares the server port with the policy's `tls-ports`.

Every check, with what it means and what to do, is in
`internal/scan/catalog.go` and printed by `glyphscan checks`.

## Limits

Per capture, at most 65 536 connections are followed, 20 000 sessions
kept and 2 048 findings raised. Beyond that, what arrives is counted as
dropped, so a flood cannot exhaust memory. The handshakes-over-time
strip uses one-second steps and doubles them until a capture fits in 600.

## Policy format

A policy is a text file of statements, one per line; `#` starts a
comment. Fingerprints are JA4 (`t13d1516h2_8daaf6152771_a66db7f775f8`) or
JA3 (32 hex digits); the label is the rest of the line.

```
network 192.0.2.0/24 2001:db8:10::/48
client t13d1516h2_8daaf6152771_a66db7f775f8 office browser
deny t12i070500_86b16ec9ee9c_3883367850d7 loader from the March incident
min-version 1.2
tls-ports 443 993 8443
expiry-warning 30d
```

A fingerprint may appear once, in one list. A bad line stops loading with
the file name and line number.

## The panel

The server serves a JSON API under `/api`, a stream of server-sent events
that says when a capture changed, and the page itself from files embedded
in the binary. The page is plain HTML, CSS and JavaScript modules with no
build step: hash routes for the overview, fingerprints, clients, servers,
sessions, findings, policy, captures and about pages, and SVG drawn with
DOM calls. A strict content security policy allows nothing inline.
