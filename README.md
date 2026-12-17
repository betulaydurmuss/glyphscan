<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="glyphscan" src="docs/assets/wordmark-light.svg" width="500">
</picture>

Fingerprints TLS clients and servers in packet captures. glyphscan reads the handshake at the start of every TLS connection, names the software on both ends with JA3, JA4, JA3S and JA4S, reads the server's certificate, and flags denied or unknown software, old protocols, broken ciphers, bad certificates, interception and connections on a timer.

[![ci](https://github.com/betulaydurmuss/glyphscan/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/glyphscan/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/glyphscan/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/glyphscan/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-2b3bd0)
[![MIT](https://img.shields.io/badge/license-MIT-57534e)](LICENSE)

## What it does

Encrypted traffic still introduces itself. Before any key is agreed, a
TLS client sends a ClientHello in the clear: the versions, cipher suites,
extensions, groups and signature algorithms it supports, in the order its
library puts them. That list is particular to the library and how the
program set it up, so it works as a fingerprint of the software, whatever
it says about itself. The server's answer is a fingerprint of the server,
and before TLS 1.3 its certificate travels in the clear as well.

glyphscan reads a pcap or pcapng capture, decodes Ethernet, Linux cooked,
loopback and raw IP frames down to TCP, puts each direction of a
connection back in order, and parses the handshake records. From them it
builds:

- **sessions**: each TLS handshake with both hellos, what was offered and
  what was agreed, the server name, ALPN, the alert or reset that ended a
  failed one, bytes each way and the certificate chain;
- **fingerprints**: each distinct ClientHello by its JA4, the JA3 values
  behind it, the software it most likely is, the hosts that sent it and
  where they went;
- **clients** and **servers**: each host that opened TLS with the software
  it ran and the beat of its connections, and each server with the
  versions, ciphers, JA4S values and certificates it showed.

JA3 hashes the hello's lists in the order they were sent. Browsers now
shuffle their extensions on every connection, so one browser makes a new
JA3 each time; JA4 sorts before hashing and keeps a readable prefix, so one
piece of software keeps one JA4. glyphscan computes both, and GREASE
values (RFC 8701) are left out of both.

It checks them against a **policy** that names the networks of the
clients, the software allowed there, software to deny outright, the
oldest version servers may agree to, the ports TLS belongs on and how
early to warn about certificates, and raises **findings**: 23 checks, from
a certificate about to expire to a bank's name answered by an inspection
proxy.

glyphscan only reads files. It never sends a packet and never decrypts
anything. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo office] --> C
    R --> C[capture]
    C --> K[packet<br/>Ethernet, SLL, IPv4, IPv6, TCP]
    K --> S[scan<br/>reassembly, sessions]
    S --> H[hello<br/>records, hellos, certificates, alerts]
    H --> G[fingerprint<br/>JA3, JA4, JA3S, JA4S]
    G --> S
    P[policy] --> S
    S --> O[report<br/>table, json, markdown]
    S --> W[panel<br/>API + SSE]
```

How the streams are put back together, how each fingerprint is computed,
how each check decides, the limits and the policy format are described
in [docs/architecture.md](docs/architecture.md).

## Screenshots

The overview: the verdict, then who ran what. Each column is one
fingerprint, drawn as a glyph from its JA4 hash so the same software
always looks the same; each row is a host, and a dot is a host that sent
that fingerprint, larger for more sessions and coloured by the worst
finding about the software. Below: the versions servers agreed to, what to
look at first, and handshakes over time.

![Overview](docs/screenshots/overview.png)

One fingerprint: the three parts of its JA4 spelled out, the hosts that
sent it, where it went and the whole ClientHello, weak offers in red.

![Fingerprint](docs/screenshots/fingerprint.png)

One client: the software it ran, then one line per destination with a
tick per handshake. Evenly spaced ticks to one place are a program on a
timer.

![Client](docs/screenshots/client.png)

| | |
|---|---|
| ![Fingerprints](docs/screenshots/fingerprints.png) | ![Session](docs/screenshots/session.png) |
| ![Servers](docs/screenshots/servers.png) | ![Findings](docs/screenshots/findings.png) |
| ![Policy](docs/screenshots/policy.png) | ![Overview, dark](docs/screenshots/overview-dark.png) |

## Install

```sh
go install github.com/betulaydurmuss/glyphscan/cmd/glyphscan@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/glyphscan/releases).

## Capturing

Only the first few packets of each connection matter, so a short snap
length keeps captures small. Capture the start of connections: a session
whose handshake happened before the capture began is not seen.

```sh
tcpdump -i eth0 -s 2048 -w tls.pcap 'tcp port 443 or tcp port 993 or tcp port 8443'
```

To find TLS on ports nobody expected, capture all TCP instead; glyphscan
recognises TLS by its first record, on any port.

## Usage

```sh
# Audit a capture against the policy of the site
glyphscan audit -policy site.policy tls.pcap

# Only the serious findings, as Markdown for a ticket
glyphscan audit -policy site.policy -level bad -format markdown tls.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
glyphscan audit -policy site.policy -fail-on bad tls.pcap

# The software in the capture, and one fingerprint in full
glyphscan fingerprints tls.pcap
glyphscan fingerprint -ja4 t13d1516h2_8daaf6152771_a66db7f775f8 tls.pcap

# Clients, servers and sessions, and one of each
glyphscan clients tls.pcap
glyphscan client -addr 192.0.2.27 tls.pcap
glyphscan servers -format json tls.pcap
glyphscan server -addr 192.0.2.40:443 tls.pcap
glyphscan sessions tls.pcap
glyphscan session -id s1 tls.pcap

# Draft a policy from a capture of a healthy network, check it
glyphscan learn -o site.policy tls.pcap
glyphscan policy -check site.policy

# Every finding glyphscan can raise
glyphscan checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
glyphscan serve -policy site.policy tls.pcap other.pcapng
glyphscan serve -follow -policy site.policy /tmp/tls.pcap
glyphscan serve -demo                     # http://127.0.0.1:8767/

# Write the demo capture and its policy to look at in other tools
glyphscan demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ glyphscan audit -policy demo.policy -limit 6 demo.pcap
demo.pcap  ethernet  8708 frames over 9m57s, policy demo.policy: denied software, broken TLS or interception
312 sessions (306 established, 6 failed) from 16 clients to 12 servers; 14 fingerprints, 10 server names
agreed: TLS 1.0 4, TLS 1.2 180, TLS 1.3 122; 2 unreadable
network 192.0.2.0/24
findings: 6 bad, 43 warn, 7 info

LEVEL  FINDING              SUBJECT                                                              SEEN  LAST      DETAIL
bad    denied-fingerprint   loader from the March incident t12i070500_86b16ec9ee9c_3883367850d7  13    09:09:20  denied as "loader from the March incident"; sent by 192.0.2.27 in 13 sessions
bad    weak-cipher-chosen   192.0.2.40:443                                                       3     09:07:40  chose TLS_RSA_WITH_3DES_EDE_CBC_SHA (3DES, open to Sweet32) in 3 sessions
bad    old-version-chosen   192.0.2.40:443                                                       3     09:07:40  agreed to TLS 1.0 in 3 sessions
bad    old-version-chosen   203.0.113.40:443                                                     1     09:05:01  agreed to TLS 1.0 in 1 session
bad    expired-certificate  192.0.2.40:443                                                       3     09:07:40  presented a certificate for printer.example.org that expired 40 days before, on 2026-10-15, in 3 sessions
bad    interception         bank.example.com                                                     4     09:08:35  answered with certificates from Example Trust CA, Example Inspection CA; 4 sessions from 192.0.2.31
```

```
$ glyphscan fingerprints -policy demo.policy demo.pcap
JA4                                   SOFTWARE                                 VERSION  HOSTS  SESSIONS  JA3 VALUES  NAMES                                    WORST
t12i070500_86b16ec9ee9c_3883367850d7  loader from the March incident (denied)  TLS 1.2  1      13        1           -                                        bad
t13d1310h1_3227a3a3f36e_90b9bfc73d6f  TLS 1.3 library                          TLS 1.3  1      5         1           203.0.113.77, api.example.com            warn
...
t13d1716h2_5b57614c22b0_eeeea6562960  second browser (policy)                  TLS 1.3  3      44        1           cdn.example.com, portal.example.org +2   info
t13d1516h2_8daaf6152771_a66db7f775f8  office browser (policy)                  TLS 1.3  11     184       184         portal.example.org, bank.example.com +3  -
t12d1408h1_c866b44c5a26_3e9ff5e06945  update agent (policy)                    TLS 1.2  14     28        1           updates.example.com                      -
t13d101000_61a7ad8aa9b6_e38bcb93a311  mail client (policy)                     TLS 1.3  5      27        1           mail.example.net                         -
```

The office browser made 184 sessions with 184 different JA3 values and
one JA4.

### Policy

```
# The office.
network 192.0.2.0/24

# The software the office installs.
client t13d1516h2_8daaf6152771_a66db7f775f8 office browser
client t13d1716h2_5b57614c22b0_eeeea6562960 second browser
client t13d101000_61a7ad8aa9b6_e38bcb93a311 mail client
client t12d1408h1_c866b44c5a26_3e9ff5e06945 update agent

# Seen in the March incident on another site.
deny t12i070500_86b16ec9ee9c_3883367850d7 loader from the March incident

# Nothing older than TLS 1.2, and TLS only where it belongs.
min-version 1.2
tls-ports 443 993 8443
expiry-warning 30d
```

| Statement | Meaning | Default |
|---|---|---|
| `network PREFIX...` | the networks of the clients; anything else is outside. Without it, the /24 and /64 of the clients are used | taken from the capture |
| `client FINGERPRINT LABEL` | software allowed on the network, by JA4 or JA3, with a name for it; any other is `unknown-client` | none (the check is off) |
| `deny FINGERPRINT LABEL` | software that must not run, by JA4 or JA3; it is `denied-fingerprint` | none |
| `min-version 1.0\|1.1\|1.2\|1.3` | the oldest version a server may agree to and a client may offer as its best | 1.2 |
| `tls-ports PORT...` | the ports TLS belongs on; TLS anywhere else is `odd-port` | 443, 465, 563, 636, 853, 989, 990, 992 to 995, 3269, 5061, 6697, 8443 |
| `expiry-warning Nd\|DURATION` | how early a certificate about to expire is `expiring-soon` | 30d |

`glyphscan learn` writes a draft from a capture: the networks of the
clients, every fingerprint more than one host sent without a finding
against it, labelled with a guess at the software, the lowest version
agreed when it is 1.2 or newer, and the ports TLS ran on. Left out, and
listed on standard error: fingerprints with a finding, a version older
than 1.2, and a port only one client used. Rename each client and check
it before relying on the draft.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `denied-fingerprint` | a client sends a JA4 or JA3 the policy denies |
| bad | `weak-cipher-chosen` | a server picks a NULL, export, anonymous, RC4, DES or 3DES suite |
| bad | `old-version-chosen` | a server agrees to a version older than the policy allows |
| bad | `expired-certificate` | a certificate is expired or not yet valid at the time of the session |
| bad | `interception` | one server name is answered with certificates from different issuers |
| warn | `unknown-client` | a fingerprint is not among the policy's clients |
| warn | `rare-fingerprint` | a fingerprint is seen on one host only, among five or more |
| warn | `weak-ciphers-offered`, `old-client` | a client offers broken suites, or nothing current |
| warn | `no-sni`, `sni-ip-literal` | a hello names no server, or names an IP address |
| warn | `beaconing` | six or more connections from one client to one server, same fingerprint, intervals within 10% |
| warn | `self-signed`, `cert-name-mismatch`, `expiring-soon` | a certificate nothing vouches for, that does not cover the name asked for, or that expires within the warning |
| warn | `odd-port` | TLS on a port outside the policy's TLS ports |
| warn | `no-forward-secrecy` | a server chooses RSA key exchange |
| warn | `fingerprint-churn` | one host sends five or more different JA4 fingerprints |
| info | `ech-in-use`, `heartbeat-offered`, `tls-fallback` | Encrypted ClientHello, the heartbeat extension, or a fallback retry |
| info | `handshake-failed` | a fatal alert, a reset or no answer before the ServerHello |
| info | `malformed` | records or handshake messages that cannot be read |

`glyphscan checks` lists them with what each means and what to do.

### Software names

Without a policy label, a fingerprint is named by what its hello looks
like: a browser (GREASE and HTTP/2), a TLS 1.3 client with HTTP/2, a
TLS 1.3 or TLS 1.2 library, or a legacy client (nothing newer than TLS
1.1). It is a guess to start from; the policy's labels replace it.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet with VLAN tags,
Linux cooked (v1 and v2), BSD loopback and raw IPv4 and IPv6. IPv6
extension headers are walked; fragments are counted and skipped.

### Container

```sh
docker build -t glyphscan .
docker run --rm -p 127.0.0.1:8767:8767 -e GLYPHSCAN_TOKEN=change-me glyphscan
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

glyphscan sees what the capture saw, and only the start of each
connection: sessions resumed or begun before the capture, QUIC (TLS over
UDP) and STARTTLS upgrades inside other protocols are not read. TLS 1.3
encrypts the certificate, so certificate checks apply to TLS 1.2 and
older. With ECH, only the outer hello is fingerprinted. A fingerprint
names a TLS library and its settings, not a program: two programs built
on the same library can share one, and the software names glyphscan
guesses are only guesses. Without a policy, every client is accepted and
the networks are guessed from the clients.

## Security note

glyphscan reads untrusted files: every length is checked before use, a
direction keeps at most 64 KiB of handshake and 32 segments waiting for a
gap, and connections, sessions and findings are all bounded, so a flood or
a fuzzer cannot exhaust memory. Server names, certificate fields and ALPN
values come from the network and are always shown as text. Application
data is never kept. The panel listens on loopback by default; any other
address needs `-listen-any` and a token. Uploads are size-limited and can
be turned off with `-max-upload 0`. The demo uses only documentation
addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), example.com
names and certificates made for it on the fly. See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
