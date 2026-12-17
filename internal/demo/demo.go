// Package demo writes a made-up capture for trying glyphscan without one
// of one's own: ten minutes of an office's TLS, seen on the uplink and on
// the server VLAN. Two browsers, a mail client and an update agent make
// up the ordinary traffic. Along the way: a desktop calls home to a
// server without a name every 45 seconds with software the policy
// denies; an old scanner appliance speaks TLS 1.0 and RC4 to a printer
// with an expired self-signed certificate; one laptop's bank sessions are
// answered by an inspection CA nobody installed; a developer's tool talks
// to an address on an odd port; a host probes the intranet server with
// one handshake after another; the wiki's certificate names another
// host, the mail server's is about to expire, and an old intranet server
// still chooses RSA key exchange. The policy is what the office means to
// allow. Every address is from the documentation ranges (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24) and every name from the reserved
// example domains.
package demo

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/fingerprint"
	"github.com/betulaydurmuss/glyphscan/internal/hello"
	"github.com/betulaydurmuss/glyphscan/internal/packet"
	"github.com/betulaydurmuss/glyphscan/internal/pcap"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 600 * time.Second

// Frame is one Ethernet frame of the demo capture.
type Frame struct {
	At   time.Duration
	Data []byte
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func host(n int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}) } //nolint:gosec // host numbers are small

// office is the network of the demo office.
var office = netip.MustParsePrefix("192.0.2.0/24")

// The servers.
var (
	cdn       = ap("203.0.113.10:443")
	portal    = ap("203.0.113.11:443")
	bank      = ap("203.0.113.20:443")
	updates   = ap("203.0.113.30:443")
	slow      = ap("203.0.113.40:443")
	api       = ap("203.0.113.77:4444")
	mail      = ap("198.51.100.25:993")
	wiki      = ap("198.51.100.30:443")
	callHome  = ap("198.51.100.66:443")
	intranet  = ap("192.0.2.10:443")
	oldIntra  = ap("192.0.2.12:443")
	printer   = ap("192.0.2.40:443")
	appliance = host(45)
	loaderPC  = host(27)
	devPC     = host(29)
	guestPC   = host(31)
	prober    = host(66)
	broken    = host(35)
)

// grease returns one of the sixteen GREASE values.
func (g *gen) grease() uint16 { return 0x0a0a + 0x1010*uint16(g.rng.IntN(16)) } //nolint:gosec // at most 15

// browserA is a browser with GREASE that shuffles its extensions, so
// every connection has a new JA3 and the same JA4.
func (g *gen) browserA(name string) *hello.ClientHello {
	mid := []uint16{hello.ExtServerName, hello.ExtExtendedMaster, hello.ExtRenegotiationInfo, hello.ExtSupportedGroups, hello.ExtPointFormats,
		hello.ExtSessionTicket, hello.ExtALPN, hello.ExtStatusRequest, hello.ExtSignatureAlgorithms, hello.ExtSCT, hello.ExtKeyShare,
		hello.ExtPSKModes, hello.ExtSupportedVersions, 0x001b, 0x44cd}
	g.rng.Shuffle(len(mid), func(i, j int) { mid[i], mid[j] = mid[j], mid[i] })
	gr := g.grease()
	ext := append(append([]uint16{g.grease()}, mid...), g.grease(), hello.ExtPadding)
	return &hello.ClientHello{
		Version: hello.VersionTLS12, SessionID: 32,
		Ciphers:      []uint16{g.grease(), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions:   ext,
		ServerName:   name,
		ALPN:         []string{"h2", "http/1.1"},
		Versions:     []uint16{g.grease(), hello.VersionTLS13, hello.VersionTLS12},
		Groups:       []uint16{gr, 0x11ec, 0x001d, 0x0017, 0x0018},
		PointFormats: []uint8{0},
		SigAlgs:      []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		KeyShares:    []uint16{gr, 0x11ec, 0x001d},
	}
}

// browserB keeps its order, sends no GREASE and uses Encrypted Client
// Hello.
func browserB(name string) *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12, SessionID: 32,
		Ciphers: []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{hello.ExtServerName, hello.ExtExtendedMaster, hello.ExtRenegotiationInfo, hello.ExtSupportedGroups, hello.ExtPointFormats,
			hello.ExtSessionTicket, hello.ExtALPN, hello.ExtStatusRequest, 0x0022, hello.ExtKeyShare, hello.ExtSupportedVersions,
			hello.ExtSignatureAlgorithms, hello.ExtPSKModes, 0x001c, 0x001b, hello.ExtECH},
		ServerName:   name,
		ALPN:         []string{"h2", "http/1.1"},
		Versions:     []uint16{hello.VersionTLS13, hello.VersionTLS12},
		Groups:       []uint16{0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101},
		PointFormats: []uint8{0},
		SigAlgs:      []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201},
		KeyShares:    []uint16{0x11ec, 0x001d, 0x0017},
	}
}

// mailClient is a TLS 1.3 library without ALPN.
func mailClient(name string) *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12, SessionID: 32,
		Ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0x00ff},
		Extensions: []uint16{hello.ExtServerName, hello.ExtPointFormats, hello.ExtSupportedGroups, hello.ExtSessionTicket, 0x0016,
			hello.ExtExtendedMaster, hello.ExtSignatureAlgorithms, hello.ExtSupportedVersions, hello.ExtPSKModes, hello.ExtKeyShare},
		ServerName: name, Versions: []uint16{hello.VersionTLS13, hello.VersionTLS12},
		Groups: []uint16{0x001d, 0x0017, 0x001e, 0x0019, 0x0018}, PointFormats: []uint8{0, 1, 2},
		SigAlgs: []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}, KeyShares: []uint16{0x001d},
	}
}

// updater is a TLS 1.2 library asking for HTTP/1.1.
func updater(name string) *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12,
		Ciphers: []uint16{0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0xc013, 0xc009, 0xc014, 0xc00a, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{hello.ExtServerName, hello.ExtStatusRequest, hello.ExtSupportedGroups, hello.ExtPointFormats,
			hello.ExtSignatureAlgorithms, hello.ExtRenegotiationInfo, hello.ExtSCT, hello.ExtALPN},
		ServerName: name, ALPN: []string{"http/1.1"}, Groups: []uint16{0x001d, 0x0017, 0x0018}, PointFormats: []uint8{0},
		SigAlgs: []uint16{0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0503, 0x0601, 0x0603},
	}
}

// loader is the software the policy denies: no name, no ALPN, a short
// list with 3DES at the end.
func loader() *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12, Ciphers: []uint16{0xc02f, 0xc030, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a},
		Extensions: []uint16{hello.ExtSupportedGroups, hello.ExtPointFormats, hello.ExtSignatureAlgorithms, hello.ExtExtendedMaster, hello.ExtRenegotiationInfo},
		Groups:     []uint16{0x001d, 0x0017}, PointFormats: []uint8{0}, SigAlgs: []uint16{0x0401, 0x0501, 0x0201},
	}
}

// devTool is a scripting runtime's TLS 1.3 client.
func devTool(name string) *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12, SessionID: 32,
		Ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0x009f, 0x009e, 0xccaa, 0x00ff},
		Extensions: []uint16{hello.ExtServerName, hello.ExtPointFormats, hello.ExtSupportedGroups, hello.ExtALPN, 0x0016, hello.ExtExtendedMaster,
			hello.ExtSignatureAlgorithms, hello.ExtSupportedVersions, hello.ExtPSKModes, hello.ExtKeyShare},
		ServerName: name, ALPN: []string{"http/1.1"}, Versions: []uint16{hello.VersionTLS13, hello.VersionTLS12},
		Groups: []uint16{0x001d, 0x0017, 0x001e, 0x0019, 0x0018}, PointFormats: []uint8{0, 1, 2},
		SigAlgs: []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}, KeyShares: []uint16{0x001d},
	}
}

// legacy is the scanner appliance: TLS 1.0, RC4 and 3DES, heartbeat.
func legacy(fallback bool) *hello.ClientHello {
	c := &hello.ClientHello{
		Version: hello.VersionTLS10, Ciphers: []uint16{0x0005, 0x0004, 0x002f, 0x0035, 0x000a, 0x0009, 0x0003},
		Extensions: []uint16{hello.ExtPointFormats, hello.ExtSupportedGroups, hello.ExtSessionTicket, hello.ExtHeartbeat},
		Groups:     []uint16{0x0017, 0x0018}, PointFormats: []uint8{0},
	}
	if fallback {
		c.Ciphers = append(c.Ciphers, 0x5600)
	}
	return c
}

// probes are the handshakes the prober tries one after another.
func probes() []*hello.ClientHello {
	base := func(v uint16, ciphers ...uint16) *hello.ClientHello {
		return &hello.ClientHello{Version: v, Ciphers: ciphers, Extensions: []uint16{hello.ExtServerName}, ServerName: "intranet.example.org"}
	}
	t13 := base(hello.VersionTLS12, 0x1301, 0x1302, 0x1303)
	t13.Extensions = append(t13.Extensions, hello.ExtSupportedVersions, hello.ExtSupportedGroups, hello.ExtKeyShare, hello.ExtSignatureAlgorithms)
	t13.Versions, t13.Groups, t13.KeyShares, t13.SigAlgs = []uint16{hello.VersionTLS13}, []uint16{0x001d}, []uint16{0x001d}, []uint16{0x0804}
	return []*hello.ClientHello{
		base(hello.VersionSSL30, 0x000a, 0x0005, 0x0004),
		base(hello.VersionTLS10, 0x0003, 0x0006, 0x0008, 0x0014, 0x0011),
		base(hello.VersionTLS11, 0x002f, 0x0035, 0x000a),
		base(hello.VersionTLS12, 0x0001, 0x0002, 0x0000),
		base(hello.VersionTLS12, 0x0018, 0x001b, 0x0034, 0x003a),
		t13,
	}
}

// Fingerprints of the software the policy names.
func ja4(c *hello.ClientHello) string { return fingerprint.Of(c).JA4 }

// Policy is what the demo office means to allow.
var Policy = fmt.Sprintf(`# The office.
network 192.0.2.0/24

# The software the office installs.
client %s office browser
client %s second browser
client %s mail client
client %s update agent

# Seen in the March incident on another site.
deny %s loader from the March incident

# Nothing older than TLS 1.2, and TLS only where it belongs.
min-version 1.2
tls-ports 443 993 8443
expiry-warning 30d
`, ja4((&gen{rng: rand.New(rand.NewPCG(1, 1))}).browserA("x")), ja4(browserB("x")), ja4(mailClient("x")), ja4(updater("x")), ja4(loader())) //nolint:gosec // a fixed demo

// Certificates.
type issuer struct {
	name string
	key  ed25519.PrivateKey
}

func key(seed string) ed25519.PrivateKey {
	b := make([]byte, 32)
	copy(b, seed)
	return ed25519.NewKeyFromSeed(b)
}

var (
	trustCA      = issuer{"Example Trust CA", key("trust")}
	inspectionCA = issuer{"Example Inspection CA", key("inspection")}
)

// certificate makes a certificate for names, valid from and to the given
// days after Start, signed by iss or, when it is nil, by its own key.
func certificate(cn string, names []string, from, to int, iss *issuer) []byte {
	k := key(cn)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes([]byte(cn)), Subject: pkix.Name{CommonName: cn, Organization: []string{"Example"}},
		DNSNames: names, NotBefore: Start.AddDate(0, 0, from), NotAfter: Start.AddDate(0, 0, to),
	}
	parent, signer := tmpl, k
	if iss != nil {
		parent, signer = &x509.Certificate{Subject: pkix.Name{CommonName: iss.name}}, iss.key
	}
	der, err := x509.CreateCertificate(nil, tmpl, parent, k.Public(), signer)
	if err != nil {
		panic(err)
	}
	return der
}

var certs = sync.OnceValue(func() map[string][]byte {
	return map[string][]byte{
		"portal":    certificate("portal.example.org", []string{"portal.example.org"}, -90, 275, &trustCA),
		"bank":      certificate("bank.example.com", []string{"bank.example.com", "www.bank.example.com"}, -30, 335, &trustCA),
		"bank-mitm": certificate("bank.example.com", []string{"bank.example.com"}, -1, 89, &inspectionCA),
		"updates":   certificate("updates.example.com", []string{"updates.example.com"}, -200, 165, &trustCA),
		"slow":      certificate("slow.example.net", []string{"slow.example.net"}, -10, 355, &trustCA),
		"mail":      certificate("mail.example.net", []string{"mail.example.net", "imap.example.net"}, -353, 12, &trustCA),
		"wiki":      certificate("old-wiki.example.org", []string{"old-wiki.example.org"}, -100, 265, &trustCA),
		"callhome":  certificate("update-service", []string{"update-service"}, -5, 360, nil),
		"oldintra":  certificate("intranet-old.example.org", []string{"intranet-old.example.org"}, -400, 330, &trustCA),
		"printer":   certificate("printer.example.org", []string{"printer.example.org"}, -1500, -40, nil),
	}
})

type gen struct {
	rng    *rand.Rand
	frames []Frame
	ports  map[netip.Addr]uint16
}

func sec(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

func (g *gen) send(at float64, s packet.Segment) {
	if at < 0 || sec(at) >= Length {
		return
	}
	g.frames = append(g.frames, Frame{At: sec(at), Data: packet.Ethernet(s)})
}

// answer is what a server says to a ClientHello.
type answer struct {
	// version and cipher of the ServerHello; version 0 means no answer.
	version, cipher uint16
	cert            string
	alpn            string
	alert           uint8
	reset           bool
}

func serverFlight(a answer) []byte {
	switch {
	case a.alert != 0:
		return hello.AlertRecord(hello.VersionTLS12, hello.Alert{Level: 2, Description: a.alert})
	case a.version == 0:
		return nil
	case a.version == hello.VersionTLS13:
		sh := &hello.ServerHello{Version: hello.VersionTLS12, Cipher: a.cipher, Extensions: []uint16{hello.ExtKeyShare, hello.ExtSupportedVersions}, Selected: hello.VersionTLS13}
		b := hello.Records(hello.TypeHandshake, hello.VersionTLS12, sh.Marshal())
		b = append(b, hello.Records(hello.TypeChangeCipherSpec, hello.VersionTLS12, []byte{1})...)
		return append(b, hello.Records(hello.TypeApplicationData, hello.VersionTLS12, make([]byte, 2400))...)
	}
	sh := &hello.ServerHello{Version: a.version, Cipher: a.cipher, Extensions: []uint16{hello.ExtRenegotiationInfo, hello.ExtPointFormats, hello.ExtExtendedMaster}}
	if a.alpn != "" {
		sh.Extensions = append(sh.Extensions, hello.ExtALPN)
		sh.ALPN = a.alpn
	}
	m := sh.Marshal()
	if a.cert != "" {
		m = append(m, hello.CertificateMessage(certs()[a.cert])...)
	}
	return hello.Records(hello.TypeHandshake, a.version, append(m, hello.ServerHelloDone()...))
}

// conn plays one TCP connection from client to server starting at at:
// the handshake, the ClientHello, the server's answer, some encrypted
// data both ways and the close.
func (g *gen) conn(at float64, client netip.Addr, server netip.AddrPort, c *hello.ClientHello, a answer, data int) {
	if g.ports[client] == 0 {
		g.ports[client] = 49152 + uint16(g.rng.IntN(4000)) //nolint:gosec // small
	}
	g.ports[client]++
	cl := netip.AddrPortFrom(client, g.ports[client])
	ttl := uint8(64)
	if client.As4()[3]%2 == 1 {
		ttl = 128
	}
	rtt := 0.004 + g.rng.Float64()*0.02
	if !office.Contains(server.Addr()) {
		rtt += 0.02
	}
	cs, ss := g.rng.Uint32(), g.rng.Uint32()
	g.send(at, packet.Segment{Src: cl, Dst: server, TTL: ttl, Seq: cs, Flags: packet.SYN})
	t := at + rtt
	g.send(t, packet.Segment{Src: server, Dst: cl, Seq: ss, Ack: cs + 1, Flags: packet.SYN | packet.ACK, TTL: 58})
	cs++
	ss++
	g.send(t+0.0002, packet.Segment{Src: cl, Dst: server, TTL: ttl, Seq: cs, Ack: ss, Flags: packet.ACK})
	upData := func(b []byte) {
		for len(b) > 0 {
			n := min(len(b), 1448)
			g.send(t+0.0003, packet.Segment{Src: cl, Dst: server, TTL: ttl, Seq: cs, Ack: ss, Flags: packet.PSH | packet.ACK, Payload: b[:n]})
			cs += uint32(n) //nolint:gosec // at most 1448
			b = b[n:]
		}
	}
	downData := func(b []byte) {
		for len(b) > 0 {
			n := min(len(b), 1448)
			g.send(t, packet.Segment{Src: server, Dst: cl, TTL: 58, Seq: ss, Ack: cs, Flags: packet.PSH | packet.ACK, Payload: b[:n]})
			ss += uint32(n) //nolint:gosec // at most 1448
			b = b[n:]
			t += 0.0001
		}
	}
	upData(hello.Records(hello.TypeHandshake, hello.VersionTLS10, c.Marshal()))
	t += rtt
	if a.reset {
		g.send(t, packet.Segment{Src: server, Dst: cl, TTL: 58, Seq: ss, Ack: cs, Flags: packet.RST | packet.ACK})
		return
	}
	downData(serverFlight(a))
	if a.alert != 0 || a.version == 0 {
		g.send(t+0.001, packet.Segment{Src: server, Dst: cl, TTL: 58, Seq: ss, Ack: cs, Flags: packet.FIN | packet.ACK})
		return
	}
	t += rtt
	if a.version != hello.VersionTLS13 {
		fin := append(hello.Records(hello.TypeHandshake, a.version, make([]byte, 70)), hello.Records(hello.TypeChangeCipherSpec, a.version, []byte{1})...)
		upData(fin)
		t += rtt
	}
	upData(hello.Records(hello.TypeApplicationData, hello.VersionTLS12, make([]byte, 200+g.rng.IntN(600))))
	t += rtt
	downData(hello.Records(hello.TypeApplicationData, hello.VersionTLS12, make([]byte, data)))
	t += 0.2 + g.rng.Float64()*2
	g.send(t, packet.Segment{Src: cl, Dst: server, TTL: ttl, Seq: cs, Ack: ss, Flags: packet.FIN | packet.ACK})
	g.send(t+rtt, packet.Segment{Src: server, Dst: cl, TTL: 58, Seq: ss, Ack: cs + 1, Flags: packet.FIN | packet.ACK})
}

// Frames returns the demo capture, in time order. It is the same on every
// call.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(443, 993)), ports: map[netip.Addr]uint16{}} //nolint:gosec // a fixed demo, not secrets
	g.office()
	g.problems()
	g.plainHTTP()
	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

func (g *gen) office() {
	t13 := answer{version: hello.VersionTLS13, cipher: 0x1301}
	browse := []struct {
		server netip.AddrPort
		name   string
		a      answer
		weight int
	}{
		{cdn, "cdn.example.com", t13, 10},
		{portal, "portal.example.org", answer{version: hello.VersionTLS12, cipher: 0xc02f, cert: "portal", alpn: "h2"}, 4},
		{bank, "bank.example.com", answer{version: hello.VersionTLS12, cipher: 0xc02f, cert: "bank", alpn: "h2"}, 2},
		{wiki, "wiki.example.org", answer{version: hello.VersionTLS12, cipher: 0xc02f, cert: "wiki", alpn: "h2"}, 2},
		{oldIntra, "intranet-old.example.org", answer{version: hello.VersionTLS12, cipher: 0x009c, cert: "oldintra"}, 1},
	}
	pick := func() int {
		total := 0
		for _, b := range browse {
			total += b.weight
		}
		n := g.rng.IntN(total)
		for i, b := range browse {
			if n < b.weight {
				return i
			}
			n -= b.weight
		}
		return 0
	}
	// Browser A on most desks, browser B on three.
	for n := 21; n <= 34; n++ {
		count := 12 + g.rng.IntN(8)
		for range count {
			b := browse[pick()]
			at := g.rng.Float64() * 590
			if n == 31 && b.server == bank {
				continue
			}
			if n >= 32 {
				g.conn(at, host(n), b.server, browserB(b.name), b.a, 4000+g.rng.IntN(60000))
			} else {
				g.conn(at, host(n), b.server, g.browserA(b.name), b.a, 4000+g.rng.IntN(60000))
			}
		}
	}
	// Mail clients poll every couple of minutes.
	for _, n := range []int{21, 23, 25, 28, 33} {
		for at := 5 + g.rng.Float64()*60; at < 600; at += 90 + g.rng.Float64()*60 {
			g.conn(at, host(n), mail, mailClient("mail.example.net"), answer{version: hello.VersionTLS12, cipher: 0xc030, cert: "mail"}, 1500+g.rng.IntN(9000))
		}
	}
	// The update agent checks in now and then.
	for n := 21; n <= 34; n++ {
		for range 2 {
			g.conn(g.rng.Float64()*590, host(n), updates, updater("updates.example.com"),
				answer{version: hello.VersionTLS12, cipher: 0xc02f, cert: "updates", alpn: "http/1.1"}, 800+g.rng.IntN(3000))
		}
	}
}

func (g *gen) problems() {
	// A desktop calls home every 45 seconds, with no name, to a
	// self-signed server.
	for i := range 13 {
		at := 20 + float64(i)*45 + (g.rng.Float64()-0.5)*0.8
		g.conn(at, loaderPC, callHome, loader(), answer{version: hello.VersionTLS12, cipher: 0xc02f, cert: "callhome"}, 300+g.rng.IntN(200))
	}
	// The scanner appliance and the printer, both from long ago; one
	// attempt elsewhere is reset and retried with a lower version.
	for _, at := range []float64{60, 260, 460} {
		g.conn(at, appliance, printer, legacy(false), answer{version: hello.VersionTLS10, cipher: 0x000a, cert: "printer"}, 20000)
	}
	g.conn(300, appliance, slow, legacy(false), answer{reset: true}, 0)
	g.conn(301.5, appliance, slow, legacy(true), answer{version: hello.VersionTLS10, cipher: 0x002f, cert: "slow"}, 3000)
	// A laptop whose bank sessions are answered by an inspection CA.
	for _, at := range []float64{180, 240, 330, 515} {
		g.conn(at, guestPC, bank, g.browserA("bank.example.com"), answer{version: hello.VersionTLS12, cipher: 0xc02f, cert: "bank-mitm", alpn: "h2"}, 30000)
	}
	// A developer's tool talks to an API on an odd port, once by address.
	for i, at := range []float64{110, 150, 390, 395, 420} {
		name := "api.example.com"
		if i < 2 {
			name = "203.0.113.77"
		}
		g.conn(at, devPC, api, devTool(name), answer{version: hello.VersionTLS13, cipher: 0x1302}, 2500)
	}
	// One host tries handshake after handshake on the intranet server.
	for i, c := range probes() {
		a := answer{alert: 70}
		switch i {
		case 3, 4:
			a = answer{alert: 40}
		case 5:
			a = answer{version: hello.VersionTLS13, cipher: 0x1301}
		}
		g.conn(400+float64(i)*1.5, prober, intranet, c, a, 500)
	}
	// Garbage on the HTTPS port.
	for _, at := range []float64{77, 377} {
		g.rawConn(at, broken, cdn, []byte{0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0xff, 0xff})
	}
}

// rawConn plays a connection whose client sends raw bytes and is reset.
func (g *gen) rawConn(at float64, client netip.Addr, server netip.AddrPort, b []byte) {
	g.ports[client]++
	cl := netip.AddrPortFrom(client, 40000+g.ports[client])
	g.send(at, packet.Segment{Src: cl, Dst: server, Seq: 7, Flags: packet.SYN})
	g.send(at+0.03, packet.Segment{Src: server, Dst: cl, Seq: 70, Ack: 8, Flags: packet.SYN | packet.ACK})
	g.send(at+0.031, packet.Segment{Src: cl, Dst: server, Seq: 8, Ack: 71, Flags: packet.PSH | packet.ACK, Payload: b})
	g.send(at+0.06, packet.Segment{Src: server, Dst: cl, Seq: 71, Ack: 8 + uint32(len(b)), Flags: packet.RST | packet.ACK}) //nolint:gosec // small
}

// plainHTTP is unencrypted web traffic, which glyphscan skips.
func (g *gen) plainHTTP() {
	web := ap("203.0.113.90:80")
	for i := range 12 {
		at := float64(i)*48 + 3
		cl := netip.AddrPortFrom(host(21+i%10), uint16(30000+i)) //nolint:gosec // small
		g.send(at, packet.Segment{Src: cl, Dst: web, Seq: 1, Flags: packet.SYN})
		g.send(at+0.02, packet.Segment{Src: web, Dst: cl, Seq: 1, Ack: 2, Flags: packet.SYN | packet.ACK})
		g.send(at+0.021, packet.Segment{Src: cl, Dst: web, Seq: 2, Ack: 2, Flags: packet.PSH | packet.ACK, Payload: []byte("GET /status HTTP/1.1\r\nHost: status.example.net\r\n\r\n")})
		g.send(at+0.04, packet.Segment{Src: web, Dst: cl, Seq: 2, Ack: 51, Flags: packet.PSH | packet.ACK, Payload: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")})
	}
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames written.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a host running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
