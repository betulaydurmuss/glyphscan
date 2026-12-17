package scan

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/hello"
	"github.com/betulaydurmuss/glyphscan/internal/packet"
	"github.com/betulaydurmuss/glyphscan/internal/pcap"
)

var t0 = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

// lab plays TCP connections into a scanner.
type lab struct {
	t    *testing.T
	s    *Scanner
	at   time.Time
	port uint16
}

func newLab(t *testing.T, opt Options) *lab {
	return &lab{t: t, s: New(opt), at: t0, port: 50000}
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func (l *lab) send(src, dst netip.AddrPort, seq, ack uint32, flags packet.Flags, payload []byte) {
	l.t.Helper()
	p, err := packet.Decode(pcap.LinkRaw, packet.IP(packet.Segment{Src: src, Dst: dst, Seq: seq, Ack: ack, Flags: flags, Payload: payload}))
	if err != nil {
		l.t.Fatal(err)
	}
	l.s.Add(p, l.at)
}

// chunks splits b into segments of at most n bytes.
func chunks(b []byte, n int) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		k := min(n, len(b))
		out = append(out, b[:k])
		b = b[k:]
	}
	return out
}

// conn plays one connection: handshake, the client's bytes, the server's
// bytes, and an ending (FIN or RST). It returns the client address used.
func (l *lab) conn(client string, server string, up, down []byte, end packet.Flags) netip.AddrPort {
	l.port++
	c := netip.AddrPortFrom(netip.MustParseAddr(client), l.port)
	srv := ap(server)
	cs, ss := uint32(1000), uint32(900000)
	l.send(c, srv, cs, 0, packet.SYN, nil)
	l.send(srv, c, ss, cs+1, packet.SYN|packet.ACK, nil)
	cs++
	ss++
	for _, b := range chunks(up, 1400) {
		l.send(c, srv, cs, ss, packet.PSH|packet.ACK, b)
		cs += uint32(len(b)) //nolint:gosec // small
	}
	l.at = l.at.Add(30 * time.Millisecond)
	for _, b := range chunks(down, 1400) {
		l.send(srv, c, ss, cs, packet.PSH|packet.ACK, b)
		ss += uint32(len(b)) //nolint:gosec // small
	}
	if end != 0 {
		l.send(c, srv, cs, ss, end|packet.ACK, nil)
	}
	l.at = l.at.Add(time.Second)
	return c
}

func modern(name string) *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12, SessionID: 32,
		Ciphers:      []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8},
		Extensions:   []uint16{0x0a0a, hello.ExtServerName, hello.ExtSupportedGroups, hello.ExtALPN, hello.ExtSignatureAlgorithms, hello.ExtKeyShare, hello.ExtSupportedVersions},
		ServerName:   name,
		ALPN:         []string{"h2", "http/1.1"},
		Versions:     []uint16{0x5a5a, hello.VersionTLS13, hello.VersionTLS12},
		Groups:       []uint16{0x001d, 0x0017},
		SigAlgs:      []uint16{0x0403, 0x0804},
		KeyShares:    []uint16{0x001d},
		PointFormats: nil,
	}
}

func tool() *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12, Ciphers: []uint16{0xc030, 0xc02f, 0x009d, 0x009c},
		Extensions: []uint16{hello.ExtSupportedGroups, hello.ExtPointFormats, hello.ExtSignatureAlgorithms},
		Groups:     []uint16{0x0017}, PointFormats: []uint8{0}, SigAlgs: []uint16{0x0401},
	}
}

func up(c *hello.ClientHello) []byte {
	return hello.Records(hello.TypeHandshake, hello.VersionTLS10, c.Marshal())
}

func tls13(cipher uint16) []byte {
	sh := &hello.ServerHello{Version: hello.VersionTLS12, Cipher: cipher, Extensions: []uint16{hello.ExtSupportedVersions, hello.ExtKeyShare}, Selected: hello.VersionTLS13}
	b := hello.Records(hello.TypeHandshake, hello.VersionTLS12, sh.Marshal())
	return append(b, hello.Records(hello.TypeApplicationData, hello.VersionTLS12, make([]byte, 300))...)
}

func tls12(version, cipher uint16, certs ...[]byte) []byte {
	sh := &hello.ServerHello{Version: version, Cipher: cipher, Extensions: []uint16{hello.ExtRenegotiationInfo}}
	m := append(sh.Marshal(), hello.CertificateMessage(certs...)...)
	return hello.Records(hello.TypeHandshake, version, append(m, hello.ServerHelloDone()...))
}

// issuer signs certificates in tests.
type issuer struct {
	name string
	key  ed25519.PrivateKey
}

func newIssuer(name string, seed byte) issuer {
	return issuer{name, ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, 32))}
}

// cert makes a certificate for names, signed by iss, or by its own key
// when iss is nil.
func cert(t *testing.T, cn string, names []string, from, to time.Time, iss *issuer) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(slices.Repeat([]byte{byte(len(cn))}, 32))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(len(cn)) + 7), Subject: pkix.Name{CommonName: cn}, DNSNames: names,
		NotBefore: from, NotAfter: to,
	}
	parent, signer := tmpl, key
	if iss != nil {
		parent = &x509.Certificate{Subject: pkix.Name{CommonName: iss.name}}
		signer = iss.key
	}
	der, err := x509.CreateCertificate(nil, tmpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func codes(fs []Finding) map[string][]string {
	m := map[string][]string{}
	for _, f := range fs {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	return m
}

func find(t *testing.T, fs []Finding, code string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code {
			return f
		}
	}
	t.Fatalf("no %s in %v", code, codes(fs))
	return Finding{}
}

func TestCleanSession(t *testing.T) {
	l := newLab(t, Options{})
	c := l.conn("192.0.2.21", "203.0.113.10:443", up(modern("intranet.example.org")), tls13(0x1301), packet.FIN)
	s := l.s
	if fs := s.Findings(); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	sum := s.Summary()
	if sum.Sessions != 1 || sum.Established != 1 || sum.Fingerprints != 1 || sum.Clients != 1 || sum.Servers != 1 || sum.Names != 1 ||
		sum.Versions["TLS 1.3"] != 1 || sum.Frames != 5 || sum.TLSFrames != 5 || sum.Networks[0] != "192.0.2.0/24" {
		t.Fatalf("%+v", sum)
	}
	ss := s.Sessions()
	x := ss[0]
	if x.ID != "s1" || x.Client != c.String() || x.ServerName != "intranet.example.org" || x.State != "established" || x.Version != "TLS 1.3" ||
		x.Cipher != "TLS_AES_128_GCM_SHA256" || x.Offered != "TLS 1.3" || x.Label != "browser" || !strings.HasPrefix(x.JA4, "t13d0906h2_") || x.Up == 0 || x.Down == 0 {
		t.Fatalf("%+v", x)
	}
	d, ok := s.Session("s1")
	if !ok || d.Reply == nil || d.Reply.Version != "TLS 1.3" || len(d.Hello.Ciphers) != 10 || d.Hello.Ciphers[0].Name != "GREASE" ||
		d.Hello.Versions[1].Name != "TLS 1.3" || d.Hello.KeyShares[0].Name != "x25519" || d.Setup <= 0 || len(d.Chain) != 0 {
		t.Fatalf("%+v", d)
	}
	for _, id := range []string{"s2", "x1", "s0", "s"} {
		if _, ok := s.Session(id); ok {
			t.Fatal(id)
		}
	}
	fp := s.Fingerprints()
	if len(fp) != 1 || fp[0].Family != "browser" || !fp[0].GREASE || fp[0].Ciphers != 9 || fp[0].Extensions != 6 || len(fp[0].JA3) != 1 {
		t.Fatalf("%+v", fp)
	}
	if fd, ok := s.Fingerprint(fp[0].JA4); !ok || len(fd.Hosts) != 1 || fd.Targets[0].Key != "intranet.example.org" || len(fd.Recent) != 1 {
		t.Fatalf("%+v", fd)
	}
	if _, ok := s.Fingerprint("nope"); ok {
		t.Fatal("fingerprint")
	}
	cl := s.Clients()
	if len(cl) != 1 || !cl[0].Local || cl[0].Label != "browser" || cl[0].Sessions != 1 {
		t.Fatalf("%+v", cl)
	}
	if cd, ok := s.Client(netip.MustParseAddr("192.0.2.21")); !ok || len(cd.Beats) != 1 || !cd.Beats[0].OK || len(cd.Uses) != 1 {
		t.Fatalf("%+v", cd)
	}
	if _, ok := s.Client(netip.MustParseAddr("192.0.2.99")); ok {
		t.Fatal("client")
	}
	sv := s.Servers()
	if len(sv) != 1 || sv[0].Local || sv[0].Versions[0] != "TLS 1.3" || sv[0].Clients != 1 {
		t.Fatalf("%+v", sv)
	}
	if sd, ok := s.Server(ap("203.0.113.10:443")); !ok || len(sd.Uses) != 1 {
		t.Fatalf("%+v", sd)
	}
	if _, ok := s.Server(ap("203.0.113.10:80")); ok {
		t.Fatal("server")
	}
	act := s.Activity()
	if act.Step != 1 || len(act.Hellos) != 1 || act.Hellos[0] != 1 || act.Bytes[0] == 0 {
		t.Fatalf("%+v", act)
	}
}

func TestEmpty(t *testing.T) {
	s := New(Options{})
	if sum := s.Summary(); sum.Sessions != 0 || sum.Duration != 0 || len(sum.Networks) != 0 {
		t.Fatalf("%+v", sum)
	}
	if a := s.Activity(); len(a.Hellos) != 0 {
		t.Fatal(a)
	}
	if len(s.Findings()) != 0 || len(s.Sessions()) != 0 || len(s.Fingerprints()) != 0 || len(s.Clients()) != 0 || len(s.Servers()) != 0 {
		t.Fatal("not empty")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
