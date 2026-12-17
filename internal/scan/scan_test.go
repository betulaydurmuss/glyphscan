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
	"github.com/betulaydurmuss/glyphscan/internal/policy"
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

func TestServerFindings(t *testing.T) {
	l := newLab(t, Options{})
	ca := newIssuer("Example Trust CA", 9)
	expired := cert(t, "files.example.net", []string{"files.example.net"}, t0.AddDate(-2, 0, 0), t0.AddDate(0, 0, -40), &ca)
	self := cert(t, "printer", []string{"printer.local"}, t0.AddDate(-1, 0, 0), t0.AddDate(4, 0, 0), nil)
	soon := cert(t, "mail.example.net", []string{"mail.example.net"}, t0.AddDate(0, -11, 0), t0.AddDate(0, 0, 9), &ca)
	early := cert(t, "new.example.net", []string{"new.example.net"}, t0.AddDate(0, 0, 3), t0.AddDate(1, 0, 0), &ca)
	l.conn("192.0.2.21", "198.51.100.7:443", up(modern("files.example.net")), tls12(hello.VersionTLS10, 0x000a, expired), packet.FIN)
	l.conn("192.0.2.21", "198.51.100.8:443", up(modern("intranet.example.org")), tls12(hello.VersionTLS12, 0x009c, self), packet.FIN)
	l.conn("192.0.2.22", "198.51.100.9:993", up(modern("mail.example.net")), tls12(hello.VersionTLS12, 0xc02f, soon), packet.FIN)
	l.conn("192.0.2.22", "198.51.100.10:4443", up(modern("new.example.net")), tls12(hello.VersionTLS12, 0xc02f, early), packet.FIN)
	fs := l.s.Findings()
	got := codes(fs)
	for code, want := range map[string]string{
		"weak-cipher-chosen":  "198.51.100.7:443",
		"old-version-chosen":  "198.51.100.7:443",
		"expired-certificate": "198.51.100.7:443",
		"no-forward-secrecy":  "198.51.100.8:443",
		"self-signed":         "198.51.100.8:443",
		"cert-name-mismatch":  "198.51.100.8:443",
		"expiring-soon":       "198.51.100.9:993",
		"odd-port":            "198.51.100.10:4443",
	} {
		if !slices.Contains(got[code], want) {
			t.Errorf("%s: %v", code, got[code])
		}
	}
	if !slices.Contains(got["expired-certificate"], "198.51.100.10:4443") {
		t.Error("a certificate not yet valid is outside its validity")
	}
	if f := find(t, fs, "weak-cipher-chosen"); f.Detail != "chose TLS_RSA_WITH_3DES_EDE_CBC_SHA (3DES, open to Sweet32) in 1 session" || f.Label != "files.example.net 198.51.100.7:443" {
		t.Fatal(f.Detail, f.Label)
	}
	if f := find(t, fs, "expired-certificate"); !strings.Contains(f.Detail, "files.example.net that expired 40 days before") {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "cert-name-mismatch"); f.Detail != "was asked for intranet.example.org and answered with a certificate for printer, printer.local" {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "expiring-soon"); f.Detail != "certificate expires in 9 days, on 2026-12-03" {
		t.Fatal(f.Detail)
	}
	if fs[0].Level != Bad || fs[len(fs)-1].Level != Warn {
		t.Fatal(fs[0].Level)
	}
	// The server's certificate and chain are shown.
	sd, ok := l.s.Server(ap("198.51.100.8:443"))
	if !ok || sd.Certificate == nil || !sd.Certificate.SelfSigned || sd.Certificate.Key != "Ed25519" || len(sd.Chain) != 1 || sd.Worst != Warn {
		t.Fatalf("%+v", sd)
	}
	d, _ := l.s.Session("s1")
	if d.Reply.Cipher.Note != "3DES, open to Sweet32" || len(d.Chain) != 1 || d.Chain[0].Issuer != "Example Trust CA" || d.Worst != Bad || len(d.Findings) != 3 {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(l.s.Learn().Skipped[0].Why, "a server agreed to TLS 1.0") {
		t.Fatal(l.s.Learn().Skipped)
	}
}

func TestClientFindings(t *testing.T) {
	l := newLab(t, Options{})
	old := &hello.ClientHello{Version: hello.VersionTLS10, Ciphers: []uint16{0x0005, 0x000a, 0x002f, 0x5600},
		Extensions: []uint16{hello.ExtHeartbeat}}
	l.conn("192.0.2.30", "198.51.100.20:443", up(old), tls12(hello.VersionTLS10, 0x002f), packet.FIN)
	ip := modern("198.51.100.21")
	l.conn("192.0.2.31", "198.51.100.21:443", up(ip), tls13(0x1301), packet.FIN)
	ech := modern("public.example.com")
	ech.Extensions = append(ech.Extensions, hello.ExtECH)
	l.conn("192.0.2.32", "198.51.100.22:443", up(ech), tls13(0x1301), packet.FIN)
	fs := l.s.Findings()
	got := codes(fs)
	for _, code := range []string{"old-client", "weak-ciphers-offered", "heartbeat-offered", "tls-fallback", "no-sni", "sni-ip-literal", "ech-in-use", "old-version-chosen"} {
		if len(got[code]) != 1 {
			t.Errorf("%s: %v", code, got[code])
		}
	}
	if f := find(t, fs, "weak-ciphers-offered"); f.Detail != "offers TLS_RSA_WITH_RC4_128_SHA (RC4, broken), TLS_RSA_WITH_3DES_EDE_CBC_SHA (3DES, open to Sweet32)" {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "no-sni"); f.Subject != "192.0.2.30" || f.Detail != "connected to 198.51.100.20:443 without a server name in 1 session" || f.Label != "legacy client 192.0.2.30" {
		t.Fatal(f)
	}
	if f := find(t, fs, "old-client"); f.Detail != "offers TLS 1.0 at best" {
		t.Fatal(f.Detail)
	}
	fps := l.s.Fingerprints()
	if fps[0].Family != "legacy client" || len(fps[0].Weak) != 2 || fps[0].Worst != Warn {
		t.Fatalf("%+v", fps[0])
	}
}

func TestPolicyFindings(t *testing.T) {
	known := modern("intranet.example.org")
	l := newLab(t, Options{})
	l.conn("192.0.2.21", "203.0.113.10:443", up(known), tls13(0x1301), packet.FIN)
	l.conn("192.0.2.22", "203.0.113.10:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	fps := l.s.Fingerprints()
	var browserJA4, toolJA4 string
	for _, f := range fps {
		if f.Family == "browser" {
			browserJA4 = f.JA4
		} else {
			toolJA4 = f.JA4
		}
	}
	pol, err := policy.Load(strings.NewReader("network 192.0.2.0/24\nclient "+browserJA4+" office browser\ndeny "+toolJA4+" loader\nmin-version 1.3\ntls-ports 8443\n"), "t")
	if err != nil {
		t.Fatal(err)
	}
	l2 := newLab(t, Options{Policy: pol})
	l2.conn("192.0.2.21", "203.0.113.10:443", up(known), tls13(0x1301), packet.FIN)
	l2.conn("192.0.2.22", "203.0.113.10:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	other := modern("intranet.example.org")
	other.ALPN = []string{"http/1.1"}
	l2.conn("192.0.2.23", "203.0.113.11:8443", up(other), tls13(0x1301), packet.FIN)
	fs := l2.s.Findings()
	got := codes(fs)
	if !slices.Equal(got["denied-fingerprint"], []string{toolJA4}) || len(got["unknown-client"]) != 1 || got["unknown-client"][0] == browserJA4 {
		t.Fatal(got)
	}
	if !slices.Equal(got["odd-port"], []string{"203.0.113.10:443"}) || !slices.Equal(got["old-version-chosen"], []string{"203.0.113.10:443"}) {
		t.Fatal(got)
	}
	if f := find(t, fs, "denied-fingerprint"); f.Label != "loader" || f.Detail != `denied as "loader"; sent by 192.0.2.22 in 1 session` {
		t.Fatal(f)
	}
	for _, fp := range l2.s.Fingerprints() {
		switch fp.JA4 {
		case browserJA4:
			if fp.Policy != "client" || fp.Label != "office browser" {
				t.Fatalf("%+v", fp)
			}
		case toolJA4:
			if fp.Policy != "denied" || fp.Worst != Bad {
				t.Fatalf("%+v", fp)
			}
		}
	}
	if s := l2.s.Sessions(); s[0].Label != "office browser" || s[1].Label != "loader" || s[1].Worst != Bad {
		t.Fatalf("%+v", s)
	}
}

func TestRareAndChurn(t *testing.T) {
	l := newLab(t, Options{})
	for i := 21; i <= 25; i++ {
		l.conn("192.0.2."+itoa(i), "203.0.113.10:443", up(modern("intranet.example.org")), tls13(0x1301), packet.FIN)
	}
	l.conn("192.0.2.25", "203.0.113.50:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	// One host trying many different hellos.
	for i := range 5 {
		c := tool()
		c.Ciphers = append(c.Ciphers, uint16(0x1301+i)) //nolint:gosec // small
		l.conn("192.0.2.40", "203.0.113.60:443", up(c), nil, packet.RST)
	}
	fs := l.s.Findings()
	got := codes(fs)
	// The churning host's fingerprints are each seen on it alone.
	if len(got["rare-fingerprint"]) != 6 || !slices.Equal(got["fingerprint-churn"], []string{"192.0.2.40"}) {
		t.Fatal(got)
	}
	if f := find(t, fs, "fingerprint-churn"); f.Detail != "sent 5 different JA4 fingerprints in 5 sessions" || len(f.Hosts) != 5 {
		t.Fatal(f)
	}
	f := find(t, fs, "handshake-failed")
	if f.Subject != "192.0.2.40" || f.Detail != "5 handshakes of 5 sessions did not complete: reset" {
		t.Fatal(f)
	}
	if cd, ok := l.s.Client(netip.MustParseAddr("192.0.2.40")); !ok || cd.Failed != 5 || cd.Worst != Warn || len(cd.Findings) < 2 {
		t.Fatalf("%+v", cd)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestBeaconing(t *testing.T) {
	l := newLab(t, Options{})
	at := l.at
	for i := range 8 {
		l.at = at.Add(time.Duration(i)*time.Minute + time.Duration(i%3)*200*time.Millisecond)
		l.conn("192.0.2.50", "198.51.100.66:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	}
	// Irregular connections are not a beat.
	for i := range 8 {
		l.at = at.Add(time.Duration(i*i*7) * time.Second)
		l.conn("192.0.2.51", "198.51.100.67:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	}
	fs := l.s.Findings()
	got := codes(fs)
	if !slices.Equal(got["beaconing"], []string{"192.0.2.50"}) {
		t.Fatal(got)
	}
	if f := find(t, fs, "beaconing"); !strings.HasPrefix(f.Detail, "connected to 198.51.100.66:443 8 times, every 60.0s give or take 0.") {
		t.Fatal(f.Detail)
	}
	cd, _ := l.s.Client(netip.MustParseAddr("192.0.2.50"))
	if len(cd.Beats) != 8 || cd.Targets[0].Sessions != 8 {
		t.Fatalf("%+v", cd)
	}
}

func TestInterception(t *testing.T) {
	l := newLab(t, Options{})
	pub, proxy := newIssuer("Example Trust CA", 1), newIssuer("Inspection CA", 2)
	name := []string{"bank.example.com"}
	real := cert(t, "bank.example.com", name, t0.AddDate(0, -1, 0), t0.AddDate(1, 0, 0), &pub)
	fake := cert(t, "bank.example.com", name, t0.AddDate(0, 0, -1), t0.AddDate(0, 3, 0), &proxy)
	l.conn("192.0.2.21", "203.0.113.80:443", up(modern("bank.example.com")), tls12(hello.VersionTLS12, 0xc02f, real), packet.FIN)
	l.conn("192.0.2.22", "203.0.113.80:443", up(modern("bank.example.com")), tls12(hello.VersionTLS12, 0xc02f, fake), packet.FIN)
	l.conn("192.0.2.22", "203.0.113.80:443", up(modern("bank.example.com")), tls12(hello.VersionTLS12, 0xc02f, fake), packet.FIN)
	fs := l.s.Findings()
	f := find(t, fs, "interception")
	if f.Subject != "bank.example.com" || f.Count != 2 || f.Detail != "answered with certificates from Example Trust CA, Inspection CA; 2 sessions from 192.0.2.22" ||
		!slices.Equal(f.Hosts, []string{"192.0.2.22"}) {
		t.Fatal(f)
	}
	if sd, _ := l.s.Server(ap("203.0.113.80:443")); len(sd.Findings) != 1 {
		t.Fatalf("%+v", sd.Findings)
	}
	if d, _ := l.s.Session("s2"); len(d.Findings) != 1 {
		t.Fatalf("%+v", d.Findings)
	}
}

func TestHandshakeOutcomes(t *testing.T) {
	l := newLab(t, Options{})
	l.conn("192.0.2.21", "203.0.113.10:443", up(modern("a.example.org")), hello.AlertRecord(hello.VersionTLS12, hello.Alert{Level: 2, Description: 112}), packet.FIN)
	l.conn("192.0.2.21", "203.0.113.10:443", up(modern("b.example.org")), nil, packet.RST)
	l.conn("192.0.2.21", "203.0.113.10:443", up(modern("c.example.org")), nil, 0)
	// The client refuses the server's answer.
	c := l.conn("192.0.2.21", "203.0.113.11:443", up(modern("d.example.org")), tls12(hello.VersionTLS12, 0xc02f), 0)
	l.send(c, ap("203.0.113.11:443"), 1001+uint32(len(up(modern("d.example.org")))), 0, packet.PSH|packet.ACK, hello.AlertRecord(hello.VersionTLS12, hello.Alert{Level: 2, Description: 48}))
	// A HelloRetryRequest, then the real answer.
	hrr := &hello.ServerHello{Version: hello.VersionTLS12, Cipher: 0x1301, Extensions: []uint16{hello.ExtSupportedVersions}, Selected: hello.VersionTLS13, Retry: true}
	l.conn("192.0.2.21", "203.0.113.12:443", up(modern("e.example.org")), append(hello.Records(hello.TypeHandshake, hello.VersionTLS12, hrr.Marshal()), tls13(0x1302)...), packet.FIN)
	states := map[string]string{}
	for _, s := range l.s.Sessions() {
		states[s.ServerName] = s.State + "|" + s.Alert
	}
	want := map[string]string{
		"a.example.org": "refused by server|server: unrecognized_name",
		"b.example.org": "reset|",
		"c.example.org": "no answer|",
		"d.example.org": "refused by client|client: unknown_ca",
		"e.example.org": "established|",
	}
	for k, v := range want {
		if states[k] != v {
			t.Errorf("%s: %q", k, states[k])
		}
	}
	f := find(t, l.s.Findings(), "handshake-failed")
	if f.Count != 4 || f.Detail != "4 handshakes of 5 sessions did not complete: refused by server (unrecognized_name), reset, no answer and 1 more" {
		t.Fatal(f.Detail)
	}
	if sum := l.s.Summary(); sum.Failed != 4 || sum.Established != 1 {
		t.Fatalf("%+v", sum)
	}
	if a := l.s.Activity(); a.Failed[0]+a.Failed[1]+a.Failed[2]+a.Failed[3] != 4 {
		t.Fatalf("%+v", a)
	}
}

func TestReassembly(t *testing.T) {
	l := newLab(t, Options{})
	c, srv := ap("192.0.2.21:50001"), ap("203.0.113.10:443")
	b := up(modern("split.example.org"))
	parts := chunks(b, 100)
	// Out of order, with a retransmission and an overlapping segment, and
	// no handshake seen: the client is the side that sends a ClientHello.
	seq := func(i int) uint32 { return 5000 + uint32(i*100) } //nolint:gosec // small
	l.send(c, srv, seq(0), 0, packet.ACK, parts[0])
	for i := len(parts) - 1; i >= 2; i-- {
		l.send(c, srv, seq(i), 0, packet.ACK, parts[i])
	}
	l.send(c, srv, seq(0), 0, packet.ACK, parts[0])
	l.send(c, srv, seq(0)+50, 0, packet.ACK, append(append([]byte{}, parts[0][50:]...), parts[1]...))
	l.send(srv, c, 9000, 0, packet.ACK, tls13(0x1301))
	ss := l.s.Sessions()
	if len(ss) != 1 || ss[0].ServerName != "split.example.org" || ss[0].Client != c.String() || ss[0].State != "established" {
		t.Fatalf("%+v", ss)
	}
	// The same four-tuple used again for a new connection.
	l.send(c, srv, 100, 0, packet.SYN, nil)
	l.send(c, srv, 101, 0, packet.ACK, up(modern("again.example.org")))
	if ss = l.s.Sessions(); len(ss) != 2 || ss[1].ServerName != "again.example.org" {
		t.Fatalf("%+v", ss)
	}
	// Plain HTTP is not TLS, and is forgotten.
	l.conn("192.0.2.21", "203.0.113.10:80", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n"), packet.FIN)
	if sum := l.s.Summary(); sum.Sessions != 2 || sum.Names != 2 || sum.TLSFrames != 7 {
		t.Fatalf("%+v", sum)
	}
	// A segment far ahead is not kept, nor more than a few out of order.
	d := &dir{}
	d.add(1, []byte{0x16})
	if d.add(1+hello.MaxFlight+10, []byte{1}) || len(d.pending) != 0 {
		t.Fatal("far ahead")
	}
	for i := range maxPending + 5 {
		d.add(uint32(10+2*i), []byte{1}) //nolint:gosec // small
	}
	if len(d.pending) != maxPending {
		t.Fatal(len(d.pending))
	}
	// A stream never grows beyond what is kept.
	big := &dir{}
	big.add(0, make([]byte, hello.MaxFlight-10))
	if !big.add(uint32(hello.MaxFlight-10), make([]byte, 100)) || len(big.data) != hello.MaxFlight || big.add(uint32(hello.MaxFlight), []byte{1}) {
		t.Fatal(len(big.data))
	}
	big.parse()
	if !big.done || big.data != nil {
		t.Fatal("not done")
	}
}

func TestMalformed(t *testing.T) {
	l := newLab(t, Options{})
	bad := hello.Records(hello.TypeHandshake, hello.VersionTLS12, []byte{1, 0, 0, 3, 3, 3, 0})
	l.conn("192.0.2.70", "203.0.113.10:443", bad, nil, packet.RST)
	l.conn("192.0.2.70", "203.0.113.10:443", bad, nil, packet.RST)
	f := find(t, l.s.Findings(), "malformed")
	if f.Subject != "192.0.2.70" || f.Count != 2 || f.Detail != "sent 2 TLS streams that could not be read" {
		t.Fatal(f)
	}
	if sum := l.s.Summary(); sum.Malformed != 2 || sum.Sessions != 0 {
		t.Fatalf("%+v", sum)
	}
}

func TestLimits(t *testing.T) {
	l := newLab(t, Options{MaxConns: 2, MaxSessions: 1, MaxFindings: 1, MaxSeconds: 2})
	l.conn("192.0.2.30", "203.0.113.10:443", up(tool()), tls12(hello.VersionTLS11, 0x000a), packet.FIN)
	l.conn("192.0.2.31", "203.0.113.10:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	l.conn("192.0.2.32", "203.0.113.10:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	sum := l.s.Summary()
	if sum.Sessions != 1 || sum.Dropped == 0 || len(l.s.Findings()) != 1 {
		t.Fatalf("%+v", sum)
	}
	if a := l.s.Activity(); a.Step < 2 {
		t.Fatalf("%+v", a)
	}
}

func TestLearn(t *testing.T) {
	l := newLab(t, Options{})
	for i := 21; i <= 26; i++ {
		l.conn("192.0.2."+itoa(i), "203.0.113.10:443", up(modern("intranet.example.org")), tls13(0x1301), packet.FIN)
	}
	l.conn("192.0.2.21", "203.0.113.11:8443", up(modern("app.example.org")), tls13(0x1301), packet.FIN)
	l.conn("192.0.2.21", "203.0.113.12:9443", up(modern("odd.example.org")), tls13(0x1301), packet.FIN)
	l.conn("192.0.2.22", "203.0.113.13:443", up(tool()), tls12(hello.VersionTLS12, 0xc02f), packet.FIN)
	d := l.s.Learn()
	p := d.Policy
	if len(p.Networks) != 1 || p.Networks[0].String() != "192.0.2.0/24" || p.MinVersion != hello.VersionTLS12 || !slices.Equal(p.TLSPorts, []uint16{443, 8443}) {
		t.Fatalf("%+v", p)
	}
	if len(p.Clients) != 1 || p.Clients[0].Label != "browser, seen on 6 hosts" {
		t.Fatalf("%+v", p.Clients)
	}
	if len(d.Skipped) != 2 || !strings.Contains(d.Skipped[0].Why, "library: fingerprint seen on one host only") || d.Skipped[1].What != "port 9443" {
		t.Fatalf("%+v", d.Skipped)
	}
	// Only TLS 1.3: the draft asks for it.
	l2 := newLab(t, Options{})
	l2.conn("192.0.2.21", "203.0.113.10:443", up(modern("x.example.org")), tls13(0x1301), packet.FIN)
	if d := l2.s.Learn(); d.Policy.MinVersion != hello.VersionTLS13 {
		t.Fatal(d.Policy.MinVersion)
	}
	// The draft loads.
	var b strings.Builder
	if err := policy.Format(&b, p, "draft"); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(strings.NewReader(b.String()), "draft"); err != nil {
		t.Fatal(err, b.String())
	}
}

func TestHelpers(t *testing.T) {
	if family(&hello.ClientHello{Version: hello.VersionTLS12, Versions: []uint16{hello.VersionTLS13}, ALPN: []string{"h2"}}) != "TLS 1.3 client with HTTP/2" ||
		family(&hello.ClientHello{Version: hello.VersionTLS12, Versions: []uint16{hello.VersionTLS13}}) != "TLS 1.3 library" ||
		family(&hello.ClientHello{Version: hello.VersionTLS12}) != "TLS 1.2 library" {
		t.Fatal("family")
	}
	if Rank("other") != 0 || Rank(Info) != 1 || CheckFor("nope").Code != "" || len(Checks) != 23 {
		t.Fatal("catalog")
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b and 1 more" || plural(1, "day") != "1 day" {
		t.Fatal("list")
	}
	if name("", []string{"Org"}) != "Org" || name("", nil) != "(no name)" {
		t.Fatal("name")
	}
	if versionName(0x0a0a) != "GREASE" {
		t.Fatal("version")
	}
}
