package hello

import (
	"errors"
	"reflect"
	"testing"
)

// browser is a ClientHello shaped like a current browser's: GREASE,
// TLS 1.3 and 1.2, a hybrid post-quantum key share and padding.
func browser() *ClientHello {
	return &ClientHello{
		Version:   VersionTLS12,
		SessionID: 32,
		Ciphers:   []uint16{0x3a3a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x4a4a, ExtServerName, ExtExtendedMaster, ExtRenegotiationInfo, ExtSupportedGroups, ExtPointFormats, ExtSessionTicket,
			ExtALPN, ExtStatusRequest, ExtSignatureAlgorithms, ExtSCT, ExtKeyShare, ExtPSKModes, ExtSupportedVersions, 0x001b, 0x5a5a, ExtPadding},
		ServerName:   "intranet.example.org",
		ALPN:         []string{"h2", "http/1.1"},
		Versions:     []uint16{0x6a6a, VersionTLS13, VersionTLS12},
		Groups:       []uint16{0x7a7a, 0x11ec, 0x001d, 0x0017, 0x0018},
		PointFormats: []uint8{0},
		SigAlgs:      []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		KeyShares:    []uint16{0x7a7a, 0x11ec, 0x001d},
	}
}

func TestClientHelloRoundTrip(t *testing.T) {
	c := browser()
	m := c.Marshal()
	stream := Records(TypeHandshake, VersionTLS10, m)
	if len(stream) < 512 || len(m) != 1650 && len(m) < 512 {
		t.Fatalf("hello of %d bytes", len(m))
	}
	f, err := Parse(stream)
	if err != nil {
		t.Fatal(err)
	}
	got := f.ClientHello
	if got == nil || f.Version != VersionTLS10 || f.Records != 1 || f.Done || f.Encrypted {
		t.Fatalf("%+v", f)
	}
	want := *c
	want.Compression = []uint8{0}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got  %+v\nwant %+v", *got, want)
	}
	if got.MaxVersion() != VersionTLS13 || !got.Has(ExtALPN) || got.Has(ExtHeartbeat) {
		t.Fatal(got.MaxVersion())
	}
	// Split into small records and cut short: nothing is parsed until the
	// whole message has come, and a cut is not an error.
	var small []byte
	for i := 0; i < len(m); i += 300 {
		small = append(small, Records(TypeHandshake, VersionTLS12, m[i:min(i+300, len(m))])...)
	}
	part, err := Parse(small[:900])
	if err != nil || part.ClientHello != nil || part.Records != 2 {
		t.Fatalf("%+v %v", part, err)
	}
	if f, err = Parse(small); err != nil || !reflect.DeepEqual(*f.ClientHello, want) {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestOldClient(t *testing.T) {
	c := &ClientHello{Version: VersionTLS10, Ciphers: []uint16{0x0005, 0x000a, 0x0004}, Compression: []uint8{1, 0}}
	f, err := Parse(Records(TypeHandshake, VersionSSL30, c.Marshal()))
	if err != nil || f.ClientHello.Extensions != nil || f.ClientHello.MaxVersion() != VersionTLS10 || !reflect.DeepEqual(f.ClientHello.Compression, []uint8{1, 0}) {
		t.Fatalf("%+v %v", f.ClientHello, err)
	}
	// An empty server_name, as servers echo it, is tolerated.
	c.Extensions = []uint16{ExtServerName, ExtHeartbeat}
	if f, err = Parse(Records(TypeHandshake, VersionTLS10, c.Marshal())); err != nil || f.ClientHello.ServerName != "" || !f.ClientHello.Has(ExtHeartbeat) {
		t.Fatalf("%+v %v", f.ClientHello, err)
	}
}

func TestServerFlights(t *testing.T) {
	// TLS 1.2: ServerHello, Certificate, ServerHelloDone in one record.
	s12 := &ServerHello{Version: VersionTLS12, Cipher: 0xc02f, Extensions: []uint16{ExtRenegotiationInfo, ExtPointFormats, ExtALPN, ExtExtendedMaster}, ALPN: "h2"}
	certs := [][]byte{[]byte("leaf certificate"), []byte("issuer")}
	flight := append(append(s12.Marshal(), CertificateMessage(certs...)...), ServerHelloDone()...)
	f, err := Parse(Records(TypeHandshake, VersionTLS12, flight))
	if err != nil || !f.Done || !reflect.DeepEqual(*f.ServerHello, *s12) || !reflect.DeepEqual(f.Certificates, certs) {
		t.Fatalf("%+v %v", f, err)
	}
	if f.ServerHello.Negotiated() != VersionTLS12 || !f.ServerHello.Has(ExtALPN) {
		t.Fatal(f.ServerHello.Negotiated())
	}

	// TLS 1.3: a HelloRetryRequest, then the real ServerHello, then
	// encrypted records nobody can read.
	hrr := &ServerHello{Version: VersionTLS12, Cipher: 0x1301, Extensions: []uint16{ExtSupportedVersions, ExtKeyShare}, Selected: VersionTLS13, Retry: true}
	s13 := &ServerHello{Version: VersionTLS12, Cipher: 0x1302, Extensions: []uint16{ExtSupportedVersions, ExtKeyShare}, Selected: VersionTLS13}
	stream := append(Records(TypeHandshake, VersionTLS12, hrr.Marshal()), Records(TypeChangeCipherSpec, VersionTLS12, []byte{1})...)
	stream = append(stream, Records(TypeHandshake, VersionTLS12, s13.Marshal())...)
	stream = append(stream, Records(TypeApplicationData, VersionTLS12, make([]byte, 40))...)
	if f, err = Parse(stream); err != nil || f.ServerHello.Retry || f.ServerHello.Cipher != 0x1302 || f.ServerHello.Negotiated() != VersionTLS13 || !f.Done || !f.Encrypted {
		t.Fatalf("%+v %v", f, err)
	}

	// After a ChangeCipherSpec, handshake records are encrypted.
	stream = append(Records(TypeHandshake, VersionTLS12, s12.Marshal()), Records(TypeChangeCipherSpec, VersionTLS12, []byte{1})...)
	stream = append(stream, Records(TypeHandshake, VersionTLS12, make([]byte, 40))...)
	if f, err = Parse(stream); err != nil || !f.Done || !f.Encrypted {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestAlerts(t *testing.T) {
	f, err := Parse(AlertRecord(VersionTLS12, Alert{2, 40}))
	if err != nil || f.Alert == nil || !f.Alert.Fatal() || !f.Done {
		t.Fatalf("%+v %v", f, err)
	}
	warn := append(AlertRecord(VersionTLS12, Alert{1, 112}), Records(TypeHandshake, VersionTLS12, browser().Marshal())...)
	if f, err = Parse(warn); err != nil || f.Alert.Fatal() || f.ClientHello == nil {
		t.Fatalf("%+v %v", f, err)
	}
	// An alert after the switch to encryption cannot be read.
	enc := append(Records(TypeChangeCipherSpec, VersionTLS12, []byte{1}), Records(TypeAlert, VersionTLS12, make([]byte, 26))...)
	if f, err = Parse(enc); err != nil || f.Alert != nil || !f.Done {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err = Parse(Records(TypeAlert, VersionTLS12, []byte{2})); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestNotTLSAndMalformed(t *testing.T) {
	for _, b := range [][]byte{[]byte("GET / HTTP/1.1\r\n"), {0x16, 0x02, 0x00}, {0x16, 0x03, 0x09}, []byte("SSH-2.0-x")} {
		if _, err := Parse(b); !errors.Is(err, ErrNotTLS) {
			t.Errorf("%q: %v", b, err)
		}
	}
	if f, err := Parse(nil); err != nil || f.Records != 0 {
		t.Fatal(f, err)
	}
	if f, err := Parse([]byte{0x16, 0x03}); err != nil || f.Records != 0 {
		t.Fatal(f, err)
	}

	good := browser().Marshal()
	bad := func(m []byte) []byte { return Records(TypeHandshake, VersionTLS12, m) }
	cutExt := append([]byte(nil), good...)
	cutExt[108]-- // the length of the extensions
	noCiphers := (&ClientHello{Version: VersionTLS12}).Marshal()
	trailing := append(append([]byte(nil), (&ClientHello{Version: VersionTLS12, Ciphers: []uint16{1}, Extensions: []uint16{}}).Marshal()...), 0)
	trailing[3]++
	oddVersions := (&ClientHello{Version: VersionTLS12, Ciphers: []uint16{1}, Extensions: []uint16{ExtSupportedVersions}, Versions: []uint16{VersionTLS13}}).Marshal()
	oddVersions[len(oddVersions)-3] = 3
	oddVersions[len(oddVersions)-1] = 0
	for name, b := range map[string][]byte{
		"record type":    {0x16, 0x03, 0x03, 0x00, 0x01, 0x01, 0x18, 0x03, 0x03, 0x00, 0x00},
		"record size":    {0x17, 0x03, 0x03, 0xff, 0xff},
		"huge message":   bad([]byte{1, 0x7f, 0xff, 0xff}),
		"no ciphers":     bad(noCiphers),
		"extensions":     bad(cutExt),
		"trailing bytes": bad(trailing),
		"short hello":    bad(message(MsgClientHello, []byte{3, 3, 0})),
		"server hello":   bad(message(MsgServerHello, []byte{3, 3})),
		"server ext":     bad(append((&ServerHello{Version: VersionTLS12}).Marshal(), 0, 9)),
		"certificate":    bad(message(MsgCertificate, []byte{0, 0, 9, 0})),
		"versions list":  bad(oddVersions),
	} {
		if name == "server ext" {
			b = bad(message(MsgServerHello, append((&ServerHello{Version: VersionTLS12}).Marshal()[4:], 0, 9)))
		}
		if _, err := Parse(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Each extension with contents that do not add up.
	for _, ext := range []uint16{ExtServerName, ExtALPN, ExtKeyShare, ExtSupportedGroups} {
		var w writer
		w.u16(int(VersionTLS12))
		w.b = append(w.b, make([]byte, 32)...)
		w.u8(0)
		w.vec(2, list16([]uint16{0x1301}))
		w.vec(1, func(w *writer) { w.u8(0) })
		w.vec(2, func(w *writer) {
			w.u16(int(ext))
			w.vec(2, func(w *writer) { w.u16(9); w.u8(0) })
		})
		if _, err := Parse(bad(message(MsgClientHello, w.b))); !errors.Is(err, ErrMalformed) {
			t.Errorf("extension 0x%04x: %v", ext, err)
		}
	}
	var sw writer
	sw.u16(int(VersionTLS12))
	sw.b = append(sw.b, make([]byte, 32)...)
	sw.u8(0)
	sw.u16(0x1301)
	sw.u8(0)
	sw.vec(2, func(w *writer) { w.u16(ExtSupportedVersions); w.vec(2, func(w *writer) { w.u8(3) }) })
	if _, err := Parse(bad(message(MsgServerHello, sw.b))); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
}

func TestNames(t *testing.T) {
	for v, want := range map[uint16]string{VersionSSL30: "SSL 3.0", VersionTLS10: "TLS 1.0", VersionTLS11: "TLS 1.1", VersionTLS12: "TLS 1.2", VersionTLS13: "TLS 1.3", 2: "SSL 2.0", 0x7f1c: "0x7f1c"} {
		if got := VersionName(v); got != want {
			t.Errorf("%x: %s", v, got)
		}
	}
	for v, want := range map[uint16]bool{0x0a0a: true, 0xfafa: true, 0x1a2a: false, 0x1301: false, 0x0a1a: false} {
		if IsGREASE(v) != want {
			t.Errorf("%04x", v)
		}
	}
	if shareSize(0x0018) != 97 || shareSize(0x0017) != 65 || shareSize(0x0100) != 32 {
		t.Fatal("share sizes")
	}
}
