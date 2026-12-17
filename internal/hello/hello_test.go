package hello

import (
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
