package fingerprint

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/betulaydurmuss/glyphscan/internal/hello"
)

// reference is the ClientHello of the worked example in the JA4
// specification, with GREASE added where a browser would put it.
func reference() *hello.ClientHello {
	return &hello.ClientHello{
		Version: hello.VersionTLS12,
		Ciphers: []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x0a0a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b,
			0x001b, 0x4469, 0x1a1a, 0x0015},
		ServerName:   "example.org",
		ALPN:         []string{"h2", "http/1.1"},
		Versions:     []uint16{0x5a5a, hello.VersionTLS13, hello.VersionTLS12},
		Groups:       []uint16{0x3a3a, 0x001d, 0x0017, 0x0018},
		PointFormats: []uint8{0},
		SigAlgs:      []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
}

func TestJA4Reference(t *testing.T) {
	f := Of(reference())
	if f.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal(f.JA4)
	}
	want := "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
	if f.JA4Raw != want {
		t.Fatal(f.JA4Raw)
	}
	if f.JA3Raw != "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0" {
		t.Fatal(f.JA3Raw)
	}
	if len(f.JA3) != 32 || f.JA3 != Of(reference()).JA3 {
		t.Fatal(f.JA3)
	}
}

func TestShuffledExtensions(t *testing.T) {
	// A browser that shuffles its extensions keeps its JA4 and changes
	// its JA3.
	c := reference()
	base := Of(c)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a test shuffle
	ja3 := map[string]bool{}
	for range 20 {
		s := *c
		s.Extensions = slices.Clone(c.Extensions)
		r.Shuffle(len(s.Extensions), func(i, j int) { s.Extensions[i], s.Extensions[j] = s.Extensions[j], s.Extensions[i] })
		f := Of(&s)
		if f.JA4 != base.JA4 {
			t.Fatal(f.JA4)
		}
		ja3[f.JA3] = true
	}
	if len(ja3) < 15 {
		t.Fatal(len(ja3))
	}
}

func TestJA4Parts(t *testing.T) {
	// An old client: no SNI, no ALPN, no extensions at all.
	old := &hello.ClientHello{Version: hello.VersionTLS10, Ciphers: []uint16{0x0005, 0x000a}}
	f := Of(old)
	if f.JA4 != "t10i020000_"+hash12("0005,000a")+"_000000000000" || f.JA3Raw != "769,5-10,,," {
		t.Fatal(f.JA4, f.JA3Raw)
	}
	// Extensions but no signature algorithms: no underscore in part c.
	c := &hello.ClientHello{Version: hello.VersionTLS12, Ciphers: []uint16{0xc02f}, Extensions: []uint16{0x000a, 0x0000}, ALPN: []string{"\x01x"}}
	if f := Of(c); f.JA4 != "t12d010208_"+hash12("c02f")+"_"+hash12("000a") {
		t.Fatal(f.JA4)
	}
	// Only SNI and ALPN: part c hashes nothing.
	c = &hello.ClientHello{Version: hello.VersionSSL30, Ciphers: []uint16{0x2f}, Extensions: []uint16{0, 0x10}, SigAlgs: []uint16{0x0401}, ALPN: []string{"h"}}
	if f := Of(c); f.JA4 != "ts3d0102hh_"+hash12("002f")+"_000000000000" {
		t.Fatal(f.JA4)
	}
	for v, want := range map[uint16]string{hello.VersionTLS11: "11", 2: "s2", 0x7f00: "00"} {
		if Version(v) != want {
			t.Error(v)
		}
	}
	if alpn("x\x00") != "70" || count(130) != "99" {
		t.Fatal(alpn("x\x00"), count(130))
	}
}

func TestServer(t *testing.T) {
	s13 := &hello.ServerHello{Version: hello.VersionTLS12, Cipher: 0x1301, Extensions: []uint16{0x0033, 0x002b}, Selected: hello.VersionTLS13}
	f := OfServer(s13)
	if f.JA4S != "t130200_1301_234ea6891581" || f.JA3SRaw != "771,4865,51-43" || len(f.JA3S) != 32 {
		t.Fatal(f)
	}
	s12 := &hello.ServerHello{Version: hello.VersionTLS12, Cipher: 0xc030, Extensions: []uint16{0xff01, 0x000b, 0x0010}, ALPN: "http/1.1"}
	if f := OfServer(s12); f.JA4S != "t1203h1_c030_"+hash12("ff01,000b,0010") {
		t.Fatal(f.JA4S)
	}
	if f := OfServer(&hello.ServerHello{Version: hello.VersionTLS10, Cipher: 5}); f.JA4S != "t100000_0005_000000000000" || f.JA3SRaw != "769,5," {
		t.Fatal(f)
	}
}

func TestSuites(t *testing.T) {
	for v, want := range map[uint16]string{
		0x0001: "no encryption", 0x0003: "export grade, breakable in hours", 0x001b: "no authentication",
		0xc011: "RC4, broken", 0x0009: "56-bit or weaker cipher", 0x000a: "3DES, open to Sweet32",
		0x1301: "", 0xc02f: "", 0x00ff: "", 0x5600: "", 0x7777: "",
	} {
		if got := Weak(v); got != want {
			t.Errorf("%04x: %q", v, got)
		}
	}
	if SuiteName(0x1301) != "TLS_AES_128_GCM_SHA256" || SuiteName(0x7777) != "0x7777" || SuiteName(0xdada) != "GREASE" {
		t.Fatal(SuiteName(0x7777))
	}
	if !Forward(0x1302) || !Forward(0xc02f) || !Forward(0x009e) || Forward(0x009c) || Forward(0x0034) {
		t.Fatal("forward secrecy")
	}
}
