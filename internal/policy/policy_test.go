package policy

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	browser = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	loader  = "t12i0703ht_a0ea1d4c4a6f_31e4b0d2d2b9"
	oldJA3  = "6734f37431670b3ab4292b8f60f29984"
)

var example = `# The office.
network 192.0.2.0/24 2001:db8:1::/64

client ` + browser + ` office browser   # comment
client ` + oldJA3 + ` scanner appliance
deny   ` + strings.ToUpper(loader[:1]) + loader[1:] + ` loader from the March incident

min-version 1.2
tls-ports 443 8443 443 993
expiry-warning 14d
`

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	want := &Policy{
		Source:        "site.policy",
		Networks:      []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")},
		Clients:       []Known{{browser, "office browser"}, {oldJA3, "scanner appliance"}},
		Denied:        []Known{{loader, "loader from the March incident"}},
		MinVersion:    0x0303,
		TLSPorts:      []uint16{443, 8443, 993},
		ExpiryWarning: 14 * 24 * time.Hour,
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got  %+v\nwant %+v", p, want)
	}
	if !p.Local(netip.MustParseAddr("::ffff:192.0.2.9")) || p.Local(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("Local")
	}
	if l, ok := p.Client("t13x", oldJA3); !ok || l != "scanner appliance" {
		t.Fatal(l)
	}
	if l, ok := p.Deny(loader, ""); !ok || l != "loader from the March incident" {
		t.Fatal(l)
	}
	if _, ok := p.Deny(browser, oldJA3); ok {
		t.Fatal("deny")
	}
	l := p.Limits()
	if l.MinVersion != 0x0303 || !reflect.DeepEqual(l.TLSPorts, []uint16{443, 8443, 993}) || l.ExpiryWarning != 14*24*time.Hour {
		t.Fatal(l)
	}
}

func TestLimitsDefault(t *testing.T) {
	var p *Policy
	if _, ok := p.Client(browser, ""); ok {
		t.Fatal("nil client")
	}
	if _, ok := p.Deny(browser, ""); ok {
		t.Fatal("nil deny")
	}
	l := p.Limits()
	if l.MinVersion != DefaultMinVersion || !reflect.DeepEqual(l.TLSPorts, DefaultTLSPorts) || l.ExpiryWarning != DefaultExpiryWarning {
		t.Fatal(l)
	}
	empty, err := Load(strings.NewReader("# nothing\n\n"), "empty")
	if err != nil || !reflect.DeepEqual(empty.Limits(), l) {
		t.Fatal(err)
	}
	if d, err := days("36h"); err != nil || d != 36*time.Hour {
		t.Fatal(d, err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestLoadErrors(t *testing.T) {
	for in, want := range map[string]string{
		"bogus 1":                           `x:1: unknown statement "bogus"`,
		"network":                           "x:1: network needs at least one prefix",
		"network 192.0.2.1/24":              "has host bits set; did you mean 192.0.2.0/24?",
		"network banana":                    `"banana" is not a prefix`,
		"network 192.0.2.0/24 192.0.2.0/24": "listed twice",
		"client " + browser:                 "client needs a fingerprint and a name",
		"deny abc x":                        `"abc" is neither a JA4`,
		"client t14d1516h2_8daaf6152771_e5627efa2ab1 x":    "neither a JA4",
		"client " + browser + " a\ndeny " + browser + " b": "x:2: fingerprint " + browser + " is listed twice",
		"min-version 1.4":                       "min-version takes 1.0, 1.1, 1.2 or 1.3",
		"min-version":                           "min-version takes one value",
		"tls-ports":                             "tls-ports needs at least one port",
		"tls-ports 70000":                       `"70000" is not a port`,
		"tls-ports 0":                           `"0" is not a port`,
		"expiry-warning 0d":                     "expiry-warning takes a number of days",
		"expiry-warning soon":                   "expiry-warning takes a number of days",
		"expiry-warning -1h":                    "expiry-warning takes a number of days",
		"\n\n" + strings.Repeat("x", maxLine+1): "x:3: line longer than",
	} {
		_, err := Load(strings.NewReader(in), "x")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %v, want %q", in, err, want)
		}
	}
	if _, err := Load(failReader{}, "x"); err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatal(err)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Format(&b, p, "Learned from a capture.\n\nCheck it."); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "# Learned from a capture.\n# Check it.\n\nnetwork 192.0.2.0/24") || !strings.Contains(b.String(), "expiry-warning 14d") {
		t.Fatal(b.String())
	}
	again, err := Load(&b, "site.policy")
	if err != nil || !reflect.DeepEqual(again, p) {
		t.Fatalf("%+v %v", again, err)
	}
	// A bare policy writes nothing but the comment; odd durations survive.
	b.Reset()
	if err := Format(&b, &Policy{ExpiryWarning: 36 * time.Hour, MinVersion: 0x0300}, ""); err != nil || b.String() != "\nexpiry-warning 36h0m0s\n" {
		t.Fatalf("%q %v", b.String(), err)
	}
	if VersionText(0x0304) != "1.3" || VersionText(0x0300) != "" {
		t.Fatal(VersionText(0x0304))
	}
	if !Fingerprint(browser) || !Fingerprint(oldJA3) || Fingerprint("t13d1516h2_8daaf6152771") {
		t.Fatal("Fingerprint")
	}
}
