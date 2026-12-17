package policy

import (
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
