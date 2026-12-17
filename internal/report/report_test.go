package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/capture"
	"github.com/betulaydurmuss/glyphscan/internal/demo"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
	"github.com/betulaydurmuss/glyphscan/internal/scan"
)

var (
	demoView capture.View
	demoCap  *capture.Capture
)

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		c := capture.New("1", "demo.pcap", "demo.pcap", scan.Options{Policy: p})
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

const loaderJA4 = "t12i070500_86b16ec9ee9c_3883367850d7"

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: scan.Bad}); len(got) != 6 || got[len(got)-1].Level != scan.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Level: scan.Warn}); len(got) != 49 {
		t.Fatal(len(got))
	}
	if got := Pick(fs, Options{Code: "old-version-chosen"}); len(got) != 2 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(),
		"demo.pcap  ethernet  8708 frames over 9m57s, policy demo.policy: denied software, broken TLS or interception",
		"312 sessions (306 established, 6 failed) from 16 clients to 12 servers; 14 fingerprints, 10 server names",
		"agreed: TLS 1.0 4, TLS 1.2 180, TLS 1.3 122; 2 unreadable",
		"network 192.0.2.0/24",
		"findings: 6 bad, 43 warn, 7 info",
		"LEVEL  FINDING",
		"loader from the March incident "+loaderJA4,
		"bank.example.com")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: scan.Bad}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  scan.Summary   `json:"summary"`
		Findings []scan.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Findings) != 6 || j.Summary.Sessions != 312 {
		t.Fatal(err, j.Summary)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "interception"}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# TLS audit: demo.pcap", "no policy", "## Client software", "| JA4 | Software |", "office browser (policy)",
		"## Servers", "| 192.0.2.40:443 (inside) |", "### bad:", "*What to do:*")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "no-sni", Level: scan.Bad}); err != nil || !strings.Contains(b.String(), "None.") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(err, b.String())
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		s    scan.Summary
		want string
	}{
		{scan.Summary{Bad: 1, Warn: 2}, "denied software, broken TLS or interception"},
		{scan.Summary{Warn: 1}, "needs attention"},
		{scan.Summary{Info: 3}, "clean"},
		{scan.Summary{}, "clean"},
	} {
		if got := Verdict(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	if Worst(scan.Summary{Info: 1}) != scan.Info || Worst(scan.Summary{}) != "" {
		t.Fatal("worst")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	for name, fn := range map[string]func(string) (string, error){
		"sessions": func(f string) (string, error) {
			var b bytes.Buffer
			err := Sessions(&b, v.Sessions, f)
			return b.String(), err
		},
		"fingerprints": func(f string) (string, error) {
			var b bytes.Buffer
			err := Fingerprints(&b, v.Fingerprints, f)
			return b.String(), err
		},
		"clients": func(f string) (string, error) {
			var b bytes.Buffer
			err := Clients(&b, v.Clients, f)
			return b.String(), err
		},
		"servers": func(f string) (string, error) {
			var b bytes.Buffer
			err := Servers(&b, v.Servers, f)
			return b.String(), err
		},
		"checks": func(f string) (string, error) {
			var b bytes.Buffer
			err := Checks(&b, f)
			return b.String(), err
		},
	} {
		want := map[string][]string{
			"sessions":     {"SESSION", "portal.example.org", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "refused by server ("},
			"fingerprints": {"JA4", "loader from the March incident (denied)", "office browser (policy)", "SSL 3.0"},
			"clients":      {"CLIENT", "192.0.2.27", "loader from the March incident"},
			"servers":      {"SERVER", "192.0.2.40:443 (inside)", "printer.example.org, until 2026-10-15, self-signed", "203.0.113.77:4444"},
			"checks":       {"LEVEL", "denied-fingerprint", "policy"},
		}[name]
		out, err := fn(Table)
		if err != nil {
			t.Fatal(err)
		}
		contains(t, out, want...)
		if out, err := fn(Markdown); err != nil || !strings.HasPrefix(out, "| ") && !strings.HasPrefix(out, "## ") {
			t.Errorf("%s markdown: %v\n%s", name, err, out)
		}
		out, err = fn(JSON)
		if err != nil || !json.Valid([]byte(out)) {
			t.Errorf("%s json: %v", name, err)
		}
		if _, err := fn("xml"); err == nil {
			t.Errorf("%s: bad format accepted", name)
		}
	}
	var b bytes.Buffer
	if err := Checks(&b, Markdown); err != nil || !strings.Contains(b.String(), "## denied-fingerprint (bad, needs a policy)") {
		t.Fatal(err, b.String())
	}
}

func TestDetailPages(t *testing.T) {
	view(t)
	s, ok := demoCap.Session("s1")
	if !ok {
		t.Fatal("no session")
	}
	var b bytes.Buffer
	if err := SessionDetail(&b, s, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "session s1", "192.0.2.24:52282 (office browser)", "offered      TLS 1.3, ALPN h2 http/1.1",
		"JA4S         t1204h2_c02f_f3eda57a875c", "CIPHER SUITES", "0x7a7a  GREASE", "KEY SHARES", "SERVER HELLO",
		"cipher      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n", "CERTIFICATES", "Example Trust CA", "FINDINGS\nNone.")
	b.Reset()
	if err := SessionDetail(&b, s, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Session s1", "## Cipher suites", "| 0x1301 | TLS\\_AES\\_128\\_GCM\\_SHA256 | - |")
	var refused scan.SessionDetail
	for _, x := range demoView.Sessions {
		if x.State == "refused by server" {
			refused, _ = demoCap.Session(x.ID)
			break
		}
	}
	b.Reset()
	if err := SessionDetail(&b, refused, Table); err != nil || strings.Contains(b.String(), "SERVER HELLO") || !strings.Contains(b.String(), "refused by server (") {
		t.Fatal(err, b.String())
	}

	f, _ := demoCap.Fingerprint(loaderJA4)
	b.Reset()
	if err := FingerprintDetail(&b, f, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "fingerprint "+loaderJA4, "denied by the policy", "13 sessions from 1 host", "HOSTS", "192.0.2.27", "bad   denied-fingerprint")
	b.Reset()
	if err := FingerprintDetail(&b, f, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Fingerprint "+strings.ReplaceAll(loaderJA4, "_", "\\_"), "## Hosts", "- **bad**")

	c, _ := demoCap.Client(netip.MustParseAddr("192.0.2.27"))
	b.Reset()
	if err := ClientDetail(&b, c, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "client 192.0.2.27", "inside the network", "27, 0 failed, to 5 servers", "SOFTWARE", "DESTINATIONS", "beaconing")

	srv, _ := demoCap.Server(netip.MustParseAddrPort("192.0.2.40:443"))
	b.Reset()
	if err := ServerDetail(&b, srv, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "server 192.0.2.40:443", "inside the network", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "CERTIFICATES", "printer.example.org", "expired-certificate")
	out, _ := demoCap.Server(netip.MustParseAddrPort("203.0.113.10:443"))
	b.Reset()
	if err := ServerDetail(&b, out, Markdown); err != nil || !strings.Contains(b.String(), "outside the network") || strings.Contains(b.String(), "## Certificates") {
		t.Fatal(err, b.String())
	}
	for _, fn := range []func() error{
		func() error { return SessionDetail(&b, s, JSON) },
		func() error { return FingerprintDetail(&b, f, JSON) },
		func() error { return ClientDetail(&b, c, JSON) },
		func() error { return ServerDetail(&b, srv, JSON) },
	} {
		b.Reset()
		if err := fn(); err != nil || !json.Valid(b.Bytes()) {
			t.Fatal(err)
		}
	}
	if SessionDetail(&b, s, "xml") == nil || FingerprintDetail(&b, f, "xml") == nil || ClientDetail(&b, c, "xml") == nil || ServerDetail(&b, srv, "xml") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "host") != "3 hosts" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b +1" || orDash("") != "-" || secs(0) != "-" || paren("") != "" || paren("x") != "(x)" {
		t.Fatal("list")
	}
	if size(12) != "12 B" || size(2048) != "2.0 KB" || size(3<<20) != "3.0 MB" || certLine(nil) != "-" {
		t.Fatal("size")
	}
	if subject(scan.Finding{Kind: scan.KindNet, Subject: "network", Label: "office"}) != "office" || subject(scan.Finding{Subject: "x"}) != "x" {
		t.Fatal("subject")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
