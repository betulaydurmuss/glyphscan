package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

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
