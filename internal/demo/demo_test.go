package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/hello"
	"github.com/betulaydurmuss/glyphscan/internal/packet"
	"github.com/betulaydurmuss/glyphscan/internal/pcap"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
	"github.com/betulaydurmuss/glyphscan/internal/scan"
)

func run(t *testing.T, withPolicy bool) *scan.Scanner {
	t.Helper()
	var o scan.Options
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	s := scan.New(o)
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		s.Add(p, Start.Add(f.At))
	}
	return s
}

func found(s *scan.Scanner) map[string][]string {
	m := map[string][]string{}
	for _, f := range s.Findings() {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	return m
}

func TestEveryCheckIsFound(t *testing.T) {
	s := run(t, true)
	got := found(s)
	for _, c := range scan.Checks {
		if len(got[c.Code]) == 0 {
			t.Errorf("%s not found", c.Code)
		}
	}
	callHomeJA4 := ja4(loader())
	for code, want := range map[string]string{
		"denied-fingerprint":  callHomeJA4,
		"weak-cipher-chosen":  "192.0.2.40:443",
		"expired-certificate": "192.0.2.40:443",
		"interception":        "bank.example.com",
		"beaconing":           "192.0.2.27",
		"cert-name-mismatch":  "198.51.100.30:443",
		"expiring-soon":       "198.51.100.25:993",
		"odd-port":            "203.0.113.77:4444",
		"no-forward-secrecy":  "192.0.2.12:443",
		"fingerprint-churn":   "192.0.2.66",
		"malformed":           "192.0.2.35",
		"sni-ip-literal":      "192.0.2.29",
		"ech-in-use":          ja4(browserB("x")),
	} {
		if !slices.Contains(got[code], want) {
			t.Errorf("%s: %v, want %s", code, got[code], want)
		}
	}
	if !slices.Equal(got["self-signed"], []string{"198.51.100.66:443", "192.0.2.40:443"}) {
		t.Error(got["self-signed"])
	}
	// The software the policy names is never unknown or rare.
	for _, fp := range []string{ja4(browserB("x")), ja4(mailClient("x")), ja4(updater("x"))} {
		if slices.Contains(got["unknown-client"], fp) || slices.Contains(got["rare-fingerprint"], fp) {
			t.Error(fp)
		}
	}
}

func TestPicture(t *testing.T) {
	s := run(t, true)
	sum := s.Summary()
	if sum.Sessions < 250 || sum.Failed != 6 || sum.Clients != 16 || sum.Fingerprints != 14 || sum.Malformed != 2 ||
		sum.Versions["TLS 1.0"] != 4 || sum.Bad != 6 || sum.Dropped != 0 || sum.Duration < 590 {
		t.Fatalf("%+v", sum)
	}
	// The browser that shuffles its extensions has one JA4 and a JA3 for
	// almost every session.
	fps := s.Fingerprints()
	var office scan.Fingerprint
	for _, f := range fps {
		if f.Label == "office browser" {
			office = f
		}
	}
	if office.Sessions < 100 || len(office.JA3) < office.Sessions*9/10 || len(office.Clients) != 11 || office.Policy != "client" {
		t.Fatalf("%+v", office)
	}
	if fps[0].Worst != scan.Bad || fps[0].Label != "loader from the March incident" {
		t.Fatalf("%+v", fps[0])
	}
	cl := s.Clients()
	if cl[0].Worst != scan.Bad || !cl[0].Local {
		t.Fatalf("%+v", cl[0])
	}
	sv := s.Servers()
	if sv[0].Worst != scan.Bad || sv[0].Certificate == nil {
		t.Fatalf("%+v", sv[0])
	}
	d, ok := s.Server(netip.MustParseAddrPort("192.0.2.40:443"))
	if !ok || len(d.Chain) != 1 || !d.Chain[0].SelfSigned || d.Chain[0].NotAfter.After(Start) {
		t.Fatalf("%+v", d)
	}
	c, ok := s.Client(netip.MustParseAddr("192.0.2.27"))
	if !ok || len(c.Beats) < 13 {
		t.Fatalf("%+v", c)
	}
	if a := s.Activity(); a.Step != 1 || len(a.Hellos) < 590 {
		t.Fatalf("%+v", a.Step)
	}
}

func TestWithoutPolicy(t *testing.T) {
	s := run(t, false)
	got := found(s)
	for _, code := range []string{"denied-fingerprint", "unknown-client"} {
		if len(got[code]) != 0 {
			t.Errorf("%s without a policy: %v", code, got[code])
		}
	}
	// TLS 1.2 is the oldest version allowed by default, and port 4444 is
	// not a TLS port.
	for _, code := range []string{"old-version-chosen", "odd-port", "beaconing", "interception", "rare-fingerprint"} {
		if len(got[code]) == 0 {
			t.Errorf("%s not found without a policy", code)
		}
	}
	d := s.Learn()
	if len(d.Policy.Networks) != 1 || d.Policy.Networks[0].String() != "192.0.2.0/24" || d.Policy.MinVersion != 0 {
		t.Fatalf("%+v", d.Policy)
	}
	labels := map[string]bool{}
	for _, k := range d.Policy.Clients {
		labels[k.Fingerprint] = true
	}
	if !labels[ja4(browserB("x"))] || !labels[ja4(mailClient("x"))] || labels[ja4(loader())] || labels[ja4(legacy(false))] {
		t.Fatalf("%+v", d.Policy.Clients)
	}
	var b strings.Builder
	if err := policy.Format(&b, d.Policy, "draft"); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(strings.NewReader(b.String()), "draft"); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyNamesTheDemo(t *testing.T) {
	p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Clients) != 4 || len(p.Denied) != 1 || p.MinVersion != hello.VersionTLS12 {
		t.Fatalf("%+v", p)
	}
	if l, ok := p.Client(ja4((&gen{rng: rand.New(rand.NewPCG(7, 7))}).browserA("y")), ""); !ok || l != "office browser" {
		t.Fatal(l)
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 5000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not sorted")
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatal("outside the capture", a[i].At)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != pcap.LinkEthernet || count == 0 && !p.Time.Equal(Start.Add(Frames()[0].At)) {
			t.Fatalf("%+v", p)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
	if _, err := WritePcap(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1000, func(pcap.Packet) {
			n++
			if n == 50 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replay did not stop")
	}
	if n < 50 || n > 8000 {
		t.Fatal(n)
	}
	m := 0
	Replay(context.Background(), 1e9, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
	// Speed 0 means real time; a cancelled replay returns at once.
	Replay(ctx, 0, func(pcap.Packet) { t.Fatal("frame after cancel") })
}
