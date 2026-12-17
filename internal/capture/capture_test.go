package capture

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/demo"
	"github.com/betulaydurmuss/glyphscan/internal/packet"
	"github.com/betulaydurmuss/glyphscan/internal/pcap"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
	"github.com/betulaydurmuss/glyphscan/internal/scan"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func demoOptions(t *testing.T) scan.Options {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	return scan.Options{Policy: p}
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), demoFile(t)); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcap" || v.Info.Link != "ethernet" || v.Info.Frames != len(demo.Frames()) || len(v.Info.Skipped) != 0 {
		t.Fatalf("info %+v", v.Info)
	}
	if len(v.Sessions) != v.Summary.Sessions || len(v.Fingerprints) != v.Summary.Fingerprints || len(v.Clients) != v.Summary.Clients ||
		len(v.Servers) != v.Summary.Servers || len(v.Findings) == 0 || len(v.Activity.Hellos) == 0 {
		t.Fatalf("summary %+v", v.Summary)
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Sessions[0] != &v.Sessions[0] {
		t.Fatal("view not cached between calls")
	}
	cl, ok := c.Client(netip.MustParseAddr("192.0.2.27"))
	if !ok || cl.Worst != scan.Bad || len(cl.Beats) < 13 {
		t.Fatalf("client %+v", cl.Client)
	}
	if _, ok := c.Client(netip.MustParseAddr("192.0.2.250")); ok {
		t.Fatal("unknown client")
	}
	sd, ok := c.Session(v.Sessions[0].ID)
	if !ok || len(sd.Hello.Ciphers) == 0 {
		t.Fatalf("session %+v", sd.Session)
	}
	fd, ok := c.Fingerprint(v.Fingerprints[0].JA4)
	if !ok || len(fd.Hosts) == 0 {
		t.Fatalf("fingerprint %+v", fd.Fingerprint)
	}
	srv, ok := c.Server(netip.MustParseAddrPort(v.Servers[0].Addr))
	if !ok || len(srv.Recent) == 0 {
		t.Fatalf("server %+v", srv.Server)
	}
	d := c.Learn()
	if len(d.Policy.Clients) == 0 || len(d.Skipped) == 0 {
		t.Fatal(d)
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 || s.Policy() == nil {
		t.Fatal("set lookup")
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", scan.Options{})
	src, dst := netip.MustParseAddrPort("192.0.2.10:51000"), netip.MustParseAddrPort("203.0.113.5:443")
	good := packet.Ethernet(packet.Segment{Src: src, Dst: dst, Flags: packet.SYN})
	frag := packet.Ethernet(packet.Segment{Src: src, Dst: dst, Payload: []byte{1}})
	frag[14+6] = 0x00
	frag[14+7] = 0x10
	udp := append([]byte(nil), good...)
	udp[14+9] = 17
	for i, p := range []pcap.Packet{
		{Data: good, Link: pcap.LinkEthernet},
		{Data: frag, Link: pcap.LinkEthernet},
		{Data: udp, Link: pcap.LinkEthernet},
		{Data: good[:20], Link: pcap.LinkEthernet},
		{Data: good, Link: pcap.LinkType(105)},
	} {
		p.Time = time.Unix(int64(i+1), 0)
		p.OrigLen = len(p.Data)
		c.Add(p)
	}
	in := c.Info()
	if in.Frames != 5 || in.Skipped["fragment"] != 1 || in.Skipped["not-tcp"] != 1 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Link != "ethernet" {
		t.Fatalf("%+v", in)
	}
	if v := c.View(); v.Summary.Frames != 1 || v.Summary.Sessions != 0 {
		t.Fatalf("%+v", v.Summary)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", scan.Options{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry"))); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", scan.Options{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2])); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Frames == 0 {
		t.Fatal("frames before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet(scan.Options{})
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a")
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("live", "demo")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 400, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for {
		v := c.View()
		for _, x := range v.Clients {
			c.Client(netip.MustParseAddr(x.Addr))
		}
		for _, x := range v.Servers {
			c.Server(netip.MustParseAddrPort(x.Addr))
		}
		for _, x := range v.Fingerprints {
			c.Fingerprint(x.JA4)
		}
		if len(v.Sessions) > 0 {
			c.Session(v.Sessions[len(v.Sessions)-1].ID)
		}
		c.Learn()
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
