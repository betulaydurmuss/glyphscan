// Package scan follows the TLS handshakes in a capture: it reassembles
// the start of every TCP connection, reads the ClientHello and the
// server's answer, fingerprints both, groups sessions by client
// fingerprint, client host and server, and raises findings.
package scan

import (
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/fingerprint"
	"github.com/betulaydurmuss/glyphscan/internal/hello"
	"github.com/betulaydurmuss/glyphscan/internal/packet"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
)

// Options tune the scanner. Zero values take the defaults.
type Options struct {
	Policy *policy.Policy
	// BeaconMin connections whose intervals vary by less than
	// BeaconJitter of their mean make a beacon.
	BeaconMin    int
	BeaconJitter float64
	// ChurnMin different fingerprints from one host make churn.
	ChurnMin int
	// RareMin client hosts must be seen before a fingerprint on one of
	// them only counts as rare.
	RareMin int
	// Limits on what is kept.
	MaxConns, MaxSessions, MaxFindings int
	// MaxSeconds bounds how far into a capture timelines reach.
	MaxSeconds int
}

func (o Options) withDefaults() Options {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.BeaconMin, 6)
	def(&o.ChurnMin, 5)
	def(&o.RareMin, 5)
	def(&o.MaxConns, 1<<16)
	def(&o.MaxSessions, 20000)
	def(&o.MaxFindings, 2048)
	def(&o.MaxSeconds, 600)
	if o.BeaconJitter <= 0 {
		o.BeaconJitter = 0.1
	}
	return o
}

const maxPending = 32

type seg struct {
	seq  uint32
	data []byte
}

// dir is one direction of a connection: the reassembled start of its
// byte stream and what it said.
type dir struct {
	base    uint32
	have    bool
	data    []byte
	pending []seg
	flight  hello.Flight
	err     error
	done    bool
	bytes   int
	packets int
}

// add puts a segment in place and reports whether the stream grew.
func (d *dir) add(seq uint32, b []byte) bool {
	if d.done || len(b) == 0 {
		return false
	}
	if !d.have {
		d.base, d.have = seq, true
	}
	grew := d.place(seq, b)
	for grew {
		moved := false
		for i := 0; i < len(d.pending); i++ {
			p := d.pending[i]
			off := int64(int32(p.seq - d.base)) //nolint:gosec // sequence arithmetic wraps on purpose
			if off <= int64(len(d.data)) {
				d.pending = slices.Delete(d.pending, i, i+1)
				i--
				if d.place(p.seq, p.data) {
					moved = true
				}
			}
		}
		if !moved {
			break
		}
	}
	return grew
}

func (d *dir) place(seq uint32, b []byte) bool {
	off := int64(int32(seq - d.base)) //nolint:gosec // sequence arithmetic wraps on purpose
	end := off + int64(len(b))
	have := int64(len(d.data))
	switch {
	case end <= have || off < 0 && end <= 0:
		return false
	case off > have:
		if off < hello.MaxFlight && len(d.pending) < maxPending {
			d.pending = append(d.pending, seg{seq, slices.Clone(b)})
		}
		return false
	}
	b = b[have-off:]
	if room := hello.MaxFlight - len(d.data); len(b) > room {
		b = b[:room]
	}
	d.data = append(d.data, b...)
	return len(b) > 0
}

// parse reads what the stream holds so far.
func (d *dir) parse() {
	f, err := hello.Parse(d.data)
	d.flight = f
	if err != nil {
		d.err, d.done = err, true
	}
	if f.Done || len(d.data) >= hello.MaxFlight {
		d.done = true
	}
	if d.done {
		d.data, d.pending = nil, nil
	}
}

// conn is one TCP connection.
type conn struct {
	ends        [2]netip.AddrPort
	dirs        [2]dir
	client      int // index into ends, -1 while unknown
	first, last time.Time
	rst         bool
	fin         bool
	notTLS      bool
	sess        *session
}

// session is a TLS connection: one with a readable ClientHello.
type session struct {
	idx            int
	conn           *conn
	client, server netip.AddrPort
	start, last    time.Time
	hello          *hello.ClientHello
	fp             fingerprint.Client
	sh             *hello.ServerHello
	sfp            fingerprint.Server
	certs          []*x509.Certificate
	certErr        bool
	alert          *hello.Alert
	alertFrom      int // 0 client, 1 server
	serverAt       time.Time
}

// Scanner follows the TLS handshakes of a capture. It is not safe for
// concurrent use.
type Scanner struct {
	opts   Options
	limits policy.Limits
	conns  map[[2]netip.AddrPort]*conn
	sess   []*session
	start  time.Time
	end    time.Time
	frames int
	bytes  int
	tls    int
	// malformed counts unreadable streams by sending address.
	malformed map[netip.Addr]int
	malAt     map[netip.Addr][2]time.Time
	dropped   int
}

// New returns an empty scanner.
func New(opt Options) *Scanner {
	opt = opt.withDefaults()
	return &Scanner{
		opts:      opt,
		limits:    opt.Policy.Limits(),
		conns:     map[[2]netip.AddrPort]*conn{},
		malformed: map[netip.Addr]int{},
		malAt:     map[netip.Addr][2]time.Time{},
	}
}

func key(a, b netip.AddrPort) [2]netip.AddrPort {
	if a.Compare(b) > 0 {
		a, b = b, a
	}
	return [2]netip.AddrPort{a, b}
}

// Add reads one TCP segment.
func (s *Scanner) Add(p packet.Packet, ts time.Time) {
	if s.start.IsZero() || ts.Before(s.start) {
		s.start = ts
	}
	if ts.After(s.end) {
		s.end = ts
	}
	s.frames++
	src := netip.AddrPortFrom(p.Src.Unmap(), p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst.Unmap(), p.DstPort)
	k := key(src, dst)
	c := s.conns[k]
	syn := p.Flags.Has(packet.SYN) && !p.Flags.Has(packet.ACK)
	if c != nil && syn && (c.sess != nil || c.dirs[0].bytes+c.dirs[1].bytes > 0) {
		// The four-tuple is used again for a new connection.
		c = nil
	}
	if c == nil {
		if len(s.conns) >= s.opts.MaxConns {
			s.dropped++
			return
		}
		c = &conn{ends: k, client: -1, first: ts}
		s.conns[k] = c
	}
	c.last = ts
	i := 0
	if src != c.ends[0] {
		i = 1
	}
	d := &c.dirs[i]
	d.packets++
	d.bytes += p.Len
	switch {
	case syn:
		c.client = i
		d.base, d.have = p.Seq+1, true
	case p.Flags.Has(packet.SYN | packet.ACK):
		d.base, d.have = p.Seq+1, true
		if c.client < 0 {
			c.client = 1 - i
		}
	}
	if p.Flags.Has(packet.RST) {
		c.rst = true
	}
	if p.Flags.Has(packet.FIN) {
		c.fin = true
	}
	if c.sess != nil {
		c.sess.last = ts
		s.tls++
		s.bytes += p.Len
	}
	if c.notTLS || len(p.Payload) == 0 || p.Cut() && len(p.Payload) == 0 {
		return
	}
	if !d.add(p.Seq, p.Payload) {
		return
	}
	d.parse()
	if errors.Is(d.err, hello.ErrNotTLS) && c.sess == nil {
		c.notTLS = true
		c.dirs = [2]dir{}
		return
	}
	if errors.Is(d.err, hello.ErrMalformed) {
		s.malformed[src.Addr()]++
		at := s.malAt[src.Addr()]
		if at[0].IsZero() {
			at[0] = ts
		}
		at[1] = ts
		s.malAt[src.Addr()] = at
	}
	s.read(c, i, ts)
}

// read takes what a direction said into the session.
func (s *Scanner) read(c *conn, i int, ts time.Time) {
	f := &c.dirs[i].flight
	if c.sess == nil && f.ClientHello != nil {
		if len(s.sess) >= s.opts.MaxSessions {
			s.dropped++
			c.notTLS = true
			return
		}
		c.client = i
		start := c.first
		sess := &session{
			idx: len(s.sess) + 1, conn: c, client: c.ends[i], server: c.ends[1-i],
			start: start, last: ts, hello: f.ClientHello, fp: fingerprint.Of(f.ClientHello), alertFrom: -1,
		}
		c.sess = sess
		s.sess = append(s.sess, sess)
		s.tls += c.dirs[0].packets + c.dirs[1].packets
		s.bytes += c.dirs[0].bytes + c.dirs[1].bytes
	}
	sess := c.sess
	if sess == nil {
		return
	}
	if i != c.client && f.ServerHello != nil && (sess.sh == nil || sess.sh.Retry && !f.ServerHello.Retry) {
		sess.sh = f.ServerHello
		sess.sfp = fingerprint.OfServer(f.ServerHello)
		sess.serverAt = ts
	}
	if i != c.client && len(f.Certificates) > 0 && sess.certs == nil {
		for _, der := range f.Certificates {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				sess.certErr = true
				break
			}
			sess.certs = append(sess.certs, cert)
		}
	}
	if f.Alert != nil && sess.alert == nil {
		sess.alert = f.Alert
		sess.alertFrom = 0
		if i != c.client {
			sess.alertFrom = 1
		}
	}
}
