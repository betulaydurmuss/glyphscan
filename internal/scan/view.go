package scan

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/fingerprint"
	"github.com/betulaydurmuss/glyphscan/internal/hello"
)

// Finding is one problem, about one subject.
type Finding struct {
	Code    string    `json:"code"`
	Level   string    `json:"level"`
	Title   string    `json:"title"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Label   string    `json:"label"`
	Detail  string    `json:"detail"`
	Hosts   []string  `json:"hosts"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Summary is the capture in numbers.
type Summary struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Duration float64   `json:"duration"`
	// Frames counts TCP segments, TLSFrames those of TLS connections.
	Frames       int            `json:"frames"`
	TLSFrames    int            `json:"tlsFrames"`
	Bytes        int            `json:"bytes"`
	Sessions     int            `json:"sessions"`
	Established  int            `json:"established"`
	Failed       int            `json:"failed"`
	Fingerprints int            `json:"fingerprints"`
	Clients      int            `json:"clients"`
	Servers      int            `json:"servers"`
	Names        int            `json:"names"`
	Versions     map[string]int `json:"versions"`
	Malformed    int            `json:"malformed"`
	Dropped      int            `json:"dropped"`
	Networks     []string       `json:"networks"`
	Bad          int            `json:"bad"`
	Warn         int            `json:"warn"`
	Info         int            `json:"info"`
}

// Session is one TLS connection.
type Session struct {
	ID          string    `json:"id"`
	Client      string    `json:"client"`
	Server      string    `json:"server"`
	ServerName  string    `json:"serverName"`
	Label       string    `json:"label"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	Duration    float64   `json:"duration"`
	State       string    `json:"state"`
	Alert       string    `json:"alert,omitempty"`
	JA4         string    `json:"ja4"`
	JA3         string    `json:"ja3"`
	JA4S        string    `json:"ja4s,omitempty"`
	JA3S        string    `json:"ja3s,omitempty"`
	Offered     string    `json:"offered"`
	Version     string    `json:"version,omitempty"`
	Cipher      string    `json:"cipher,omitempty"`
	ALPN        string    `json:"alpn,omitempty"`
	Up          int       `json:"up"`
	Down        int       `json:"down"`
	Certificate *Cert     `json:"certificate,omitempty"`
	Worst       string    `json:"worst"`
}

// Fingerprint is every session that sent one JA4.
type Fingerprint struct {
	JA4    string   `json:"ja4"`
	JA4Raw string   `json:"ja4Raw"`
	JA3    []string `json:"ja3"`
	Label  string   `json:"label"`
	// Policy is "client" or "denied" when the policy names the
	// fingerprint.
	Policy     string    `json:"policy,omitempty"`
	Family     string    `json:"family"`
	Version    string    `json:"version"`
	Ciphers    int       `json:"ciphers"`
	Extensions int       `json:"extensions"`
	ALPN       []string  `json:"alpn"`
	GREASE     bool      `json:"grease"`
	Weak       []string  `json:"weak"`
	Clients    []string  `json:"clients"`
	Servers    int       `json:"servers"`
	Names      []string  `json:"names"`
	Sessions   int       `json:"sessions"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Worst      string    `json:"worst"`
}

// Client is a host that started TLS sessions.
type Client struct {
	Addr         string    `json:"addr"`
	Label        string    `json:"label"`
	Local        bool      `json:"local"`
	Fingerprints []string  `json:"fingerprints"`
	Sessions     int       `json:"sessions"`
	Failed       int       `json:"failed"`
	Servers      int       `json:"servers"`
	Names        []string  `json:"names"`
	First        time.Time `json:"first"`
	Last         time.Time `json:"last"`
	Worst        string    `json:"worst"`
}

// Server is an address and port that answered TLS.
type Server struct {
	Addr        string    `json:"addr"`
	Local       bool      `json:"local"`
	Names       []string  `json:"names"`
	Versions    []string  `json:"versions"`
	Ciphers     []string  `json:"ciphers"`
	JA4S        []string  `json:"ja4s"`
	Certificate *Cert     `json:"certificate,omitempty"`
	Sessions    int       `json:"sessions"`
	Clients     int       `json:"clients"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	Worst       string    `json:"worst"`
}

// Activity is the capture over time.
type Activity struct {
	Start  time.Time `json:"start"`
	Step   float64   `json:"step"`
	Hellos []int     `json:"hellos"`
	Failed []int     `json:"failed"`
	Bytes  []int     `json:"bytes"`
}

// Item is one entry of a list in a hello: its code, name and a note.
type Item struct {
	Code string `json:"code"`
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
}

// HelloView is a ClientHello written out.
type HelloView struct {
	Version     string   `json:"version"`
	Versions    []Item   `json:"versions"`
	Ciphers     []Item   `json:"ciphers"`
	Extensions  []Item   `json:"extensions"`
	Groups      []Item   `json:"groups"`
	SigAlgs     []Item   `json:"sigAlgs"`
	KeyShares   []Item   `json:"keyShares"`
	ALPN        []string `json:"alpn"`
	ServerName  string   `json:"serverName"`
	Compression []int    `json:"compression"`
}

// ServerHelloView is a ServerHello written out.
type ServerHelloView struct {
	Version    string `json:"version"`
	Cipher     Item   `json:"cipher"`
	Extensions []Item `json:"extensions"`
	ALPN       string `json:"alpn,omitempty"`
	Retry      bool   `json:"retry"`
}

// SessionDetail is one session in full.
type SessionDetail struct {
	Session
	JA4Raw   string           `json:"ja4Raw"`
	JA3Raw   string           `json:"ja3Raw"`
	JA3SRaw  string           `json:"ja3sRaw,omitempty"`
	Hello    HelloView        `json:"hello"`
	Reply    *ServerHelloView `json:"serverHello,omitempty"`
	Chain    []Cert           `json:"chain"`
	Setup    float64          `json:"setup"`
	Findings []Finding        `json:"findings"`
}

// Use is how often one host used one fingerprint.
type Use struct {
	Key      string    `json:"key"`
	Label    string    `json:"label"`
	Sessions int       `json:"sessions"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

// FingerprintDetail is one fingerprint in full.
type FingerprintDetail struct {
	Fingerprint
	Hello    HelloView `json:"hello"`
	Hosts    []Use     `json:"hosts"`
	Targets  []Use     `json:"targets"`
	Recent   []Session `json:"recent"`
	Findings []Finding `json:"findings"`
}

// Beat is the start of one session, for the timeline of a client.
type Beat struct {
	At     time.Time `json:"at"`
	Server string    `json:"server"`
	JA4    string    `json:"ja4"`
	OK     bool      `json:"ok"`
}

// ClientDetail is one client in full.
type ClientDetail struct {
	Client
	Uses     []Use     `json:"uses"`
	Targets  []Use     `json:"targets"`
	Beats    []Beat    `json:"beats"`
	Recent   []Session `json:"recent"`
	Findings []Finding `json:"findings"`
}

// ServerDetail is one server in full.
type ServerDetail struct {
	Server
	Chain    []Cert    `json:"chain"`
	Uses     []Use     `json:"uses"`
	Recent   []Session `json:"recent"`
	Findings []Finding `json:"findings"`
}

const maxRecent = 200

// established reports whether the server answered with a ServerHello
// and nobody ended the handshake with a fatal alert.
func (x *session) established() bool {
	return x.sh != nil && !x.sh.Retry && (x.alert == nil || !x.alert.Fatal())
}

func (x *session) state() string {
	switch {
	case x.established():
		return "established"
	case x.alert != nil && x.alert.Fatal():
		if x.alertFrom == 1 {
			return "refused by server"
		}
		return "refused by client"
	case x.conn.rst:
		return "reset"
	}
	return "no answer"
}

func (x *session) id() string { return "s" + strconv.Itoa(x.idx) }

func (x *session) leaf() *Cert {
	if len(x.certs) == 0 {
		return nil
	}
	c := certOf(x.certs[0])
	return &c
}

// family guesses what kind of software built a hello from its shape.
func family(c *hello.ClientHello) string {
	grease := slices.ContainsFunc(c.Ciphers, hello.IsGREASE)
	h2 := slices.Contains(c.ALPN, "h2")
	switch v := c.MaxVersion(); {
	case v < hello.VersionTLS12:
		return "legacy client"
	case grease && h2:
		return "browser"
	case v >= hello.VersionTLS13 && h2:
		return "TLS 1.3 client with HTTP/2"
	case v >= hello.VersionTLS13:
		return "TLS 1.3 library"
	}
	return "TLS 1.2 library"
}

func (s *Scanner) label(x *session) string {
	if l, ok := s.opts.Policy.Client(x.fp.JA4, x.fp.JA3); ok {
		return l
	}
	if l, ok := s.opts.Policy.Deny(x.fp.JA4, x.fp.JA3); ok {
		return l
	}
	return family(x.hello)
}

func (s *Scanner) session(x *session, worst map[string]string) Session {
	v := Session{
		ID: x.id(), Client: x.client.String(), Server: x.server.String(), ServerName: x.hello.ServerName,
		Label: s.label(x), Start: x.start, End: x.last, Duration: x.last.Sub(x.start).Seconds(), State: x.state(),
		JA4: x.fp.JA4, JA3: x.fp.JA3, Offered: hello.VersionName(x.hello.MaxVersion()),
		Up: x.conn.dirs[x.conn.client].bytes, Down: x.conn.dirs[1-x.conn.client].bytes,
		Certificate: x.leaf(), Worst: worst[x.id()],
	}
	if x.alert != nil {
		who := "client"
		if x.alertFrom == 1 {
			who = "server"
		}
		v.Alert = who + ": " + x.alert.Name()
	}
	if x.sh != nil {
		v.JA4S, v.JA3S = x.sfp.JA4S, x.sfp.JA3S
		v.Version = hello.VersionName(x.sh.Negotiated())
		v.Cipher = fingerprint.SuiteName(x.sh.Cipher)
		v.ALPN = x.sh.ALPN
	}
	return v
}

// networks are the policy's, or the subnets of the clients.
func (s *Scanner) networks() []netip.Prefix {
	if p := s.opts.Policy; p != nil && len(p.Networks) > 0 {
		return p.Networks
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, x := range s.sess {
		a := x.client.Addr()
		bits := 24
		if a.Is6() {
			bits = 64
		}
		pr, _ := a.Prefix(bits)
		if !seen[pr] {
			seen[pr] = true
			out = append(out, pr)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

func local(nets []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Summary returns the capture in numbers.
func (s *Scanner) Summary() Summary {
	fs := s.derive()
	v := Summary{Start: s.start, End: s.end, Frames: s.frames, TLSFrames: s.tls, Bytes: s.bytes,
		Sessions: len(s.sess), Versions: map[string]int{}, Dropped: s.dropped, Networks: []string{}}
	if !s.start.IsZero() {
		v.Duration = s.end.Sub(s.start).Seconds()
	}
	fps, clients, servers, names := map[string]bool{}, map[netip.Addr]bool{}, map[netip.AddrPort]bool{}, map[string]bool{}
	for _, x := range s.sess {
		fps[x.fp.JA4] = true
		clients[x.client.Addr()] = true
		servers[x.server] = true
		if x.hello.ServerName != "" {
			names[x.hello.ServerName] = true
		}
		if x.established() {
			v.Established++
			v.Versions[hello.VersionName(x.sh.Negotiated())]++
		} else {
			v.Failed++
		}
	}
	v.Fingerprints, v.Clients, v.Servers, v.Names = len(fps), len(clients), len(servers), len(names)
	for _, n := range s.malformed {
		v.Malformed += n
	}
	for _, p := range s.networks() {
		v.Networks = append(v.Networks, p.String())
	}
	for _, f := range fs {
		switch f.Level {
		case Bad:
			v.Bad++
		case Warn:
			v.Warn++
		default:
			v.Info++
		}
	}
	return v
}

func worstOf(fs []Finding, kind string) map[string]string {
	m := map[string]string{}
	for _, f := range fs {
		if f.Kind == kind && Rank(f.Level) > Rank(m[f.Subject]) {
			m[f.Subject] = f.Level
		}
	}
	return m
}

// worstSession is the worst finding about a session: its own, its
// fingerprint's, or its server's.
func worstSession(fs []Finding) func(x *session) string {
	byKind := map[string]map[string]string{}
	for _, k := range []string{KindFingerprint, KindServer} {
		byKind[k] = worstOf(fs, k)
	}
	return func(x *session) string {
		w := byKind[KindFingerprint][x.fp.JA4]
		if l := byKind[KindServer][x.server.String()]; Rank(l) > Rank(w) {
			w = l
		}
		return w
	}
}

func (s *Scanner) sessionViews(xs []*session, fs []Finding) []Session {
	ws := worstSession(fs)
	out := make([]Session, 0, len(xs))
	for _, x := range xs {
		out = append(out, s.session(x, map[string]string{x.id(): ws(x)}))
	}
	return out
}

// Sessions lists every session in the order they started.
func (s *Scanner) Sessions() []Session { return s.sessionViews(s.sess, s.derive()) }

func (s *Scanner) find(id string) *session {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "s"))
	if err != nil || !strings.HasPrefix(id, "s") || n < 1 || n > len(s.sess) {
		return nil
	}
	return s.sess[n-1]
}

func items(vs []uint16, name func(uint16) string, note func(uint16) string) []Item {
	out := []Item{}
	for _, v := range vs {
		it := Item{Code: fmt.Sprintf("0x%04x", v), Name: name(v)}
		if note != nil {
			it.Note = note(v)
		}
		out = append(out, it)
	}
	return out
}

func helloView(c *hello.ClientHello) HelloView {
	v := HelloView{
		Version:     hello.VersionName(c.Version),
		Versions:    items(c.Versions, versionName, nil),
		Ciphers:     items(c.Ciphers, fingerprint.SuiteName, fingerprint.Weak),
		Extensions:  items(c.Extensions, hello.ExtensionName, nil),
		Groups:      items(c.Groups, hello.GroupName, nil),
		SigAlgs:     items(c.SigAlgs, hello.SignatureName, nil),
		KeyShares:   items(c.KeyShares, hello.GroupName, nil),
		ALPN:        append([]string{}, c.ALPN...),
		ServerName:  c.ServerName,
		Compression: []int{},
	}
	for _, m := range c.Compression {
		v.Compression = append(v.Compression, int(m))
	}
	return v
}

func versionName(v uint16) string {
	if hello.IsGREASE(v) {
		return "GREASE"
	}
	return hello.VersionName(v)
}

// Session returns one session in full.
func (s *Scanner) Session(id string) (SessionDetail, bool) {
	x := s.find(id)
	if x == nil {
		return SessionDetail{}, false
	}
	fs := s.derive()
	d := SessionDetail{
		Session: s.sessionViews([]*session{x}, fs)[0],
		JA4Raw:  x.fp.JA4Raw, JA3Raw: x.fp.JA3Raw, Hello: helloView(x.hello), Chain: []Cert{}, Findings: []Finding{},
	}
	if x.sh != nil {
		d.JA3SRaw = x.sfp.JA3SRaw
		d.Reply = &ServerHelloView{
			Version:    hello.VersionName(x.sh.Negotiated()),
			Cipher:     Item{fmt.Sprintf("0x%04x", x.sh.Cipher), fingerprint.SuiteName(x.sh.Cipher), fingerprint.Weak(x.sh.Cipher)},
			Extensions: items(x.sh.Extensions, hello.ExtensionName, nil),
			ALPN:       x.sh.ALPN,
			Retry:      x.sh.Retry,
		}
		d.Setup = x.serverAt.Sub(x.start).Seconds()
	}
	for _, c := range x.certs {
		d.Chain = append(d.Chain, certOf(c))
	}
	for _, f := range fs {
		if f.Kind == KindFingerprint && f.Subject == x.fp.JA4 || f.Kind == KindServer && f.Subject == x.server.String() ||
			f.Kind == KindClient && f.Subject == x.client.Addr().String() && f.Code != "fingerprint-churn" ||
			f.Kind == KindNet && f.Subject == x.hello.ServerName && x.hello.ServerName != "" {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// group gathers sessions by a key, keeping the order keys first appear.
func group(xs []*session, key func(*session) string) ([]string, map[string][]*session) {
	m := map[string][]*session{}
	var order []string
	for _, x := range xs {
		k := key(x)
		if _, ok := m[k]; !ok {
			order = append(order, k)
		}
		m[k] = append(m[k], x)
	}
	return order, m
}

func distinct(xs []*session, key func(*session) string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, x := range xs {
		if k := key(x); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func span(xs []*session) (time.Time, time.Time) {
	first, last := xs[0].start, xs[0].last
	for _, x := range xs {
		if x.start.Before(first) {
			first = x.start
		}
		if x.last.After(last) {
			last = x.last
		}
	}
	return first, last
}

func uses(xs []*session, key func(*session) string, label func(*session) string) []Use {
	order, m := group(xs, key)
	out := []Use{}
	for _, k := range order {
		g := m[k]
		first, last := span(g)
		out = append(out, Use{Key: k, Label: label(g[0]), Sessions: len(g), First: first, Last: last})
	}
	slices.SortStableFunc(out, func(a, b Use) int { return cmp.Compare(b.Sessions, a.Sessions) })
	return out
}

func recent(xs []*session) []*session {
	if len(xs) > maxRecent {
		return xs[len(xs)-maxRecent:]
	}
	return xs
}

func ja4(x *session) string        { return x.fp.JA4 }
func clientAddr(x *session) string { return x.client.Addr().String() }
func serverAddr(x *session) string { return x.server.String() }
func serverName(x *session) string { return x.hello.ServerName }
func target(x *session) string {
	if x.hello.ServerName != "" {
		return x.hello.ServerName
	}
	return x.server.String()
}

func (s *Scanner) fingerprint(k string, g []*session, worst map[string]string) Fingerprint {
	x := g[0]
	first, last := span(g)
	v := Fingerprint{
		JA4: k, JA4Raw: x.fp.JA4Raw, JA3: distinct(g, func(x *session) string { return x.fp.JA3 }),
		Label: s.label(x), Family: family(x.hello), Version: hello.VersionName(x.hello.MaxVersion()),
		ALPN: append([]string{}, x.hello.ALPN...), GREASE: slices.ContainsFunc(x.hello.Ciphers, hello.IsGREASE),
		Weak: []string{}, Clients: distinct(g, clientAddr), Servers: len(distinct(g, serverAddr)),
		Names: distinct(g, serverName), Sessions: len(g), First: first, Last: last, Worst: worst[k],
	}
	if _, ok := s.opts.Policy.Client(k, x.fp.JA3); ok {
		v.Policy = "client"
	}
	if _, ok := s.opts.Policy.Deny(k, x.fp.JA3); ok {
		v.Policy = "denied"
	}
	for _, c := range x.hello.Ciphers {
		if !hello.IsGREASE(c) {
			v.Ciphers++
		}
		if fingerprint.Weak(c) != "" {
			v.Weak = append(v.Weak, fingerprint.SuiteName(c))
		}
	}
	for _, e := range x.hello.Extensions {
		if !hello.IsGREASE(e) {
			v.Extensions++
		}
	}
	return v
}

// Fingerprints lists the client fingerprints, most used first.
func (s *Scanner) Fingerprints() []Fingerprint {
	worst := worstOf(s.derive(), KindFingerprint)
	order, m := group(s.sess, ja4)
	out := []Fingerprint{}
	for _, k := range order {
		out = append(out, s.fingerprint(k, m[k], worst))
	}
	slices.SortStableFunc(out, func(a, b Fingerprint) int {
		if c := cmp.Compare(Rank(b.Worst), Rank(a.Worst)); c != 0 {
			return c
		}
		return cmp.Compare(b.Sessions, a.Sessions)
	})
	return out
}

// Fingerprint returns one fingerprint in full.
func (s *Scanner) Fingerprint(k string) (FingerprintDetail, bool) {
	_, m := group(s.sess, ja4)
	g, ok := m[k]
	if !ok {
		return FingerprintDetail{}, false
	}
	fs := s.derive()
	d := FingerprintDetail{
		Fingerprint: s.fingerprint(k, g, worstOf(fs, KindFingerprint)), Hello: helloView(g[0].hello),
		Hosts:   uses(g, clientAddr, func(*session) string { return "" }),
		Targets: uses(g, target, func(x *session) string { return x.server.String() }),
		Recent:  s.sessionViews(recent(g), fs), Findings: []Finding{},
	}
	hosts := map[string]bool{}
	for _, h := range d.Clients {
		hosts[h] = true
	}
	for _, f := range fs {
		if f.Kind == KindFingerprint && f.Subject == k || f.Kind == KindClient && hosts[f.Subject] && slices.Contains(f.Hosts, k) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// clientWorst is the worst finding about a client or about software it
// ran.
func clientWorst(fs []Finding) func(k string, fps []string) string {
	own, soft := worstOf(fs, KindClient), worstOf(fs, KindFingerprint)
	return func(k string, fps []string) string {
		w := own[k]
		for _, fp := range fps {
			if Rank(soft[fp]) > Rank(w) {
				w = soft[fp]
			}
		}
		return w
	}
}

func (s *Scanner) client(k string, g []*session, nets []netip.Prefix, worst func(string, []string) string) Client {
	first, last := span(g)
	v := Client{
		Addr: k, Local: local(nets, g[0].client.Addr()), Fingerprints: distinct(g, ja4), Sessions: len(g),
		Servers: len(distinct(g, serverAddr)), Names: distinct(g, serverName), First: first, Last: last,
	}
	v.Worst = worst(k, v.Fingerprints)
	for _, x := range g {
		if !x.established() {
			v.Failed++
		}
	}
	us := uses(g, ja4, s.label)
	v.Label = us[0].Label
	return v
}

// Clients lists the hosts that started TLS, worst first.
func (s *Scanner) Clients() []Client {
	worst := clientWorst(s.derive())
	nets := s.networks()
	order, m := group(s.sess, clientAddr)
	out := []Client{}
	for _, k := range order {
		out = append(out, s.client(k, m[k], nets, worst))
	}
	slices.SortStableFunc(out, func(a, b Client) int {
		if c := cmp.Compare(Rank(b.Worst), Rank(a.Worst)); c != 0 {
			return c
		}
		return cmp.Compare(b.Sessions, a.Sessions)
	})
	return out
}

// Client returns one client in full.
func (s *Scanner) Client(addr netip.Addr) (ClientDetail, bool) {
	k := addr.Unmap().String()
	_, m := group(s.sess, clientAddr)
	g, ok := m[k]
	if !ok {
		return ClientDetail{}, false
	}
	fs := s.derive()
	d := ClientDetail{
		Client: s.client(k, g, s.networks(), clientWorst(fs)),
		Uses:   uses(g, ja4, s.label), Targets: uses(g, target, func(x *session) string { return x.server.String() }),
		Beats: []Beat{}, Recent: s.sessionViews(recent(g), fs), Findings: []Finding{},
	}
	for _, x := range g {
		if len(d.Beats) < 5000 {
			d.Beats = append(d.Beats, Beat{At: x.start, Server: target(x), JA4: x.fp.JA4, OK: x.established()})
		}
	}
	fps := map[string]bool{}
	for _, u := range d.Uses {
		fps[u.Key] = true
	}
	for _, f := range fs {
		if f.Kind == KindClient && f.Subject == k || f.Kind == KindFingerprint && fps[f.Subject] {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

func (s *Scanner) server(k string, g []*session, nets []netip.Prefix, worst map[string]string) Server {
	first, last := span(g)
	v := Server{
		Addr: k, Local: local(nets, g[0].server.Addr()), Names: distinct(g, serverName),
		Versions: distinct(g, func(x *session) string {
			if x.sh == nil {
				return ""
			}
			return hello.VersionName(x.sh.Negotiated())
		}),
		Ciphers: distinct(g, func(x *session) string {
			if x.sh == nil {
				return ""
			}
			return fingerprint.SuiteName(x.sh.Cipher)
		}),
		JA4S: distinct(g, func(x *session) string {
			if x.sh == nil {
				return ""
			}
			return x.sfp.JA4S
		}),
		Sessions: len(g), Clients: len(distinct(g, clientAddr)), First: first, Last: last, Worst: worst[k],
	}
	for _, x := range slices.Backward(g) {
		if c := x.leaf(); c != nil {
			v.Certificate = c
			break
		}
	}
	return v
}

// Servers lists the servers that answered TLS, worst first.
func (s *Scanner) Servers() []Server {
	worst := worstOf(s.derive(), KindServer)
	nets := s.networks()
	order, m := group(s.sess, serverAddr)
	out := []Server{}
	for _, k := range order {
		out = append(out, s.server(k, m[k], nets, worst))
	}
	slices.SortStableFunc(out, func(a, b Server) int {
		if c := cmp.Compare(Rank(b.Worst), Rank(a.Worst)); c != 0 {
			return c
		}
		return cmp.Compare(b.Sessions, a.Sessions)
	})
	return out
}

// Server returns one server in full.
func (s *Scanner) Server(addr netip.AddrPort) (ServerDetail, bool) {
	k := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()).String()
	_, m := group(s.sess, serverAddr)
	g, ok := m[k]
	if !ok {
		return ServerDetail{}, false
	}
	fs := s.derive()
	d := ServerDetail{
		Server: s.server(k, g, s.networks(), worstOf(fs, KindServer)), Chain: []Cert{},
		Uses: uses(g, ja4, s.label), Recent: s.sessionViews(recent(g), fs), Findings: []Finding{},
	}
	for _, x := range slices.Backward(g) {
		if len(x.certs) > 0 {
			for _, c := range x.certs {
				d.Chain = append(d.Chain, certOf(c))
			}
			break
		}
	}
	names := map[string]bool{}
	for _, n := range d.Names {
		names[n] = true
	}
	for _, f := range fs {
		if f.Kind == KindServer && f.Subject == k || f.Kind == KindNet && names[f.Subject] {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// Activity returns new sessions, failed handshakes and TLS bytes over
// the capture, in steps of at least a second, at most MaxSeconds steps.
func (s *Scanner) Activity() Activity {
	a := Activity{Start: s.start, Step: 1, Hellos: []int{}, Failed: []int{}, Bytes: []int{}}
	if s.start.IsZero() {
		return a
	}
	dur := s.end.Sub(s.start).Seconds()
	for dur/a.Step >= float64(s.opts.MaxSeconds) {
		a.Step *= 2
	}
	n := int(dur/a.Step) + 1
	a.Hellos, a.Failed, a.Bytes = make([]int, n), make([]int, n), make([]int, n)
	for _, x := range s.sess {
		i := min(n-1, max(0, int(x.start.Sub(s.start).Seconds()/a.Step)))
		a.Hellos[i]++
		if !x.established() {
			a.Failed[i]++
		}
		a.Bytes[i] += x.conn.dirs[0].bytes + x.conn.dirs[1].bytes
	}
	return a
}

// Findings returns every finding, worst first.
func (s *Scanner) Findings() []Finding { return s.derive() }

func (s *Scanner) finding(code, kind, subject, label, detail string, hosts []string, count int, first, last time.Time) Finding {
	c := CheckFor(code)
	if hosts == nil {
		hosts = []string{}
	}
	return Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Label: label,
		Detail: detail, Hosts: hosts, Count: count, First: first, Last: last}
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}

func days(d time.Duration) string {
	n := int(math.Round(d.Hours() / 24))
	return plural(n, "day")
}

// derive computes the findings from what has been seen.
func (s *Scanner) derive() []Finding {
	var out []Finding
	add := func(f Finding) {
		if len(out) < s.opts.MaxFindings {
			out = append(out, f)
		}
	}
	pol, lim := s.opts.Policy, s.limits
	nets := s.networks()

	// Fingerprints.
	order, byFP := group(s.sess, ja4)
	clients := map[string]bool{}
	for _, x := range s.sess {
		if local(nets, x.client.Addr()) {
			clients[x.client.Addr().String()] = true
		}
	}
	for _, k := range order {
		g := byFP[k]
		x := g[0]
		first, last := span(g)
		hosts := distinct(g, clientAddr)
		lbl := s.label(x)
		f := func(code, detail string, count int, first, last time.Time) {
			add(s.finding(code, KindFingerprint, k, lbl, detail, hosts, count, first, last))
		}
		denied, isDenied := pol.Deny(k, x.fp.JA3)
		_, isClient := pol.Client(k, x.fp.JA3)
		if isDenied {
			f("denied-fingerprint", fmt.Sprintf("denied as %q; sent by %s in %s", denied, list(hosts, 4), plural(len(g), "session")), len(g), first, last)
		}
		if pol != nil && len(pol.Clients) > 0 && !isClient && !isDenied {
			f("unknown-client", fmt.Sprintf("%s, not among the policy's clients; sent by %s in %s", family(x.hello), list(hosts, 4), plural(len(g), "session")), len(g), first, last)
		}
		if len(hosts) == 1 && len(clients) >= s.opts.RareMin && !isClient && !isDenied {
			f("rare-fingerprint", fmt.Sprintf("only %s sends it, among %d clients; %s to %s", hosts[0], len(clients), plural(len(g), "session"), list(distinct(g, target), 3)), len(g), first, last)
		}
		var weak []string
		for _, c := range x.hello.Ciphers {
			if w := fingerprint.Weak(c); w != "" {
				weak = append(weak, fingerprint.SuiteName(c)+" ("+w+")")
			}
		}
		if len(weak) > 0 {
			f("weak-ciphers-offered", "offers "+list(weak, 3), len(g), first, last)
		}
		if v := x.hello.MaxVersion(); v < lim.MinVersion {
			f("old-client", fmt.Sprintf("offers %s at best", hello.VersionName(v)), len(g), first, last)
		}
		if x.hello.Has(hello.ExtHeartbeat) {
			f("heartbeat-offered", "sends the heartbeat extension", len(g), first, last)
		}
		if x.hello.Has(hello.ExtECH) {
			f("ech-in-use", fmt.Sprintf("hides the real server name in %s", plural(len(g), "session")), len(g), first, last)
		}
		fallback := 0
		for _, y := range g {
			if slices.Contains(y.hello.Ciphers, 0x5600) {
				fallback++
			}
		}
		if fallback > 0 {
			f("tls-fallback", fmt.Sprintf("retried with a lower version in %s", plural(fallback, "session")), fallback, first, last)
		}
	}

	// Servers.
	sorder, bySrv := group(s.sess, serverAddr)
	for _, k := range sorder {
		g := bySrv[k]
		names := distinct(g, serverName)
		lbl := k
		if len(names) > 0 {
			lbl = names[0] + " " + k
		}
		hosts := distinct(g, clientAddr)
		f := func(code, detail string, n int, first, last time.Time) {
			add(s.finding(code, KindServer, k, lbl, detail, hosts, n, first, last))
		}
		type tally struct {
			n           int
			first, last time.Time
			what        string
			x           *session
		}
		count := func(match func(x *session) (string, bool)) tally {
			var t tally
			for _, x := range g {
				if what, ok := match(x); ok {
					if t.n == 0 {
						t.first, t.what, t.x = x.start, what, x
					}
					t.n++
					t.last = x.start
				}
			}
			return t
		}
		emit := func(code string, t tally, detail func(t tally) string) {
			if t.n > 0 {
				f(code, detail(t), t.n, t.first, t.last)
			}
		}
		emit("weak-cipher-chosen", count(func(x *session) (string, bool) {
			if x.sh == nil || fingerprint.Weak(x.sh.Cipher) == "" {
				return "", false
			}
			return fingerprint.SuiteName(x.sh.Cipher) + " (" + fingerprint.Weak(x.sh.Cipher) + ")", true
		}), func(t tally) string { return fmt.Sprintf("chose %s in %s", t.what, plural(t.n, "session")) })
		emit("old-version-chosen", count(func(x *session) (string, bool) {
			if x.sh == nil || x.sh.Negotiated() >= lim.MinVersion {
				return "", false
			}
			return hello.VersionName(x.sh.Negotiated()), true
		}), func(t tally) string { return fmt.Sprintf("agreed to %s in %s", t.what, plural(t.n, "session")) })
		emit("no-forward-secrecy", count(func(x *session) (string, bool) {
			if x.sh == nil || fingerprint.Forward(x.sh.Cipher) || fingerprint.Weak(x.sh.Cipher) != "" || fingerprint.SuiteName(x.sh.Cipher)[0] == '0' {
				return "", false
			}
			return fingerprint.SuiteName(x.sh.Cipher), true
		}), func(t tally) string {
			return fmt.Sprintf("chose %s, RSA key exchange, in %s", t.what, plural(t.n, "session"))
		})
		emit("odd-port", count(func(x *session) (string, bool) {
			return "", x.established() && !slices.Contains(lim.TLSPorts, x.server.Port())
		}), func(t tally) string {
			return fmt.Sprintf("answered TLS on port %d in %s", g[0].server.Port(), plural(t.n, "session"))
		})
		emit("expired-certificate", count(func(x *session) (string, bool) {
			c := x.certs
			if len(c) == 0 {
				return "", false
			}
			switch {
			case x.start.After(c[0].NotAfter):
				return "expired " + days(x.start.Sub(c[0].NotAfter)) + " before, on " + c[0].NotAfter.UTC().Format(time.DateOnly), true
			case x.start.Before(c[0].NotBefore):
				return "not valid until " + c[0].NotBefore.UTC().Format(time.DateOnly), true
			}
			return "", false
		}), func(t tally) string {
			return fmt.Sprintf("presented a certificate for %s that %s, in %s", certOf(t.x.certs[0]).Subject, t.what, plural(t.n, "session"))
		})
		emit("expiring-soon", count(func(x *session) (string, bool) {
			c := x.certs
			if len(c) == 0 || x.start.After(c[0].NotAfter) || x.start.Before(c[0].NotBefore) {
				return "", false
			}
			left := c[0].NotAfter.Sub(x.start)
			return "expires in " + days(left) + ", on " + c[0].NotAfter.UTC().Format(time.DateOnly), left < lim.ExpiryWarning
		}), func(t tally) string { return fmt.Sprintf("certificate %s", t.what) })
		emit("self-signed", count(func(x *session) (string, bool) {
			if len(x.certs) == 0 || !selfSigned(x.certs[0]) {
				return "", false
			}
			return certOf(x.certs[0]).Subject, true
		}), func(t tally) string {
			return fmt.Sprintf("presented a self-signed certificate for %s in %s", t.what, plural(t.n, "session"))
		})
		emit("cert-name-mismatch", count(func(x *session) (string, bool) {
			n := x.hello.ServerName
			if len(x.certs) == 0 || n == "" || covers(x.certs[0], n) {
				return "", false
			}
			return n, true
		}), func(t tally) string {
			c := certOf(t.x.certs[0])
			return fmt.Sprintf("was asked for %s and answered with a certificate for %s", t.what, list(slices.Compact(append([]string{c.Subject}, c.Names...)), 3))
		})
	}

	// Server names answered by more than one issuer.
	norder, byName := group(s.sess, serverName)
	for _, n := range norder {
		if n == "" {
			continue
		}
		g := byName[n]
		issuers := distinct(g, func(x *session) string {
			if len(x.certs) == 0 {
				return ""
			}
			return certOf(x.certs[0]).Issuer
		})
		if len(issuers) < 2 {
			continue
		}
		var odd []*session
		for _, x := range g {
			if len(x.certs) > 0 && certOf(x.certs[0]).Issuer != issuers[0] {
				odd = append(odd, x)
			}
		}
		first, last := span(odd)
		add(s.finding("interception", KindNet, n, n,
			fmt.Sprintf("answered with certificates from %s; %s from %s", list(issuers, 3), plural(len(odd), "session"), list(distinct(odd, clientAddr), 3)),
			distinct(odd, clientAddr), len(odd), first, last))
	}

	// Clients.
	corder, byClient := group(s.sess, clientAddr)
	for _, k := range corder {
		g := byClient[k]
		lbl := uses(g, ja4, s.label)[0].Label + " " + k
		f := func(code, detail string, hosts []string, n int, first, last time.Time) {
			add(s.finding(code, KindClient, k, lbl, detail, hosts, n, first, last))
		}
		var noSNI, ipSNI, failed []*session
		for _, x := range g {
			switch n := x.hello.ServerName; {
			case n == "" && !x.hello.Has(hello.ExtECH):
				noSNI = append(noSNI, x)
			case n != "":
				if _, err := netip.ParseAddr(n); err == nil {
					ipSNI = append(ipSNI, x)
				}
			}
			if !x.established() {
				failed = append(failed, x)
			}
		}
		if len(noSNI) > 0 {
			first, last := span(noSNI)
			f("no-sni", fmt.Sprintf("connected to %s without a server name in %s", list(distinct(noSNI, serverAddr), 3), plural(len(noSNI), "session")),
				distinct(noSNI, ja4), len(noSNI), first, last)
		}
		if len(ipSNI) > 0 {
			first, last := span(ipSNI)
			f("sni-ip-literal", fmt.Sprintf("asked for %s by address in %s", list(distinct(ipSNI, serverName), 3), plural(len(ipSNI), "session")),
				distinct(ipSNI, ja4), len(ipSNI), first, last)
		}
		if fps := distinct(g, ja4); len(fps) >= s.opts.ChurnMin {
			first, last := span(g)
			f("fingerprint-churn", fmt.Sprintf("sent %d different JA4 fingerprints in %s", len(fps), plural(len(g), "session")), fps, len(g), first, last)
		}
		if len(failed) > 0 {
			first, last := span(failed)
			reasons := distinct(failed, func(x *session) string {
				if x.alert != nil && x.alert.Fatal() {
					return x.state() + " (" + x.alert.Name() + ")"
				}
				return x.state()
			})
			f("handshake-failed", fmt.Sprintf("%s of %s did not complete: %s", plural(len(failed), "handshake"), plural(len(g), "session"), list(reasons, 3)),
				distinct(failed, ja4), len(failed), first, last)
		}
		// Beacons: one fingerprint to one destination at a steady beat.
		torder, byTarget := group(g, func(x *session) string { return target(x) + "|" + x.fp.JA4 })
		for _, t := range torder {
			b := byTarget[t]
			if len(b) < s.opts.BeaconMin {
				continue
			}
			mean, dev := beat(b)
			if mean < 5 || dev/mean >= s.opts.BeaconJitter {
				continue
			}
			first, last := span(b)
			f("beaconing", fmt.Sprintf("connected to %s %d times, every %.1fs give or take %.1fs", target(b[0]), len(b), mean, dev),
				[]string{b[0].fp.JA4}, len(b), first, last)
		}
	}

	// Unreadable streams.
	var mal []netip.Addr
	for a := range s.malformed {
		mal = append(mal, a)
	}
	slices.SortFunc(mal, netip.Addr.Compare)
	for _, a := range mal {
		at := s.malAt[a]
		add(s.finding("malformed", KindClient, a.String(), a.String(), fmt.Sprintf("sent %s that could not be read", plural(s.malformed[a], "TLS stream")),
			nil, s.malformed[a], at[0], at[1]))
	}

	order2 := map[string]int{}
	for i, c := range Checks {
		order2[c.Code] = i
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		if c := cmp.Compare(Rank(b.Level), Rank(a.Level)); c != 0 {
			return c
		}
		if c := cmp.Compare(order2[a.Code], order2[b.Code]); c != 0 {
			return c
		}
		return a.First.Compare(b.First)
	})
	if out == nil {
		out = []Finding{}
	}
	return out
}

// beat returns the mean and standard deviation of the intervals between
// session starts, in seconds.
func beat(xs []*session) (float64, float64) {
	ts := make([]time.Time, len(xs))
	for i, x := range xs {
		ts[i] = x.start
	}
	slices.SortFunc(ts, time.Time.Compare)
	var sum, sq float64
	n := float64(len(ts) - 1)
	for i := 1; i < len(ts); i++ {
		d := ts[i].Sub(ts[i-1]).Seconds()
		sum += d
		sq += d * d
	}
	mean := sum / n
	return mean, math.Sqrt(max(0, sq/n-mean*mean))
}
