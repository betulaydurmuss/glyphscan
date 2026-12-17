// Package policy reads what TLS on a network is meant to look like: its
// subnets, the client software expected on it, fingerprints that must
// never appear, the oldest protocol allowed and where TLS may run.
//
//	# The office.
//	network 192.0.2.0/24 2001:db8:1::/64
//
//	# Client software we know, by JA4 or JA3, with a name.
//	client t13d1516h2_8daaf6152771_e5627efa2ab1 office browser
//	client t13d1012h2_1d37bd780c83_4a37c4eb2219 mail client
//
//	# Fingerprints that must never be seen.
//	deny t12i0703ht_a0ea1d4c4a6f_31e4b0d2d2b9 loader from the March incident
//
//	# Nothing older than TLS 1.2; TLS only on the usual ports.
//	min-version 1.2
//	tls-ports 443 8443 993 465 636
//	expiry-warning 30d
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Defaults used when a policy does not say, or there is none.
const (
	DefaultMinVersion    = 0x0303
	DefaultExpiryWarning = 30 * 24 * time.Hour
)

// DefaultTLSPorts are the ports where TLS is expected without a policy:
// HTTPS and the TLS forms of mail, directory, DNS, chat, news and file
// transfer.
var DefaultTLSPorts = []uint16{443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 3269, 5061, 6697, 8443}

// Known is a fingerprint with what it is.
type Known struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"`
}

// Policy is a parsed policy file. Zero values mean "not said".
type Policy struct {
	Source   string         `json:"source"`
	Networks []netip.Prefix `json:"networks"`
	Clients  []Known        `json:"clients"`
	Denied   []Known        `json:"denied"`
	// MinVersion is the oldest protocol version allowed, as on the wire.
	MinVersion    uint16        `json:"minVersion,omitempty"`
	TLSPorts      []uint16      `json:"tlsPorts"`
	ExpiryWarning time.Duration `json:"expiryWarning,omitempty"`
}

// Limits are the settings in force: the policy's, or the defaults.
type Limits struct {
	MinVersion    uint16        `json:"minVersion"`
	TLSPorts      []uint16      `json:"tlsPorts"`
	ExpiryWarning time.Duration `json:"expiryWarning"`
}

// Limits returns the settings of p, which may be nil.
func (p *Policy) Limits() Limits {
	l := Limits{DefaultMinVersion, DefaultTLSPorts, DefaultExpiryWarning}
	if p == nil {
		return l
	}
	if p.MinVersion != 0 {
		l.MinVersion = p.MinVersion
	}
	if len(p.TLSPorts) > 0 {
		l.TLSPorts = p.TLSPorts
	}
	if p.ExpiryWarning > 0 {
		l.ExpiryWarning = p.ExpiryWarning
	}
	return l
}

// Local reports whether a lies in one of the networks.
func (p *Policy) Local(a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(p.Networks, func(pr netip.Prefix) bool { return pr.Contains(a) })
}

// Client returns the label of a known client fingerprint, matching either
// of the two given. A nil policy knows none.
func (p *Policy) Client(ja4, ja3 string) (string, bool) {
	if p == nil {
		return "", false
	}
	return find(p.Clients, ja4, ja3)
}

// Deny returns the label of a denied fingerprint, matching either of the
// two given. A nil policy denies none.
func (p *Policy) Deny(ja4, ja3 string) (string, bool) {
	if p == nil {
		return "", false
	}
	return find(p.Denied, ja4, ja3)
}

func find(ks []Known, ja4, ja3 string) (string, bool) {
	for _, k := range ks {
		if k.Fingerprint == ja4 || k.Fingerprint == ja3 {
			return k.Label, true
		}
	}
	return "", false
}

const maxLine = 64 << 10

var (
	ja4Form = regexp.MustCompile(`^[tqd](?:13|12|11|10|s3|s2|00)[di]\d{4}[0-9a-zA-Z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	ja3Form = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Fingerprint reports whether s is written as a JA4 or a JA3.
func Fingerprint(s string) bool { return ja4Form.MatchString(s) || ja3Form.MatchString(s) }

// Load reads a policy. The first problem is returned as "source:line:
// message" and nothing is loaded.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Networks: []netip.Prefix{}, Clients: []Known{}, Denied: []Known{}, TLSPorts: []uint16{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string) error {
	one := func() (string, error) {
		if len(f) != 2 {
			return "", fmt.Errorf("%s takes one value", f[0])
		}
		return f[1], nil
	}
	switch f[0] {
	case "network":
		if len(f) < 2 {
			return errors.New("network needs at least one prefix")
		}
		for _, s := range f[1:] {
			pr, err := prefix(s)
			if err != nil {
				return err
			}
			if slices.Contains(p.Networks, pr) {
				return fmt.Errorf("network %s is listed twice", pr)
			}
			p.Networks = append(p.Networks, pr)
		}
		return nil
	case "client", "deny":
		if len(f) < 3 {
			return fmt.Errorf("%s needs a fingerprint and a name", f[0])
		}
		fp := strings.ToLower(f[1])
		if !Fingerprint(fp) {
			return fmt.Errorf("%q is neither a JA4 such as t13d1516h2_8daaf6152771_e5627efa2ab1 nor a JA3", f[1])
		}
		_, client := find(p.Clients, fp, "")
		if _, denied := find(p.Denied, fp, ""); client || denied {
			return fmt.Errorf("fingerprint %s is listed twice", fp)
		}
		k := Known{fp, strings.Join(f[2:], " ")}
		if f[0] == "client" {
			p.Clients = append(p.Clients, k)
		} else {
			p.Denied = append(p.Denied, k)
		}
		return nil
	case "min-version":
		v, err := one()
		if err != nil {
			return err
		}
		ver, ok := map[string]uint16{"1.0": 0x0301, "1.1": 0x0302, "1.2": 0x0303, "1.3": 0x0304}[v]
		if !ok {
			return fmt.Errorf("min-version takes 1.0, 1.1, 1.2 or 1.3, not %q", v)
		}
		p.MinVersion = ver
		return nil
	case "tls-ports":
		if len(f) < 2 {
			return errors.New("tls-ports needs at least one port")
		}
		for _, s := range f[1:] {
			n, err := strconv.ParseUint(s, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("%q is not a port", s)
			}
			if !slices.Contains(p.TLSPorts, uint16(n)) {
				p.TLSPorts = append(p.TLSPorts, uint16(n))
			}
		}
		return nil
	case "expiry-warning":
		v, err := one()
		if err != nil {
			return err
		}
		d, err := days(v)
		if err != nil {
			return err
		}
		p.ExpiryWarning = d
		return nil
	}
	return fmt.Errorf("unknown statement %q", f[0])
}

// days reads a duration in days ("30d") or as Go writes one ("720h").
func days(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		if x, err := strconv.Atoi(n); err == nil && x > 0 && x <= 3650 {
			return time.Duration(x) * 24 * time.Hour, nil
		}
	} else if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d, nil
	}
	return 0, fmt.Errorf("expiry-warning takes a number of days such as 30d, not %q", v)
}

func prefix(s string) (netip.Prefix, error) {
	pr, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a prefix such as 192.0.2.0/24", s)
	}
	if pr.Masked() != pr {
		return netip.Prefix{}, fmt.Errorf("prefix %s has host bits set; did you mean %s?", s, pr.Masked())
	}
	return pr, nil
}

// VersionText writes a version as min-version takes it.
func VersionText(v uint16) string {
	if v < 0x0301 || v > 0x0304 {
		return ""
	}
	return "1." + strconv.Itoa(int(v-0x0301))
}

// Format writes a policy in the form Load reads, with a comment on top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(comment), "\n") {
		if l != "" {
			fmt.Fprintf(&b, "# %s\n", l)
		}
	}
	block := func(lines ...string) {
		var kept []string
		for _, l := range lines {
			if l != "" {
				kept = append(kept, l)
			}
		}
		if len(kept) > 0 {
			b.WriteString("\n" + strings.Join(kept, "\n") + "\n")
		}
	}
	var nets []string
	for _, pr := range p.Networks {
		nets = append(nets, pr.String())
	}
	if len(nets) > 0 {
		block("network " + strings.Join(nets, " "))
	}
	known := func(word string, ks []Known) []string {
		var out []string
		for _, k := range ks {
			out = append(out, word+" "+k.Fingerprint+" "+k.Label)
		}
		return out
	}
	block(known("client", p.Clients)...)
	block(known("deny", p.Denied)...)
	var ports []string
	for _, n := range p.TLSPorts {
		ports = append(ports, strconv.Itoa(int(n)))
	}
	ver, portLine, expiry := "", "", ""
	if s := VersionText(p.MinVersion); s != "" {
		ver = "min-version " + s
	}
	if len(ports) > 0 {
		portLine = "tls-ports " + strings.Join(ports, " ")
	}
	if p.ExpiryWarning > 0 {
		if p.ExpiryWarning%(24*time.Hour) == 0 {
			expiry = fmt.Sprintf("expiry-warning %dd", p.ExpiryWarning/(24*time.Hour))
		} else {
			expiry = "expiry-warning " + p.ExpiryWarning.String()
		}
	}
	block(ver, portLine, expiry)
	_, err := io.WriteString(w, b.String())
	return err
}
