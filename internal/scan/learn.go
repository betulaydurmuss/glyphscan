package scan

import (
	"fmt"
	"slices"
	"strings"

	"github.com/betulaydurmuss/glyphscan/internal/hello"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
)

// Skip is something learn left out of a draft, and why.
type Skip struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Draft is a policy drafted from a capture, with what was left out.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// Learn drafts a policy from a capture of a healthy network: its
// networks, the client fingerprints nothing is wrong with, the oldest
// version servers agreed to and the ports TLS ran on.
func (s *Scanner) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Networks: s.networks(), Clients: []policy.Known{}, Denied: []policy.Known{}, TLSPorts: []uint16{}}, Skipped: []Skip{}}
	skip := func(what, why string) { d.Skipped = append(d.Skipped, Skip{what, why}) }
	fs := s.derive()

	blame := map[string]string{}
	for _, f := range fs {
		if f.Kind == KindFingerprint && f.Level != Info && f.Code != "unknown-client" && blame[f.Subject] == "" {
			blame[f.Subject] = strings.ToLower(f.Title[:1]) + f.Title[1:]
		}
	}
	for _, fp := range s.Fingerprints() {
		if why := blame[fp.JA4]; why != "" {
			skip(fp.JA4, fmt.Sprintf("%s: %s", fp.Label, why))
			continue
		}
		d.Policy.Clients = append(d.Policy.Clients, policy.Known{Fingerprint: fp.JA4, Label: fmt.Sprintf("%s, seen on %s", fp.Label, plural(len(fp.Clients), "host"))})
	}

	low := uint16(0)
	for _, x := range s.sess {
		if x.established() && (low == 0 || x.sh.Negotiated() < low) {
			low = x.sh.Negotiated()
		}
	}
	switch {
	case low >= hello.VersionTLS12:
		d.Policy.MinVersion = min(low, hello.VersionTLS13)
	case low != 0:
		skip("min-version", fmt.Sprintf("a server agreed to %s: fix it rather than allow it", hello.VersionName(low)))
	}

	users := map[uint16]map[string]bool{}
	for _, x := range s.sess {
		if !x.established() {
			continue
		}
		p := x.server.Port()
		if users[p] == nil {
			users[p] = map[string]bool{}
		}
		users[p][x.client.Addr().String()] = true
	}
	var ports []uint16
	for p := range users {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	for _, p := range ports {
		if len(users[p]) < 2 && !slices.Contains(policy.DefaultTLSPorts, p) {
			skip(fmt.Sprintf("port %d", p), "used by one client only: find out what listens there")
			continue
		}
		d.Policy.TLSPorts = append(d.Policy.TLSPorts, p)
	}
	return d
}
