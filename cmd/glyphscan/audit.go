package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/capture"
	"github.com/betulaydurmuss/glyphscan/internal/demo"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
	"github.com/betulaydurmuss/glyphscan/internal/report"
	"github.com/betulaydurmuss/glyphscan/internal/scan"
)

func init() {
	register(command{"audit", "check the TLS in captures, against a policy if given", auditCmd})
	register(command{"sessions", "list the TLS sessions with version, cipher and JA4", sessionsCmd})
	register(command{"session", "show one session: both hellos, fingerprints and certificates", sessionCmd})
	register(command{"fingerprints", "list the client fingerprints and the software behind them", fingerprintsCmd})
	register(command{"fingerprint", "show one JA4: its hello, the hosts that sent it and where", fingerprintCmd})
	register(command{"clients", "list the client hosts and the software they ran", clientsCmd})
	register(command{"client", "show one client: its software, destinations and findings", clientCmd})
	register(command{"servers", "list the servers with what they agreed to and their certificates", serversCmd})
	register(command{"server", "show one server: its certificates, clients and findings", serverCmd})
	register(command{"learn", "write a policy from a capture of a healthy network", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings glyphscan can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt scan.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming the networks and the software allowed on them")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, *policy.Policy, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, nil, err
	}
	c, err := load(context.Background(), names, scan.Options{Policy: p}, os.Stdin)
	if err != nil {
		return nil, nil, err
	}
	in := c.Info()
	if in.Error != "" {
		fmt.Fprintf(stderr, "glyphscan: stopped early: %s\n", in.Error)
	}
	if s := c.View().Summary; in.Frames > 0 && s.Sessions == 0 {
		fmt.Fprintln(stderr, "glyphscan: no TLS handshake in the capture: capture the start of connections, with a filter such as \"tcp port 443\"")
	}
	return c, p, nil
}

// files checks that a command was given capture files.
func files(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as glyphscan checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != scan.Warn && *failOn != scan.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, p, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	pol := ""
	if p != nil {
		pol = p.Source
	}
	if err := report.Audit(stdout, v, pol, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

// listCmd is a command that lists one part of the view.
func listCmd(name string, write func(io.Writer, capture.View, string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if err := files(fs); err != nil {
			return err
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return write(stdout, c.View(), *format)
	}
}

var (
	sessionsCmd     = listCmd("sessions", func(w io.Writer, v capture.View, f string) error { return report.Sessions(w, v.Sessions, f) })
	fingerprintsCmd = listCmd("fingerprints", func(w io.Writer, v capture.View, f string) error {
		return report.Fingerprints(w, v.Fingerprints, f)
	})
	clientsCmd = listCmd("clients", func(w io.Writer, v capture.View, f string) error { return report.Clients(w, v.Clients, f) })
	serversCmd = listCmd("servers", func(w io.Writer, v capture.View, f string) error { return report.Servers(w, v.Servers, f) })
)

// detailCmd is a command that shows one thing of a capture, named by a
// flag.
func detailCmd(name, flagName, flagHelp string, show func(c *capture.Capture, key string, w io.Writer, format string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "-"+flagName+" "+flagName+" capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		key := fs.String(flagName, "", flagHelp)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 || *key == "" {
			fs.Usage()
			return errUsage
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return show(c, *key, stdout, *format)
	}
}

var (
	sessionCmd = detailCmd("session", "id", "session, as sessions lists it (s1, s2...)", func(c *capture.Capture, id string, w io.Writer, f string) error {
		d, ok := c.Session(id)
		if !ok {
			return errors.New("no session with that name; run sessions to list them")
		}
		return report.SessionDetail(w, d, f)
	})
	fingerprintCmd = detailCmd("fingerprint", "ja4", "JA4 of the client, as fingerprints lists it", func(c *capture.Capture, ja4 string, w io.Writer, f string) error {
		d, ok := c.Fingerprint(ja4)
		if !ok {
			return errors.New("no client sent that JA4; run fingerprints to list them")
		}
		return report.FingerprintDetail(w, d, f)
	})
	clientCmd = detailCmd("client", "addr", "address of the client", func(c *capture.Capture, addr string, w io.Writer, f string) error {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("-addr: %w", err)
		}
		d, ok := c.Client(a.Unmap())
		if !ok {
			return errors.New("no TLS from that address; run clients to list them")
		}
		return report.ClientDetail(w, d, f)
	})
	serverCmd = detailCmd("server", "addr", "address and port of the server, such as 203.0.113.10:443", func(c *capture.Capture, addr string, w io.Writer, f string) error {
		a, err := netip.ParseAddrPort(addr)
		if err != nil {
			return fmt.Errorf("-addr: %w", err)
		}
		d, ok := c.Server(netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
		if !ok {
			return errors.New("no TLS to that address and port; run servers to list them")
		}
		return report.ServerDetail(w, d, f)
	})
)

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, scan.Options{}, os.Stdin)
	if err != nil {
		return err
	}
	d := c.Learn()
	for _, s := range d.Skipped {
		fmt.Fprintf(stderr, "glyphscan: left out %s: %s\n", s.What, s.Why)
	}
	p := d.Policy
	if len(p.Clients) == 0 && len(p.Networks) == 0 {
		return errors.New("no TLS handshake from a client in this capture: nothing to learn")
	}
	comment := "Learned by glyphscan from " + c.Info().Name + ".\nEvery client listed was seen in the capture: check each label before you rely on it."
	if *out == "" {
		return policy.Format(stdout, p, comment)
	}
	var b strings.Builder
	if err := policy.Format(&b, p, comment); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(p.Networks), "network"), count(len(p.Clients), "known client"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as glyphscan reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		l := p.Limits()
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s, %s; TLS %s or newer, warns %s before a certificate expires.",
			p.Source, count(len(p.Networks), "network"), count(len(p.Clients), "known client"), count(len(p.Denied), "denied fingerprint"),
			policy.VersionText(l.MinVersion), days(l.ExpiryWarning)))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// days writes a duration in whole days.
func days(d time.Duration) string { return count(int(d.Hours()/24), "day") }

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "x") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
