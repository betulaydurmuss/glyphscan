// Package report writes what the scanner found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/capture"
	"github.com/betulaydurmuss/glyphscan/internal/scan"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", scan.Info, scan.Warn, scan.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && scan.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see glyphscan checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []scan.Finding, o Options) []scan.Finding {
	out := []scan.Finding{}
	for _, f := range fs {
		if o.Level != "" && scan.Rank(f.Level) < scan.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info   `json:"info"`
			Summary  scan.Summary   `json:"summary"`
			Findings []scan.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about: its label and, when they differ,
// its address, fingerprint or server.
func subject(f scan.Finding) string {
	if f.Label == "" || f.Label == f.Subject {
		return f.Subject
	}
	if f.Kind == scan.KindNet {
		return f.Label
	}
	return f.Label + " " + f.Subject
}

// Worst is the worst level among a summary's findings, or "".
func Worst(s scan.Summary) string {
	switch {
	case s.Bad > 0:
		return scan.Bad
	case s.Warn > 0:
		return scan.Warn
	case s.Info > 0:
		return scan.Info
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s scan.Summary) string {
	switch Worst(s) {
	case scan.Bad:
		return "denied software, broken TLS or interception"
	case scan.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, orDash(v.Info.Link), plural(v.Info.Frames, "frame"),
		Dur(time.Duration(v.Summary.Duration*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s (%d established, %d failed) from %s to %s; %s, %s",
		plural(s.Sessions, "session"), s.Established, s.Failed, plural(s.Clients, "client"), plural(s.Servers, "server"),
		plural(s.Fingerprints, "fingerprint"), plural(s.Names, "server name"))
	var vs []string
	for _, v := range sortedKeys(s.Versions) {
		vs = append(vs, fmt.Sprintf("%s %d", v, s.Versions[v]))
	}
	if len(vs) > 0 {
		line += "\nagreed: " + strings.Join(vs, ", ")
	}
	if s.Malformed > 0 {
		line += fmt.Sprintf("; %d unreadable", s.Malformed)
	}
	if s.Dropped > 0 {
		line += fmt.Sprintf("; %d over the limits", s.Dropped)
	}
	if len(s.Networks) > 0 {
		line += "\nnetwork " + strings.Join(s.Networks, ", ")
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []scan.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# TLS audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Fingerprints) > 0 {
		b.WriteString("\n## Client software\n\n")
		if err := table(&b, true, fingerprintHead, fingerprintRows(v.Fingerprints)); err != nil {
			return err
		}
	}
	if len(v.Servers) > 0 {
		b.WriteString("\n## Servers\n\n")
		if err := table(&b, true, serverHead, serverRows(v.Servers)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := scan.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

// list joins at most n items and counts the rest.
func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" +%d", len(xs)-n)
}

// rows writes a list in the given format.
func rows(w io.Writer, format string, v any, head []string, r [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, head, r))
}

func secs(s float64) string {
	if s == 0 {
		return "-"
	}
	return Dur(time.Duration(s * float64(time.Second)))
}

// size writes a byte count for reading.
func size(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

var sessionHead = []string{"Session", "Client", "Server", "Name", "State", "Version", "Cipher", "JA4", "Worst"}

func sessionRows(ss []scan.Session) [][]string {
	out := make([][]string, 0, len(ss))
	for _, s := range ss {
		state := s.State
		if s.Alert != "" {
			state += " (" + s.Alert + ")"
		}
		out = append(out, []string{s.ID, s.Client, s.Server, orDash(s.ServerName), state, orDash(s.Version), orDash(s.Cipher), s.JA4, orDash(s.Worst)})
	}
	return out
}

// Sessions writes one line per TLS session.
func Sessions(w io.Writer, ss []scan.Session, format string) error {
	return rows(w, format, ss, sessionHead, sessionRows(ss))
}

var fingerprintHead = []string{"JA4", "Software", "Version", "Hosts", "Sessions", "JA3 values", "Names", "Worst"}

func fingerprintRows(fs []scan.Fingerprint) [][]string {
	out := make([][]string, 0, len(fs))
	for _, f := range fs {
		label := f.Label
		switch f.Policy {
		case "client":
			label += " (policy)"
		case "denied":
			label += " (denied)"
		}
		out = append(out, []string{f.JA4, label, f.Version, fmt.Sprint(len(f.Clients)), fmt.Sprint(f.Sessions), fmt.Sprint(len(f.JA3)),
			orDash(list(f.Names, 2)), orDash(f.Worst)})
	}
	return out
}

// Fingerprints writes one line per client fingerprint.
func Fingerprints(w io.Writer, fs []scan.Fingerprint, format string) error {
	return rows(w, format, fs, fingerprintHead, fingerprintRows(fs))
}

var clientHead = []string{"Client", "Software", "Fingerprints", "Sessions", "Failed", "Servers", "Names", "Worst"}

func clientRows(cs []scan.Client) [][]string {
	out := make([][]string, 0, len(cs))
	for _, c := range cs {
		addr := c.Addr
		if !c.Local {
			addr += " (outside)"
		}
		out = append(out, []string{addr, c.Label, fmt.Sprint(len(c.Fingerprints)), fmt.Sprint(c.Sessions), fmt.Sprint(c.Failed),
			fmt.Sprint(c.Servers), orDash(list(c.Names, 2)), orDash(c.Worst)})
	}
	return out
}

// Clients writes one line per client host.
func Clients(w io.Writer, cs []scan.Client, format string) error {
	return rows(w, format, cs, clientHead, clientRows(cs))
}

var serverHead = []string{"Server", "Names", "Versions", "Ciphers", "Certificate", "Sessions", "Clients", "Worst"}

func certLine(c *scan.Cert) string {
	if c == nil {
		return "-"
	}
	s := c.Subject + ", until " + c.NotAfter.Format(time.DateOnly)
	if c.SelfSigned {
		s += ", self-signed"
	}
	return s
}

func serverRows(ss []scan.Server) [][]string {
	out := make([][]string, 0, len(ss))
	for _, s := range ss {
		addr := s.Addr
		if s.Local {
			addr += " (inside)"
		}
		out = append(out, []string{addr, orDash(list(s.Names, 2)), orDash(strings.Join(s.Versions, ", ")), orDash(list(s.Ciphers, 1)),
			certLine(s.Certificate), fmt.Sprint(s.Sessions), fmt.Sprint(s.Clients), orDash(s.Worst)})
	}
	return out
}

// Servers writes one line per server.
func Servers(w io.Writer, ss []scan.Server, format string) error {
	return rows(w, format, ss, serverHead, serverRows(ss))
}

// doc writes a detail page: a title, a table of settings, sections and
// the findings.
type doc struct {
	b  strings.Builder
	md bool
}

func (d *doc) title(kind, name string) {
	if d.md {
		fmt.Fprintf(&d.b, "# %s %s\n\n", kind, mdEscape(name))
	} else {
		fmt.Fprintf(&d.b, "%s %s\n\n", strings.ToLower(kind), name)
	}
}

func (d *doc) head(s string) {
	if d.md {
		fmt.Fprintf(&d.b, "\n## %s\n\n", s)
	} else {
		fmt.Fprintf(&d.b, "\n%s\n", strings.ToUpper(s))
	}
}

// table writes into a strings.Builder, which cannot fail.
func (d *doc) table(head []string, rows [][]string) { _ = table(&d.b, d.md, head, rows) }

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (d *doc) findings(fs []scan.Finding) {
	d.head("Findings")
	if len(fs) == 0 {
		d.b.WriteString("None.\n")
	}
	for _, f := range fs {
		if d.md {
			fmt.Fprintf(&d.b, "- **%s** %s: %s\n", f.Level, mdEscape(f.Title), mdEscape(f.Detail))
		} else {
			fmt.Fprintf(&d.b, "%-4s  %s: %s\n", f.Level, f.Code, f.Detail)
		}
	}
}

func detail(w io.Writer, format string, v any, fill func(d *doc) error) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	d := &doc{md: format == Markdown}
	return flush(w, &d.b, fill(d))
}

func itemRows(items []scan.Item) [][]string {
	out := make([][]string, 0, len(items))
	for _, it := range items {
		out = append(out, []string{it.Code, it.Name, orDash(it.Note)})
	}
	return out
}

// hello writes the lists of a ClientHello.
func (d *doc) hello(h scan.HelloView) {
	for _, part := range []struct {
		name  string
		items []scan.Item
	}{
		{"Cipher suites", h.Ciphers}, {"Extensions", h.Extensions}, {"Supported versions", h.Versions},
		{"Groups", h.Groups}, {"Key shares", h.KeyShares}, {"Signature algorithms", h.SigAlgs},
	} {
		if len(part.items) == 0 {
			continue
		}
		d.head(part.name)
		d.table([]string{"code", "name", "note"}, itemRows(part.items))
	}
}

func (d *doc) chain(cs []scan.Cert) {
	if len(cs) == 0 {
		return
	}
	d.head("Certificates")
	r := make([][]string, 0, len(cs))
	for _, c := range cs {
		self := "no"
		if c.SelfSigned {
			self = "yes"
		}
		r = append(r, []string{c.Subject, c.Issuer, orDash(list(c.Names, 3)), c.NotBefore.Format(time.DateOnly), c.NotAfter.Format(time.DateOnly), c.Key, self})
	}
	d.table([]string{"subject", "issuer", "names", "from", "until", "key", "self-signed"}, r)
}

func (d *doc) uses(title, what string, us []scan.Use) {
	if len(us) == 0 {
		return
	}
	d.head(title)
	r := make([][]string, 0, len(us))
	for _, u := range us {
		r = append(r, []string{u.Key, orDash(u.Label), fmt.Sprint(u.Sessions), clockTime(u.First), clockTime(u.Last)})
	}
	d.table([]string{what, "with", "sessions", "first", "last"}, r)
}

// SessionDetail writes one session in full: both hellos, the
// fingerprints, the certificates and the findings.
func SessionDetail(w io.Writer, s scan.SessionDetail, format string) error {
	return detail(w, format, s, func(d *doc) error {
		d.title("Session", s.ID)
		state := s.State
		if s.Alert != "" {
			state += " (" + s.Alert + ")"
		}
		settings := [][]string{
			{"client", s.Client + " (" + s.Label + ")"},
			{"server", s.Server},
			{"server name", orDash(s.ServerName)},
			{"state", state},
			{"offered", s.Offered + ", ALPN " + orDash(strings.Join(s.Hello.ALPN, " "))},
			{"agreed", orDash(strings.TrimSpace(s.Version + " " + s.Cipher + " " + s.ALPN))},
			{"JA4", s.JA4},
			{"JA4_r", s.JA4Raw},
			{"JA3", s.JA3 + " (" + s.JA3Raw + ")"},
			{"JA4S", orDash(s.JA4S)},
			{"JA3S", orDash(strings.TrimSpace(s.JA3S + " " + paren(s.JA3SRaw)))},
			{"time", clockTime(s.Start) + ", answered after " + secs(s.Setup) + ", lasted " + secs(s.Duration)},
			{"bytes", size(s.Up) + " up, " + size(s.Down) + " down"},
		}
		d.table([]string{"setting", "value"}, settings)
		d.hello(s.Hello)
		if s.Reply != nil {
			d.head("Server hello")
			sh := [][]string{{"version", s.Reply.Version}, {"cipher", strings.TrimSpace(s.Reply.Cipher.Name + " " + paren(s.Reply.Cipher.Note))}}
			var exts []string
			for _, e := range s.Reply.Extensions {
				exts = append(exts, e.Name)
			}
			sh = append(sh, []string{"extensions", orDash(strings.Join(exts, ", "))})
			d.table([]string{"setting", "value"}, sh)
		}
		d.chain(s.Chain)
		d.findings(s.Findings)
		return nil
	})
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return "(" + s + ")"
}

// FingerprintDetail writes one fingerprint in full: the hello behind it,
// the hosts that sent it, where they went and the findings.
func FingerprintDetail(w io.Writer, f scan.FingerprintDetail, format string) error {
	return detail(w, format, f, func(d *doc) error {
		d.title("Fingerprint", f.JA4)
		pol := "not named"
		switch f.Policy {
		case "client":
			pol = "a client of the policy"
		case "denied":
			pol = "denied by the policy"
		}
		settings := [][]string{
			{"software", f.Label + " (" + f.Family + ")"},
			{"policy", pol},
			{"JA4_r", f.JA4Raw},
			{"JA3", fmt.Sprintf("%d different: %s", len(f.JA3), list(f.JA3, 3))},
			{"best version", f.Version},
			{"ALPN", orDash(strings.Join(f.ALPN, " "))},
			{"seen", fmt.Sprintf("%s from %s, %s to %s", plural(f.Sessions, "session"), plural(len(f.Clients), "host"), clockTime(f.First), clockTime(f.Last))},
		}
		d.table([]string{"setting", "value"}, settings)
		d.uses("Hosts", "host", f.Hosts)
		d.uses("Destinations", "name", f.Targets)
		d.hello(f.Hello)
		d.findings(f.Findings)
		return nil
	})
}

// ClientDetail writes one client in full: the software it ran, where it
// went and the findings.
func ClientDetail(w io.Writer, c scan.ClientDetail, format string) error {
	return detail(w, format, c, func(d *doc) error {
		d.title("Client", c.Addr)
		where := "inside the network"
		if !c.Local {
			where = "outside the network"
		}
		settings := [][]string{
			{"software", c.Label},
			{"where", where},
			{"sessions", fmt.Sprintf("%d, %d failed, to %s", c.Sessions, c.Failed, plural(c.Servers, "server"))},
			{"seen", clockTime(c.First) + " to " + clockTime(c.Last)},
		}
		d.table([]string{"setting", "value"}, settings)
		d.uses("Software", "JA4", c.Uses)
		d.uses("Destinations", "name", c.Targets)
		d.findings(c.Findings)
		return nil
	})
}

// ServerDetail writes one server in full: what it agreed to, its
// certificates, the software that used it and the findings.
func ServerDetail(w io.Writer, s scan.ServerDetail, format string) error {
	return detail(w, format, s, func(d *doc) error {
		d.title("Server", s.Addr)
		where := "outside the network"
		if s.Local {
			where = "inside the network"
		}
		settings := [][]string{
			{"names", orDash(strings.Join(s.Names, ", "))},
			{"where", where},
			{"versions", orDash(strings.Join(s.Versions, ", "))},
			{"ciphers", orDash(strings.Join(s.Ciphers, ", "))},
			{"JA4S", orDash(strings.Join(s.JA4S, ", "))},
			{"sessions", fmt.Sprintf("%d from %s", s.Sessions, plural(s.Clients, "client"))},
		}
		d.table([]string{"setting", "value"}, settings)
		d.chain(s.Chain)
		d.uses("Software", "JA4", s.Uses)
		d.findings(s.Findings)
		return nil
	})
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, scan.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range scan.Checks {
			pol := ""
			if c.Policy {
				pol = ", needs a policy"
			}
			fmt.Fprintf(&b, "## %s (%s%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, pol, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	out := make([][]string, 0, len(scan.Checks))
	for _, c := range scan.Checks {
		pol := ""
		if c.Policy {
			pol = "policy"
		}
		out = append(out, []string{c.Level, c.Code, c.Title, pol})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title", "needs"}, out))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
