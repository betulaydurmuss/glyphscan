package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/glyphscan/internal/demo"
	"github.com/betulaydurmuss/glyphscan/internal/pcap"
)

const loaderJA4 = "t12i070500_86b16ec9ee9c_3883367850d7"

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo capture and its policy.
func demoFiles(t *testing.T) (pcapFile, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	pcapFile, policyFile = filepath.Join(dir, "demo.pcap"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", pcapFile, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return pcapFile, policyFile
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never sends a packet") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "glyphscan dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{
		{"audit"}, {"sessions"}, {"fingerprints"}, {"clients"}, {"servers"}, {"learn"}, {"policy"},
		{"session", "x.pcap"}, {"fingerprint", "-ja4", "x"}, {"client", "-addr", "192.0.2.1"}, {"server", "-addr", "192.0.2.1:443"},
	} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAudit(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("audit", "-policy", pol, file)
	if code != 0 || !strings.Contains(out, "denied software, broken TLS or interception") || !strings.Contains(out, "denied-fingerprint") ||
		!strings.Contains(out, "policy demo.policy") || !strings.Contains(out, "interception") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("audit", "-format", "json", "-code", "beaconing", file)
	var v struct {
		Summary  struct{ Sessions int }
		Findings []struct{ Code, Subject string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Summary.Sessions != 312 || len(v.Findings) != 1 || v.Findings[0].Subject != "192.0.2.27" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("audit", "-policy", pol, "-fail-on", "bad", file); code != 1 {
		t.Fatal("a denied fingerprint should fail -fail-on bad")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-level", "loud"}, {"-code", "nope"}, {"-format", "xml"}, {"-policy", filepath.Join(t.TempDir(), "none")}} {
		if code, _, stderr := call(append(append([]string{"audit"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("audit", "-format", "markdown", "-limit", "1", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || !strings.Contains(out, "# TLS audit: 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestAuditStdin(t *testing.T) {
	file, pol := demoFiles(t)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("fingerprints", "-policy", pol, "-"); code != 0 || !strings.Contains(out, "office browser (policy)") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	file, _ := demoFiles(t)
	data, _ := os.ReadFile(file)
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("audit", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "LEVEL") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestDetails(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("session", "-policy", pol, "-id", "s1", file)
	if code != 0 || !strings.Contains(out, "session s1") || !strings.Contains(out, "CIPHER SUITES") || !strings.Contains(out, "CERTIFICATES") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("session", "-id", "nope", file); code != 1 || !strings.Contains(stderr, "run sessions") {
		t.Fatal(stderr)
	}
	code, out, _ = call("fingerprint", "-policy", pol, "-ja4", loaderJA4, "-format", "json", file)
	if code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, `"policy": "denied"`) {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("fingerprint", "-ja4", "t13d_nope", file); code != 1 || !strings.Contains(stderr, "run fingerprints") {
		t.Fatal(stderr)
	}
	code, out, _ = call("client", "-policy", pol, "-addr", "::ffff:192.0.2.27", file)
	if code != 0 || !strings.Contains(out, "client 192.0.2.27") || !strings.Contains(out, "beaconing") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("client", "-addr", "192.0.2.250", file); code != 1 || !strings.Contains(stderr, "run clients") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("client", "-addr", "x", file); code != 1 || !strings.Contains(stderr, "-addr") {
		t.Fatal(stderr)
	}
	code, out, _ = call("server", "-addr", "[::ffff:192.0.2.40]:443", file)
	if code != 0 || !strings.Contains(out, "server 192.0.2.40:443") || !strings.Contains(out, "expired-certificate") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("server", "-addr", "192.0.2.40:8443", file); code != 1 || !strings.Contains(stderr, "run servers") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("server", "-addr", "192.0.2.40", file); code != 1 || !strings.Contains(stderr, "-addr") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("clients", "-policy", pol, "-format", "markdown", file); code != 0 || !strings.Contains(out, "| 192.0.2.27 | loader from the March incident |") {
		t.Fatal(out)
	}
	if code, out, _ := call("servers", file); code != 0 || !strings.Contains(out, "printer.example.org, until 2026-10-15, self-signed") {
		t.Fatal(out)
	}
	if code, out, _ := call("sessions", "-format", "json", file); code != 0 || !strings.Contains(out, `"serverName": "bank.example.com"`) {
		t.Fatal(out)
	}
}

func TestNoTLS(t *testing.T) {
	dir := t.TempDir()
	eth := filepath.Join(dir, "eth.pcap")
	var b bytes.Buffer
	w, _ := pcap.NewWriter(&b, pcap.LinkEthernet)
	_ = w.Write(demo.Start, make([]byte, 60))
	_ = os.WriteFile(eth, b.Bytes(), 0o600)
	code, _, stderr := call("sessions", eth)
	if code != 0 || !strings.Contains(stderr, "tcp port 443") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "frames to") || strings.Contains(stdout, "policy") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 40_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-policy", "x", "-no-policy"); code != 1 || !strings.Contains(stderr, "contradict") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-policy", filepath.Join(t.TempDir(), "missing.policy")); code != 1 {
		t.Fatal("missing policy")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8767", "a b"); got != "http://127.0.0.1:8767/?token=a+b" {
		t.Fatal(got)
	}
}
