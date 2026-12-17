package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/glyphscan/internal/capture"
	"github.com/betulaydurmuss/glyphscan/internal/demo"
	"github.com/betulaydurmuss/glyphscan/internal/policy"
	"github.com/betulaydurmuss/glyphscan/internal/scan"
)

func demoBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTest(t *testing.T, token string, maxUpload int64) (*httptest.Server, *capture.Set) {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	set := capture.NewSet(scan.Options{Policy: p})
	c := set.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), bytes.NewReader(demoBytes(t))); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{Set: set, Token: token, MaxUpload: maxUpload, Heartbeat: 50 * time.Millisecond, Meta: Meta{Version: "test", Mode: "files"}}))
	t.Cleanup(srv.Close)
	return srv, set
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	return resp
}

func TestAPI(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	var meta struct {
		Version  string
		Uploads  bool
		Policy   bool
		Captures []capture.Info
	}
	resp := get(t, srv.URL+"/api/meta", &meta)
	if meta.Version != "test" || meta.Uploads || !meta.Policy || len(meta.Captures) != 1 {
		t.Fatalf("%+v", meta)
	}
	if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("headers")
	}
	var v struct {
		Summary      struct{ Sessions, Fingerprints, Clients, Bad int }
		Sessions     []struct{ ID, State string }
		Fingerprints []struct{ JA4, Label string }
		Clients      []struct{ Addr, Worst string }
		Servers      []struct{ Addr string }
		Findings     []struct{ Code string }
		Activity     struct{ Hellos []int }
	}
	get(t, srv.URL+"/api/captures/1", &v)
	if v.Summary.Bad != 6 || len(v.Sessions) != 312 || len(v.Fingerprints) != 14 || len(v.Clients) != 16 || len(v.Servers) != 12 ||
		len(v.Findings) != 56 || len(v.Activity.Hellos) == 0 {
		t.Fatalf("%+v", v.Summary)
	}
	var sd struct {
		ID, JA4, JA3 string
		Hello        struct{ Ciphers []struct{ Code, Name string } }
		Reply        *struct{ Version string } `json:"serverHello"`
		Chain        []struct{ Subject string }
	}
	get(t, srv.URL+"/api/captures/1/sessions/s1", &sd)
	if sd.ID != "s1" || len(sd.Hello.Ciphers) != 16 || sd.Reply == nil || sd.Reply.Version != "TLS 1.2" || len(sd.Chain) != 1 {
		t.Fatalf("%+v", sd)
	}
	var fd struct {
		JA4, Label, Policy string
		Hosts              []struct{ Key string }
		Findings           []struct{ Code string }
	}
	get(t, srv.URL+"/api/captures/1/fingerprints/t12i070500_86b16ec9ee9c_3883367850d7", &fd)
	if fd.Policy != "denied" || len(fd.Hosts) != 1 || fd.Hosts[0].Key != "192.0.2.27" || len(fd.Findings) == 0 {
		t.Fatalf("%+v", fd)
	}
	var cd struct {
		Addr, Worst string
		Beats       []struct{ Gap float64 }
	}
	get(t, srv.URL+"/api/captures/1/clients/::ffff:192.0.2.27", &cd)
	if cd.Addr != "192.0.2.27" || cd.Worst != "bad" || len(cd.Beats) < 13 {
		t.Fatalf("%+v", cd)
	}
	var svd struct {
		Addr  string
		Chain []struct{ SelfSigned bool }
	}
	get(t, srv.URL+"/api/captures/1/servers/[::ffff:192.0.2.40]:443", &svd)
	if svd.Addr != "192.0.2.40:443" || len(svd.Chain) != 1 || !svd.Chain[0].SelfSigned {
		t.Fatalf("%+v", svd)
	}
	var d Draft
	get(t, srv.URL+"/api/captures/1/learn", &d)
	if !strings.Contains(d.Text, "network 192.0.2.0/24") || strings.Contains(d.Text, "t12i070500_86b16ec9ee9c_3883367850d7") ||
		len(d.Skipped) == 0 || !strings.Contains(d.Text, "check each label") {
		t.Fatalf("%+v", d)
	}
	var pv struct {
		Policy struct {
			Clients []struct{ Fingerprint string }
			Denied  []struct{ Fingerprint string }
		}
		Text string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if len(pv.Policy.Clients) != 4 || len(pv.Policy.Denied) != 1 || !strings.Contains(pv.Text, "min-version 1.2") {
		t.Fatalf("%+v", pv)
	}
	var checks []struct{ Code string }
	get(t, srv.URL+"/api/checks", &checks)
	if len(checks) != len(scan.Checks) {
		t.Fatal(len(checks))
	}
	for path, code := range map[string]int{
		"/api/captures/9":                              http.StatusNotFound,
		"/api/captures/9/clients/192.0.2.1":            http.StatusNotFound,
		"/api/captures/1/clients/192.0.2.250":          http.StatusNotFound,
		"/api/captures/1/clients/x":                    http.StatusBadRequest,
		"/api/captures/1/clients/fe80::1%25eth0":       http.StatusBadRequest,
		"/api/captures/9/servers/192.0.2.1:443":        http.StatusNotFound,
		"/api/captures/1/servers/192.0.2.1:443":        http.StatusNotFound,
		"/api/captures/1/servers/192.0.2.1":            http.StatusBadRequest,
		"/api/captures/1/servers/[fe80::1%25eth0]:443": http.StatusBadRequest,
		"/api/captures/9/sessions/s1":                  http.StatusNotFound,
		"/api/captures/1/sessions/s9999":               http.StatusNotFound,
		"/api/captures/9/fingerprints/x":               http.StatusNotFound,
		"/api/captures/1/fingerprints/nope":            http.StatusNotFound,
		"/api/captures/1/report?format=pdf":            http.StatusBadRequest,
		"/healthz":                                     http.StatusOK,
		"/":                                            http.StatusOK,
	} {
		if r := get(t, srv.URL+path, nil); r.StatusCode != code {
			t.Errorf("%s: %d, want %d", path, r.StatusCode, code)
		}
	}
}
func TestNoPolicy(t *testing.T) {
	set := capture.NewSet(scan.Options{})
	srv := httptest.NewServer(New(Options{Set: set}))
	defer srv.Close()
	var pv struct {
		Policy *struct{}
		Text   string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if pv.Policy != nil || pv.Text != "" {
		t.Fatalf("%+v", pv)
	}
}

func TestReport(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	resp, err := http.Get(srv.URL + "/api/captures/1/report")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "# TLS audit: demo.pcap") || !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="glyphscan-demo.md"`) {
		t.Fatalf("%s %s", resp.Header.Get("Content-Disposition"), b[:40])
	}
	r := get(t, srv.URL+"/api/captures/1/report?format=json", nil)
	if r.Header.Get("Content-Type") != "application/json" {
		t.Fatal(r.Header.Get("Content-Type"))
	}
	r = get(t, srv.URL+"/api/captures/1/report?format=table", nil)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatal(r.Header.Get("Content-Type"))
	}
}

func TestToken(t *testing.T) {
	srv, _ := newTest(t, "s3cret", 0)
	if r := get(t, srv.URL+"/api/meta", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=wrong", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=s3cret", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("query token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer: %v %v", resp, err)
	}
	resp.Body.Close()
	// The page itself needs no token; it asks for one.
	if r := get(t, srv.URL+"/", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("page: %d", r.StatusCode)
	}
}

func post(t *testing.T, url string, body []byte) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestUpload(t *testing.T) {
	srv, set := newTest(t, "", 64<<20)
	code, m := post(t, srv.URL+"/api/captures?name=../../etc/other%20one.pcap", demoBytes(t))
	if code != http.StatusCreated || m["name"] != "other_one.pcap" || m["id"] != "2" {
		t.Fatalf("%d %v", code, m)
	}
	if len(set.Infos()) != 2 {
		t.Fatal("capture not added")
	}
	code, _ = post(t, srv.URL+"/api/captures?name=x", []byte("plain text, not packets"))
	if code != http.StatusUnsupportedMediaType || len(set.Infos()) != 2 {
		t.Fatalf("text upload: %d, %d captures", code, len(set.Infos()))
	}

	small, _ := newTest(t, "", 1000)
	if code, _ := post(t, small.URL+"/api/captures", demoBytes(t)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", code)
	}
	off, _ := newTest(t, "", 0)
	if code, _ := post(t, off.URL+"/api/captures", demoBytes(t)); code != http.StatusForbidden {
		t.Fatalf("uploads off: %d", code)
	}
}

func TestPolicyCheck(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	code, m := post(t, srv.URL+"/api/policy/check", []byte("network 192.0.2.0/24\nmin-version 1.3\n"))
	if code != http.StatusOK || m["ok"] != true || m["policy"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	code, m = post(t, srv.URL+"/api/policy/check", []byte("network 192.0.2.0/24\nmin-version 2.0\n"))
	if code != http.StatusOK || m["ok"] != false || !strings.HasPrefix(m["error"].(string), "policy:2:") {
		t.Fatalf("%d %v", code, m)
	}
	if code, _ := post(t, srv.URL+"/api/policy/check", bytes.Repeat([]byte("#"), 70<<10)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("long body: %d", code)
	}
}

func TestStream(t *testing.T) {
	srv, set := newTest(t, "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var events []string
	beat := false
	added := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			events = append(events, strings.TrimPrefix(line, "event: "))
			if !added {
				added = true
				set.Add("second", "x")
			}
		}
		if strings.HasPrefix(line, ": beat") {
			beat = true
		}
		if len(events) >= 2 && beat {
			break
		}
	}
	if len(events) < 2 || events[0] != "hello" || events[1] != "captures" || !beat {
		t.Fatalf("events %v beat %v", events, beat)
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{"": "capture", "a b.pcap": "a_b.pcap", `..\..\x.pcap`: "x.pcap", "/": "capture", strings.Repeat("a", 100): strings.Repeat("a", 80)}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}
