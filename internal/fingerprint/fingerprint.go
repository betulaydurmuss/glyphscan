// Package fingerprint turns TLS hellos into the fingerprints that name
// the software behind them: JA3 and JA3S, and JA4 and JA4S from the FoxIO
// JA4+ family. JA3 hashes the lists in the order they were sent, so a
// client that shuffles its extensions, as current browsers do, gets a new
// JA3 for every connection; JA4 sorts them first and stays the same.
package fingerprint

import (
	"crypto/md5" //nolint:gosec // JA3 is defined as an MD5 hash; it names software, it does not protect anything
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/glyphscan/internal/hello"
)

// Client is the fingerprints of one ClientHello.
type Client struct {
	JA3 string `json:"ja3"`
	// JA3Raw is the string JA3 hashes.
	JA3Raw string `json:"ja3_raw"`
	JA4    string `json:"ja4"`
	// JA4Raw is JA4 with the sorted lists written out instead of hashed.
	JA4Raw string `json:"ja4_raw"`
}

// Server is the fingerprints of one ServerHello.
type Server struct {
	JA3S    string `json:"ja3s"`
	JA3SRaw string `json:"ja3s_raw"`
	JA4S    string `json:"ja4s"`
}

// Of fingerprints a ClientHello.
func Of(c *hello.ClientHello) Client {
	raw := ja3Raw(c)
	a, ciphers, exts, sigs := ja4Parts(c)
	return Client{
		JA3:    md5hex(raw),
		JA3Raw: raw,
		JA4:    a + "_" + hash12(ciphers) + "_" + hash12(exts+sigs),
		JA4Raw: a + "_" + ciphers + "_" + exts + sigs,
	}
}

// OfServer fingerprints a ServerHello.
func OfServer(s *hello.ServerHello) Server {
	raw := ja3sRaw(s)
	return Server{JA3S: md5hex(raw), JA3SRaw: raw, JA4S: ja4s(s)}
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // see the import
	return hex.EncodeToString(sum[:])
}

// hash12 is the first 12 hex digits of the SHA-256 of s, or twelve zeros
// for an empty list.
func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func decimals[T uint8 | uint16](vs []T) string {
	var parts []string
	for _, v := range vs {
		if !hello.IsGREASE(uint16(v)) {
			parts = append(parts, strconv.Itoa(int(v)))
		}
	}
	return strings.Join(parts, "-")
}

func ja3Raw(c *hello.ClientHello) string {
	return strings.Join([]string{
		strconv.Itoa(int(c.Version)),
		decimals(c.Ciphers),
		decimals(c.Extensions),
		decimals(c.Groups),
		decimals(c.PointFormats),
	}, ",")
}

func ja3sRaw(s *hello.ServerHello) string {
	return strings.Join([]string{strconv.Itoa(int(s.Version)), strconv.Itoa(int(s.Cipher)), decimals(s.Extensions)}, ",")
}

// Version gives the two characters JA4 writes for a protocol version.
func Version(v uint16) string {
	switch v {
	case hello.VersionTLS13:
		return "13"
	case hello.VersionTLS12:
		return "12"
	case hello.VersionTLS11:
		return "11"
	case hello.VersionTLS10:
		return "10"
	case hello.VersionSSL30:
		return "s3"
	case 0x0002:
		return "s2"
	}
	return "00"
}

func count(n int) string { return fmt.Sprintf("%02d", min(n, 99)) }

// alpn gives the first and last character of a protocol name, or of its
// hex form when either is not a letter or digit; "00" for none.
func alpn(p string) string {
	if p == "" {
		return "00"
	}
	alnum := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	if !alnum(p[0]) || !alnum(p[len(p)-1]) {
		h := hex.EncodeToString([]byte(p))
		return h[:1] + h[len(h)-1:]
	}
	return p[:1] + p[len(p)-1:]
}

func hexList(vs []uint16, sorted bool) string {
	var parts []string
	for _, v := range vs {
		if !hello.IsGREASE(v) {
			parts = append(parts, fmt.Sprintf("%04x", v))
		}
	}
	if sorted {
		slices.Sort(parts)
	}
	return strings.Join(parts, ",")
}

func ja4Parts(c *hello.ClientHello) (a, ciphers, exts, sigs string) {
	sni := "i"
	if c.Has(hello.ExtServerName) {
		sni = "d"
	}
	nc, ne := 0, 0
	for _, x := range c.Ciphers {
		if !hello.IsGREASE(x) {
			nc++
		}
	}
	var kept []uint16
	for _, x := range c.Extensions {
		if hello.IsGREASE(x) {
			continue
		}
		ne++
		if x != hello.ExtServerName && x != hello.ExtALPN {
			kept = append(kept, x)
		}
	}
	first := ""
	if len(c.ALPN) > 0 {
		first = c.ALPN[0]
	}
	a = "t" + Version(c.MaxVersion()) + sni + count(nc) + count(ne) + alpn(first)
	ciphers = hexList(c.Ciphers, true)
	exts = hexList(kept, true)
	if len(c.SigAlgs) > 0 && exts != "" {
		sigs = "_" + hexList(c.SigAlgs, false)
	}
	return a, ciphers, exts, sigs
}

func ja4s(s *hello.ServerHello) string {
	n := 0
	for _, x := range s.Extensions {
		if !hello.IsGREASE(x) {
			n++
		}
	}
	a := "t" + Version(s.Negotiated()) + count(n) + alpn(s.ALPN)
	return fmt.Sprintf("%s_%04x_%s", a, s.Cipher, hash12(hexList(s.Extensions, false)))
}
