package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Cert is what glyphscan shows of a certificate.
type Cert struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	Names      []string  `json:"names"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	SelfSigned bool      `json:"selfSigned"`
	Key        string    `json:"key"`
	Signature  string    `json:"signature"`
	Serial     string    `json:"serial"`
	// SHA256 is the fingerprint of the whole certificate.
	SHA256 string `json:"sha256"`
}

func certOf(c *x509.Certificate) Cert {
	sum := sha256.Sum256(c.Raw)
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return Cert{
		Subject:    name(c.Subject.CommonName, c.Subject.Organization),
		Issuer:     name(c.Issuer.CommonName, c.Issuer.Organization),
		Names:      names,
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
		SelfSigned: selfSigned(c),
		Key:        keyOf(c),
		Signature:  c.SignatureAlgorithm.String(),
		Serial:     c.SerialNumber.Text(16),
		SHA256:     hex.EncodeToString(sum[:]),
	}
}

func name(cn string, org []string) string {
	switch {
	case cn != "":
		return cn
	case len(org) > 0:
		return strings.Join(org, ", ")
	}
	return "(no name)"
}

// selfSigned reports whether the certificate is signed by its own key.
func selfSigned(c *x509.Certificate) bool {
	if c.Subject.String() != c.Issuer.String() {
		return false
	}
	// CheckSignatureFrom would demand that the certificate be a CA.
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func keyOf(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

// covers reports whether the certificate is valid for the name.
func covers(c *x509.Certificate, host string) bool { return c.VerifyHostname(host) == nil }
