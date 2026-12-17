// Package hello reads the clear part of a TLS handshake (RFC 8446 and
// RFC 5246): the records of each direction, the ClientHello and
// ServerHello with every extension glyphscan fingerprints, the server's
// certificates while TLS 1.2 still sends them in the clear, and alerts.
// It also writes them, for tests and the demo.
package hello

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// Record content types.
const (
	TypeChangeCipherSpec = 20
	TypeAlert            = 21
	TypeHandshake        = 22
	TypeApplicationData  = 23
)

// Handshake message types.
const (
	MsgClientHello     = 1
	MsgServerHello     = 2
	MsgCertificate     = 11
	MsgServerHelloDone = 14
)

// Extension types.
const (
	ExtServerName          = 0x0000
	ExtStatusRequest       = 0x0005
	ExtSupportedGroups     = 0x000a
	ExtPointFormats        = 0x000b
	ExtSignatureAlgorithms = 0x000d
	ExtHeartbeat           = 0x000f
	ExtALPN                = 0x0010
	ExtSCT                 = 0x0012
	ExtPadding             = 0x0015
	ExtExtendedMaster      = 0x0017
	ExtSessionTicket       = 0x0023
	ExtPreSharedKey        = 0x0029
	ExtEarlyData           = 0x002a
	ExtSupportedVersions   = 0x002b
	ExtPSKModes            = 0x002d
	ExtKeyShare            = 0x0033
	ExtECH                 = 0xfe0d
	ExtRenegotiationInfo   = 0xff01
)

// Protocol versions.
const (
	VersionSSL30 = 0x0300
	VersionTLS10 = 0x0301
	VersionTLS11 = 0x0302
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304
)

// Limits on what is read, so a hostile stream cannot make the parser
// allocate much.
const (
	// MaxFlight is how much of a direction is kept: the handshake is over
	// long before.
	MaxFlight    = 64 << 10
	maxList      = 512
	maxCerts     = 10
	maxALPN      = 16
	maxNameBytes = 255
)

// Errors.
var (
	// ErrNotTLS marks a stream that does not start with a TLS record.
	ErrNotTLS = errors.New("not TLS")
	// ErrMalformed marks a TLS record or message whose lengths or contents
	// do not add up.
	ErrMalformed = errors.New("malformed TLS")
)

// IsGREASE reports whether v is one of the reserved values of RFC 8701
// that clients sprinkle into lists to keep servers tolerant.
func IsGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// VersionName names a protocol version.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL30:
		return "SSL 3.0"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	case 0x0002:
		return "SSL 2.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

// ClientHello is what a client offers.
type ClientHello struct {
	// Version is the legacy_version field: 0x0303 for every TLS 1.3
	// client, which says what it really supports in SupportedVersions.
	Version     uint16
	SessionID   int
	Ciphers     []uint16
	Compression []uint8
	// Extensions lists the extension types in the order they were sent.
	Extensions   []uint16
	ServerName   string
	ALPN         []string
	Versions     []uint16
	Groups       []uint16
	PointFormats []uint8
	SigAlgs      []uint16
	KeyShares    []uint16
}

// MaxVersion is the highest version the client supports, ignoring GREASE.
func (c *ClientHello) MaxVersion() uint16 {
	v := uint16(0)
	for _, x := range c.Versions {
		if !IsGREASE(x) && x > v {
			v = x
		}
	}
	if v == 0 {
		v = c.Version
	}
	return v
}

// Has reports whether the client sent extension t.
func (c *ClientHello) Has(t uint16) bool { return slices.Contains(c.Extensions, t) }

// ServerHello is what a server picked.
type ServerHello struct {
	Version     uint16
	Cipher      uint16
	Compression uint8
	Extensions  []uint16
	// Selected is the version of supported_versions, for TLS 1.3.
	Selected uint16
	ALPN     string
	// Retry marks a HelloRetryRequest: a ServerHello with the special
	// random that asks the client to try again with another key share.
	Retry bool
}

// Negotiated is the version the server chose.
func (s *ServerHello) Negotiated() uint16 {
	if s.Selected != 0 {
		return s.Selected
	}
	return s.Version
}

// Has reports whether the server sent extension t.
func (s *ServerHello) Has(t uint16) bool { return slices.Contains(s.Extensions, t) }

// Alert is a TLS alert.
type Alert struct {
	Level, Description uint8
}

// Fatal reports whether the alert ends the connection.
func (a Alert) Fatal() bool { return a.Level == 2 }

// Flight is what one direction of a connection said in the clear.
type Flight struct {
	// Version is the record layer version of the first record.
	Version     uint16
	Records     int
	ClientHello *ClientHello
	ServerHello *ServerHello
	// Certificates are the DER certificates of a TLS 1.2 or older server.
	Certificates [][]byte
	Alert        *Alert
	// Encrypted is set once the direction switched to encrypted records:
	// a ChangeCipherSpec, or application data.
	Encrypted bool
	// Done is set when nothing more of interest can come.
	Done bool
}

// Parse reads the records at the start of one direction of a connection.
// A record cut off at the end of b is not an error: more may come. Parse
// is meant to be called again on the longer stream.
func Parse(b []byte) (Flight, error) {
	var f Flight
	if len(b) == 0 {
		return f, nil
	}
	if b[0] < TypeChangeCipherSpec || b[0] > TypeApplicationData {
		return f, ErrNotTLS
	}
	if len(b) >= 3 && (b[1] != 3 || b[2] > 4) {
		return f, ErrNotTLS
	}
	var hs []byte
	for len(b) >= 5 && !f.Done {
		typ, ver, n := b[0], binary.BigEndian.Uint16(b[1:3]), int(binary.BigEndian.Uint16(b[3:5]))
		if typ < TypeChangeCipherSpec || typ > TypeApplicationData || ver>>8 != 3 || n > 1<<14+2048 {
			return f, fmt.Errorf("%w: record type %d version 0x%04x length %d", ErrMalformed, typ, ver, n)
		}
		if len(b) < 5+n {
			break
		}
		if f.Records == 0 {
			f.Version = ver
		}
		f.Records++
		body := b[5 : 5+n]
		b = b[5+n:]
		switch typ {
		case TypeHandshake:
			if f.Encrypted {
				// Encrypted handshake messages of TLS 1.2 after the
				// ChangeCipherSpec.
				f.Done = true
				continue
			}
			hs = append(hs, body...)
			var err error
			if hs, err = f.messages(hs); err != nil {
				return f, err
			}
		case TypeChangeCipherSpec:
			// TLS 1.3 sends a ChangeCipherSpec only to soothe middleboxes;
			// what follows it is still readable until the ServerHello.
			if !f.tls13() {
				f.Encrypted = true
			}
		case TypeApplicationData:
			f.Encrypted, f.Done = true, true
		case TypeAlert:
			if f.Encrypted {
				f.Done = true
				continue
			}
			if len(body) != 2 {
				return f, fmt.Errorf("%w: alert of %d bytes", ErrMalformed, len(body))
			}
			f.Alert = &Alert{body[0], body[1]}
			if f.Alert.Fatal() {
				f.Done = true
			}
		}
	}
	return f, nil
}

// tls13 reports whether the direction speaks TLS 1.3.
func (f *Flight) tls13() bool {
	return f.ServerHello != nil && f.ServerHello.Negotiated() == VersionTLS13 ||
		f.ClientHello != nil && f.ClientHello.MaxVersion() >= VersionTLS13
}

// messages takes the complete handshake messages off the front of hs.
func (f *Flight) messages(hs []byte) ([]byte, error) {
	for len(hs) >= 4 {
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if n > MaxFlight {
			return nil, fmt.Errorf("%w: handshake message of %d bytes", ErrMalformed, n)
		}
		if len(hs) < 4+n {
			break
		}
		body := hs[4 : 4+n]
		switch hs[0] {
		case MsgClientHello:
			c, err := parseClientHello(body)
			if err != nil {
				return nil, err
			}
			if f.ClientHello == nil {
				f.ClientHello = &c
			}
		case MsgServerHello:
			s, err := parseServerHello(body)
			if err != nil {
				return nil, err
			}
			if f.ServerHello == nil || f.ServerHello.Retry {
				f.ServerHello = &s
			}
			if s.Negotiated() == VersionTLS13 && !s.Retry {
				// Everything after a TLS 1.3 ServerHello is encrypted.
				f.Encrypted, f.Done = true, true
			}
		case MsgCertificate:
			certs, err := parseCertificates(body)
			if err != nil {
				return nil, err
			}
			f.Certificates = certs
		case MsgServerHelloDone:
			f.Done = true
		}
		hs = hs[4+n:]
	}
	return hs, nil
}

// reader reads big-endian fields and remembers the first error.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() int {
	if b := r.take(1); b != nil {
		return int(b[0])
	}
	return 0
}

func (r *reader) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *reader) u24() int {
	if b := r.take(3); b != nil {
		return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	}
	return 0
}

// vec reads a vector whose length takes w bytes.
func (r *reader) vec(w int) *reader {
	var n int
	switch w {
	case 1:
		n = r.u8()
	case 2:
		n = r.u16()
	default:
		n = r.u24()
	}
	return &reader{b: r.take(n), bad: r.bad}
}

// list16 reads a vector of 16-bit values.
func (r *reader) list16(w int) []uint16 {
	v := r.vec(w)
	if v.bad || len(v.b)%2 != 0 || len(v.b) > 2*maxList {
		r.bad = true
		return nil
	}
	out := make([]uint16, 0, len(v.b)/2)
	for len(v.b) > 0 {
		out = append(out, uint16(v.u16())) //nolint:gosec // read from two bytes
	}
	return out
}

func parseClientHello(b []byte) (ClientHello, error) {
	r := &reader{b: b}
	var c ClientHello
	c.Version = uint16(r.u16()) //nolint:gosec // read from two bytes
	r.take(32)
	c.SessionID = len(r.vec(1).b)
	c.Ciphers = r.list16(2)
	c.Compression = r.vec(1).b
	if r.bad || len(c.Ciphers) == 0 {
		return c, fmt.Errorf("%w: ClientHello", ErrMalformed)
	}
	if len(r.b) == 0 {
		// No extensions at all: an old client.
		return c, nil
	}
	exts := r.vec(2)
	if r.bad || len(r.b) != 0 {
		return c, fmt.Errorf("%w: ClientHello extensions", ErrMalformed)
	}
	for len(exts.b) > 0 && !exts.bad {
		t := uint16(exts.u16()) //nolint:gosec // read from two bytes
		d := exts.vec(2)
		if exts.bad || len(c.Extensions) >= maxList {
			break
		}
		c.Extensions = append(c.Extensions, t)
		if err := c.extension(t, d); err != nil {
			return c, err
		}
	}
	if exts.bad {
		return c, fmt.Errorf("%w: ClientHello extensions", ErrMalformed)
	}
	return c, nil
}

func (c *ClientHello) extension(t uint16, d *reader) error {
	switch t {
	case ExtServerName:
		if len(d.b) == 0 {
			// A server echoes an empty server_name; a client may not, but
			// tolerate it.
			return nil
		}
		names := d.vec(2)
		for len(names.b) > 0 && !names.bad {
			kind := names.u8()
			name := names.vec(2).b
			if kind == 0 && c.ServerName == "" && len(name) <= maxNameBytes {
				c.ServerName = string(name)
			}
		}
		d.bad = d.bad || names.bad
	case ExtALPN:
		protos := d.vec(2)
		for len(protos.b) > 0 && !protos.bad {
			p := protos.vec(1).b
			if len(c.ALPN) < maxALPN && len(p) > 0 {
				c.ALPN = append(c.ALPN, string(p))
			}
		}
		d.bad = d.bad || protos.bad
	case ExtSupportedVersions:
		c.Versions = d.list16(1)
	case ExtSupportedGroups:
		c.Groups = d.list16(2)
	case ExtPointFormats:
		c.PointFormats = d.vec(1).b
	case ExtSignatureAlgorithms:
		c.SigAlgs = d.list16(2)
	case ExtKeyShare:
		shares := d.vec(2)
		for len(shares.b) > 0 && !shares.bad {
			g := uint16(shares.u16()) //nolint:gosec // read from two bytes
			shares.vec(2)
			if len(c.KeyShares) < maxList {
				c.KeyShares = append(c.KeyShares, g)
			}
		}
		d.bad = d.bad || shares.bad
	}
	if d.bad {
		return fmt.Errorf("%w: extension 0x%04x", ErrMalformed, t)
	}
	return nil
}

// helloRetry is the random of a HelloRetryRequest (RFC 8446, 4.1.3).
var helloRetry = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

func parseServerHello(b []byte) (ServerHello, error) {
	r := &reader{b: b}
	var s ServerHello
	s.Version = uint16(r.u16()) //nolint:gosec // read from two bytes
	random := r.take(32)
	r.vec(1)
	s.Cipher = uint16(r.u16())    //nolint:gosec // read from two bytes
	s.Compression = uint8(r.u8()) //nolint:gosec // read from one byte
	if r.bad {
		return s, fmt.Errorf("%w: ServerHello", ErrMalformed)
	}
	s.Retry = [32]byte(random) == helloRetry
	if len(r.b) == 0 {
		return s, nil
	}
	exts := r.vec(2)
	if r.bad || len(r.b) != 0 {
		return s, fmt.Errorf("%w: ServerHello extensions", ErrMalformed)
	}
	for len(exts.b) > 0 && !exts.bad {
		t := uint16(exts.u16()) //nolint:gosec // read from two bytes
		d := exts.vec(2)
		if exts.bad || len(s.Extensions) >= maxList {
			break
		}
		s.Extensions = append(s.Extensions, t)
		switch t {
		case ExtSupportedVersions:
			s.Selected = uint16(d.u16()) //nolint:gosec // read from two bytes
		case ExtALPN:
			s.ALPN = string(d.vec(2).vec(1).b)
		}
		if d.bad {
			return s, fmt.Errorf("%w: ServerHello extension 0x%04x", ErrMalformed, t)
		}
	}
	if exts.bad {
		return s, fmt.Errorf("%w: ServerHello extensions", ErrMalformed)
	}
	return s, nil
}

func parseCertificates(b []byte) ([][]byte, error) {
	r := &reader{b: b}
	list := r.vec(3)
	var certs [][]byte
	for len(list.b) > 0 && !list.bad {
		c := list.vec(3).b
		if len(certs) < maxCerts && len(c) > 0 {
			certs = append(certs, c)
		}
	}
	if r.bad || list.bad {
		return nil, fmt.Errorf("%w: Certificate", ErrMalformed)
	}
	return certs, nil
}

var alertNames = map[uint8]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
	45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
	49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
	71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	116: "certificate_required", 120: "no_application_protocol",
}

// Name gives the alert's description as RFC 8446 names it.
func (a Alert) Name() string {
	if n, ok := alertNames[a.Description]; ok {
		return n
	}
	return fmt.Sprintf("alert %d", a.Description)
}

var extNames = map[uint16]string{
	ExtServerName: "server_name", 0x0001: "max_fragment_length", ExtStatusRequest: "status_request",
	ExtSupportedGroups: "supported_groups", ExtPointFormats: "ec_point_formats", ExtSignatureAlgorithms: "signature_algorithms",
	0x000e: "use_srtp", ExtHeartbeat: "heartbeat", ExtALPN: "application_layer_protocol_negotiation",
	ExtSCT: "signed_certificate_timestamp", ExtPadding: "padding", 0x0016: "encrypt_then_mac",
	ExtExtendedMaster: "extended_master_secret", 0x001b: "compress_certificate", 0x001c: "record_size_limit",
	0x0022: "delegated_credentials", ExtSessionTicket: "session_ticket", ExtPreSharedKey: "pre_shared_key",
	ExtEarlyData: "early_data", ExtSupportedVersions: "supported_versions", 0x002c: "cookie",
	ExtPSKModes: "psk_key_exchange_modes", 0x0031: "post_handshake_auth", 0x0032: "signature_algorithms_cert",
	ExtKeyShare: "key_share", 0x3374: "next_protocol_negotiation", 0x4469: "application_settings",
	0x44cd: "application_settings", ExtECH: "encrypted_client_hello", ExtRenegotiationInfo: "renegotiation_info",
}

// ExtensionName names an extension type.
func ExtensionName(t uint16) string {
	if IsGREASE(t) {
		return "GREASE"
	}
	if n, ok := extNames[t]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", t)
}

var groupNames = map[uint16]string{
	0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
	0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x11ec: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00",
}

// GroupName names a key exchange group.
func GroupName(g uint16) string {
	if IsGREASE(g) {
		return "GREASE"
	}
	if n, ok := groupNames[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", g)
}

var sigNames = map[uint16]string{
	0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1", 0x0401: "rsa_pkcs1_sha256", 0x0403: "ecdsa_secp256r1_sha256",
	0x0501: "rsa_pkcs1_sha384", 0x0503: "ecdsa_secp384r1_sha384", 0x0601: "rsa_pkcs1_sha512", 0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512", 0x0807: "ed25519",
	0x0808: "ed448", 0x0809: "rsa_pss_pss_sha256",
}

// SignatureName names a signature scheme.
func SignatureName(s uint16) string {
	if n, ok := sigNames[s]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", s)
}
