package hello

import "encoding/binary"

// writer builds big-endian fields with length prefixes.
type writer struct{ b []byte }

func (w *writer) u8(v int)  { w.b = append(w.b, byte(v)) }
func (w *writer) u16(v int) { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) } //nolint:gosec // callers pass 16-bit values
func (w *writer) u24(v int) { w.b = append(w.b, byte(v>>16), byte(v>>8), byte(v)) }

// vec writes a vector whose length takes n bytes, filled by fill.
func (w *writer) vec(n int, fill func(*writer)) {
	var in writer
	fill(&in)
	switch n {
	case 1:
		w.u8(len(in.b))
	case 2:
		w.u16(len(in.b))
	default:
		w.u24(len(in.b))
	}
	w.b = append(w.b, in.b...)
}

func list16(vs []uint16) func(*writer) {
	return func(w *writer) {
		for _, v := range vs {
			w.u16(int(v))
		}
	}
}

// Marshal writes the ClientHello as one handshake message. Extensions are
// written in the order of Extensions, with contents taken from the other
// fields; extensions this package does not model are written empty, and
// padding fills the hello to 512 bytes as browsers do.
func (c *ClientHello) Marshal() []byte {
	var w writer
	w.u16(int(c.Version))
	w.b = append(w.b, make([]byte, 32)...)
	w.vec(1, func(w *writer) { w.b = append(w.b, make([]byte, c.SessionID)...) })
	w.vec(2, list16(c.Ciphers))
	comp := c.Compression
	if comp == nil {
		comp = []uint8{0}
	}
	w.vec(1, func(w *writer) { w.b = append(w.b, comp...) })
	if c.Extensions != nil {
		size := len(w.b) + 4 + 2
		w.vec(2, func(w *writer) {
			for _, t := range c.Extensions {
				w.u16(int(t))
				if t == ExtPadding {
					// Fill up to 512 bytes, counting what is still to come.
					w.vec(2, func(p *writer) { p.b = make([]byte, max(0, 512-size-len(w.b)-2-c.after(t))) })
					continue
				}
				w.vec(2, c.contents(t))
			}
		})
	}
	return message(MsgClientHello, w.b)
}

// after is the size of the extensions written after t.
func (c *ClientHello) after(t uint16) int {
	var w writer
	seen := false
	for _, x := range c.Extensions {
		if seen {
			w.u16(int(x))
			w.vec(2, c.contents(x))
		}
		seen = seen || x == t
	}
	return len(w.b)
}

func (c *ClientHello) contents(t uint16) func(*writer) {
	return func(w *writer) {
		switch t {
		case ExtServerName:
			if c.ServerName != "" {
				w.vec(2, func(w *writer) {
					w.u8(0)
					w.vec(2, func(w *writer) { w.b = append(w.b, c.ServerName...) })
				})
			}
		case ExtALPN:
			w.vec(2, func(w *writer) {
				for _, p := range c.ALPN {
					w.vec(1, func(w *writer) { w.b = append(w.b, p...) })
				}
			})
		case ExtSupportedVersions:
			w.vec(1, list16(c.Versions))
		case ExtSupportedGroups:
			w.vec(2, list16(c.Groups))
		case ExtPointFormats:
			w.vec(1, func(w *writer) { w.b = append(w.b, c.PointFormats...) })
		case ExtSignatureAlgorithms:
			w.vec(2, list16(c.SigAlgs))
		case ExtKeyShare:
			w.vec(2, func(w *writer) {
				for _, g := range c.KeyShares {
					w.u16(int(g))
					w.vec(2, func(w *writer) { w.b = append(w.b, make([]byte, shareSize(g))...) })
				}
			})
		case ExtPSKModes:
			w.vec(1, func(w *writer) { w.u8(1) })
		case ExtRenegotiationInfo:
			w.u8(0)
		}
	}
}

// shareSize is the size of a key share of group g: GREASE shares hold
// one byte, X25519 32, the hybrid with ML-KEM 1216, NIST curves an
// uncompressed point.
func shareSize(g uint16) int {
	switch {
	case IsGREASE(g):
		return 1
	case g == 0x001d:
		return 32
	case g == 0x11ec:
		return 1216
	case g == 0x0017:
		return 65
	case g == 0x0018:
		return 97
	}
	return 32
}

// Marshal writes the ServerHello as one handshake message.
func (s *ServerHello) Marshal() []byte {
	var w writer
	w.u16(int(s.Version))
	if s.Retry {
		w.b = append(w.b, helloRetry[:]...)
	} else {
		w.b = append(w.b, make([]byte, 32)...)
	}
	w.vec(1, func(w *writer) { w.b = append(w.b, make([]byte, 32)...) })
	w.u16(int(s.Cipher))
	w.u8(int(s.Compression))
	if s.Extensions != nil {
		w.vec(2, func(w *writer) {
			for _, t := range s.Extensions {
				w.u16(int(t))
				w.vec(2, func(w *writer) {
					switch t {
					case ExtSupportedVersions:
						w.u16(int(s.Selected))
					case ExtALPN:
						w.vec(2, func(w *writer) { w.vec(1, func(w *writer) { w.b = append(w.b, s.ALPN...) }) })
					case ExtKeyShare:
						w.u16(0x001d)
						w.vec(2, func(w *writer) { w.b = append(w.b, make([]byte, 32)...) })
					case ExtRenegotiationInfo, ExtPointFormats:
						w.vec(1, func(w *writer) {
							if t == ExtPointFormats {
								w.u8(0)
							}
						})
					}
				})
			}
		})
	}
	return message(MsgServerHello, w.b)
}

// CertificateMessage writes a TLS 1.2 Certificate message.
func CertificateMessage(certs ...[]byte) []byte {
	var w writer
	w.vec(3, func(w *writer) {
		for _, c := range certs {
			w.vec(3, func(w *writer) { w.b = append(w.b, c...) })
		}
	})
	return message(MsgCertificate, w.b)
}

// ServerHelloDone writes the empty message that ends a TLS 1.2 server's
// first flight.
func ServerHelloDone() []byte { return message(MsgServerHelloDone, nil) }

func message(t int, body []byte) []byte {
	var w writer
	w.u8(t)
	w.u24(len(body))
	return append(w.b, body...)
}

// Records wraps data in records of the given type, at most 16 KiB each.
func Records(typ uint8, version uint16, data []byte) []byte {
	var out []byte
	for first := true; first || len(data) > 0; first = false {
		n := min(len(data), 1<<14)
		out = append(out, typ, byte(version>>8), byte(version))
		out = binary.BigEndian.AppendUint16(out, uint16(n)) //nolint:gosec // at most 16 KiB
		out = append(out, data[:n]...)
		data = data[n:]
	}
	return out
}

// AlertRecord writes an alert record.
func AlertRecord(version uint16, a Alert) []byte {
	return Records(TypeAlert, version, []byte{a.Level, a.Description})
}
