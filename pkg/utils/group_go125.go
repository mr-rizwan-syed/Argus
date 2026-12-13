//go:build go1.25

package utils

import "crypto/tls"

// NegotiatedGroup is the key exchange group the connection actually used ("X25519MLKEM768", "x25519", ...), "" when the handshake had none (a TLS 1.2 RSA
// key exchange). crypto/tls reports it from Go 1.25 on.
func NegotiatedGroup(s *tls.ConnectionState) string {
	if s == nil {
		return ""
	}
	return GroupName(uint16(s.CurveID))
}

// GroupReported is true in a build that can report the negotiated group.
const GroupReported = true
