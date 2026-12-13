//go:build !go1.25

package utils

import "crypto/tls"

// NegotiatedGroup: before Go 1.25 crypto/tls does not tell which key exchange group a connection used, so it is not reported (an empty value means
// "not recorded", never "none"). Build with Go 1.25 or newer, as the scan servers do, to record it.
func NegotiatedGroup(_ *tls.ConnectionState) string { return "" }

// GroupReported is true in a build that can report the negotiated group.
const GroupReported = false
