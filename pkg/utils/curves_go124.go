//go:build go1.24

package utils

import "crypto/tls"

// ClientCurves is what a probe offers for key exchange: the post-quantum hybrid first, then the classical groups. It is spelled out because Go takes the
// default from the `go` line of the MAIN module's go.mod (GODEBUG tlsmlkem): with `go 1.22` a Go 1.24+ toolchain still does NOT offer X25519MLKEM768, so a
// probe built from this module would never meet a post-quantum server and could not tell one from a classical one.
func ClientCurves() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
}

// OffersPQ is true in a build whose probes offer the post-quantum hybrid group.
const OffersPQ = true
