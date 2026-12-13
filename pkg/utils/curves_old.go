//go:build !go1.24

package utils

import "crypto/tls"

// ClientCurves: before Go 1.24 crypto/tls has no X25519MLKEM768; nil keeps the library default.
func ClientCurves() []tls.CurveID { return nil }

// OffersPQ is true in a build whose probes offer the post-quantum hybrid group.
const OffersPQ = false
