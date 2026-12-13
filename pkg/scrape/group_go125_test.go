//go:build go1.25

package scrape

import (
	"crypto/tls"
	"testing"
)

func TestNegotiatedGroupIsRecorded(t *testing.T) {
	// our probe offers the hybrid group, and a server that supports it picks it. (The test server lists the group itself: with this module's `go 1.22`
	// line even a server built here would not offer it by default, which is exactly why the probe spells its list out.)
	pq := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519} }
	if got := probeInfo(t, serve(t, pq))["tls_group"]; got != "X25519MLKEM768" {
		t.Errorf("post-quantum server: tls_group = %v, want X25519MLKEM768", got)
	}
	// a server that supports only classical groups ends up on x25519: a classical-only host must not read as post-quantum
	only := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }
	if got := probeInfo(t, serve(t, only))["tls_group"]; got != "x25519" {
		t.Errorf("classical server: tls_group = %v, want x25519", got)
	}
	// TLS 1.2 with ECDHE records its curve too
	tls12 := func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	if got := probeInfo(t, serve(t, tls12))["tls_group"]; got == nil || got == "" {
		t.Errorf("TLS 1.2 ECDHE: tls_group missing")
	}
}
