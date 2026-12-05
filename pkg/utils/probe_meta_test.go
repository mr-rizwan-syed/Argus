package utils_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mr-rizwan-syed/argus/pkg/utils"
)

// TestProbeReturnsTLSState checks that Probe() returns a non-nil
// tls.ConnectionState alongside the certificate and that the state carries
// sensible values (a known TLS version, a non-zero cipher suite).
func TestProbeReturnsTLSState(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cert, state, fail, err := utils.Probe(ctx, addr, utils.SockOpts{})
	if err != nil {
		t.Fatalf("Probe failed (fail=%v): %v", fail, err)
	}
	if cert == nil {
		t.Fatal("cert is nil")
	}
	if state == nil {
		t.Fatal("TLS state is nil on a successful probe")
	}
	if state.Version != tls.VersionTLS12 && state.Version != tls.VersionTLS13 {
		t.Errorf("unexpected TLS version 0x%04x", state.Version)
	}
	if state.CipherSuite == 0 {
		t.Error("cipher suite is 0")
	}
	t.Logf("TLS 0x%04x  cipher=0x%04x  sig=%s", state.Version, state.CipherSuite, cert.SignatureAlgorithm)
}

// TestCertKeyInfoFromProbe checks that CertKeyInfo correctly classifies the
// public key type and bit size from a real httptest certificate.
func TestCertKeyInfoFromProbe(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cert, _, fail, err := utils.Probe(ctx, addr, utils.SockOpts{})
	if err != nil {
		t.Fatalf("Probe failed (fail=%v): %v", fail, err)
	}
	keyType, keyBits := utils.CertKeyInfo(cert.PublicKey)
	// httptest uses RSA or ECDSA depending on Go version — accept either.
	if keyType != "EC" && keyType != "RSA" {
		t.Errorf("expected EC or RSA, got %q", keyType)
	}
	if keyBits <= 0 {
		t.Errorf("key bits %d <= 0", keyBits)
	}
	t.Logf("key type=%s bits=%d sig=%s", keyType, keyBits, cert.SignatureAlgorithm)
}

// TestProbeHandshakeTimeoutReturnsNilState ensures the state is nil when the
// TLS handshake does not complete (HTO path), so callers can safely check it.
func TestProbeHandshakeTimeoutReturnsNilState(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Accept but never speak TLS → handshake timeout.
			go io.Copy(io.Discard, c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	cert, state, fail, _ := utils.Probe(ctx, ln.Addr().String(), utils.SockOpts{})
	if cert != nil {
		t.Error("expected cert to be nil on HTO")
	}
	if state != nil {
		t.Error("expected TLS state to be nil on HTO")
	}
	if fail != utils.FailHandshakeTimeout {
		t.Errorf("expected FailHandshakeTimeout, got %v", fail)
	}
}
