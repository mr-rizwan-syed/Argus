package scrape

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mr-rizwan-syed/argus/pkg/utils"
)

// serve starts a TLS server that presents the fixture chain (an EC leaf signed by an ML-DSA-65 CA, as seen on real hosts) and returns its address.
func serve(t *testing.T, mod func(*tls.Config)) string {
	t.Helper()
	dir := filepath.Join("..", "utils", "testdata")
	leaf, _ := os.ReadFile(filepath.Join(dir, "leaf.pem"))
	ca, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	key, _ := os.ReadFile(filepath.Join(dir, "leaf.key"))
	pair, err := tls.X509KeyPair(append(leaf, ca...), key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	if mod != nil {
		mod(cfg)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _ = c.(*tls.Conn).Handshake(); time.Sleep(50 * time.Millisecond) }(c)
		}
	}()
	return ln.Addr().String()
}

func probeInfo(t *testing.T, addr string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cert, state, fail, err := utils.Probe(ctx, addr, utils.SockOpts{})
	if err != nil {
		t.Fatalf("probe failed (%v): %v", fail, err)
	}
	b, _ := json.Marshal(certInfo(addr, cert, state))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func TestPostQuantumCertificateIsNamedInTheOutput(t *testing.T) {
	m := probeInfo(t, serve(t, nil))
	if m["cert_sig_algo"] != "ML-DSA-65" || m["cert_sig_oid"] != "2.16.840.1.101.3.4.3.18" {
		t.Errorf("leaf signature: %v %v", m["cert_sig_algo"], m["cert_sig_oid"])
	}
	if m["cert_key_type"] != "EC" || m["cert_pubkey_oid"] != nil {
		t.Errorf("the EC key Go parsed must stay EC with no extra OID: %v %v", m["cert_key_type"], m["cert_pubkey_oid"])
	}
	chain, _ := m["chain_sig_algos"].([]any)
	if len(chain) != 1 || chain[0] != "ML-DSA-65" {
		t.Errorf("chain_sig_algos = %v", m["chain_sig_algos"])
	}
	if m["cert_sig_algo"] == "0" || m["cert_sig_algo"] == "Unknown" {
		t.Error("the old unreadable names must never come back")
	}
}

func TestOutputFieldsAreOmittedWhenThereIsNothingToSay(t *testing.T) {
	m := probeInfo(t, serve(t, nil))
	for _, k := range []string{"cert_pubkey_oid"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s must be omitted", k)
		}
	}
}
