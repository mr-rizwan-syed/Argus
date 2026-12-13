package utils_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-rizwan-syed/argus/pkg/utils"
)

// The fixtures were made with OpenSSL 3.5 (throwaway test keys): leaf.pem is an EC P-256 leaf signed by the ML-DSA-65 CA ca.pem; pqkey.pem is a self-signed
// certificate whose own key is ML-DSA-87; slh.pem is SLH-DSA-SHA2-128s.
func load(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("Go cannot parse %s: %v (the scanner would drop such a host)", name, err)
	}
	return c
}

func TestGoDoesNotNameThemButWeDo(t *testing.T) {
	cases := []struct {
		file, algo, oid, keyName string
		pq                       bool
	}{
		{"leaf.pem", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", "", true},
		{"pqkey.pem", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", "ML-DSA-87", true},
		{"slh.pem", "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", true},
	}
	for _, c := range cases {
		cert := load(t, c.file)
		if got := cert.SignatureAlgorithm.String(); got != "0" {
			t.Fatalf("%s: Go now names the algorithm (%q); the premise of this code changed, review it", c.file, got)
		}
		algo, oid, pq := utils.SigAlgInfo(cert)
		if algo != c.algo || oid != c.oid || pq != c.pq {
			t.Errorf("%s: SigAlgInfo = %q %q %v, want %q %q %v", c.file, algo, oid, pq, c.algo, c.oid, c.pq)
		}
		name, koid := utils.PubKeyInfo(cert)
		if name != c.keyName {
			t.Errorf("%s: PubKeyInfo name = %q, want %q", c.file, name, c.keyName)
		}
		if c.keyName != "" && koid == "" {
			t.Errorf("%s: no key OID", c.file)
		}
	}
}

func TestClassicalCertificateAddsNothing(t *testing.T) {
	// a certificate Go can name: no OID, not post-quantum, and no extra work
	cert := selfSignedECDSA(t)
	algo, oid, pq := utils.SigAlgInfo(cert)
	if algo != "ECDSA-SHA256" || oid != "" || pq {
		t.Errorf("classical certificate: %q %q %v", algo, oid, pq)
	}
	if n, o := utils.PubKeyInfo(cert); n != "" || o != "" {
		t.Errorf("a key Go parsed must report nothing extra, got %q %q", n, o)
	}
}

func TestChainSigAlgos(t *testing.T) {
	leaf, ca := load(t, "leaf.pem"), load(t, "ca.pem")
	if got := utils.ChainSigAlgos([]*x509.Certificate{leaf}); got != nil {
		t.Errorf("a one-certificate chain has nothing to add, got %v", got)
	}
	got := utils.ChainSigAlgos([]*x509.Certificate{leaf, ca})
	if len(got) != 1 || got[0] != "ML-DSA-65" {
		t.Errorf("chain with a post-quantum CA = %v", got)
	}
	classic := selfSignedECDSA(t)
	if got := utils.ChainSigAlgos([]*x509.Certificate{leaf, classic}); got != nil {
		t.Errorf("a classical intermediate under any leaf must stay out of the output, got %v", got)
	}
}

func TestAlgoNameKeepsUnknownOIDs(t *testing.T) {
	if got := utils.GroupName(4588); got != "X25519MLKEM768" || !utils.IsPQGroup(got) {
		t.Errorf("0x11EC = %q", got)
	}
	if got := utils.GroupName(29); got != "x25519" || utils.IsPQGroup(got) {
		t.Errorf("x25519 = %q", got)
	}
	if got := utils.GroupName(0); got != "" {
		t.Errorf("no group must read as empty, got %q", got)
	}
	if !utils.IsPQName("ML-DSA-44") || utils.IsPQName("OID 1.2.3") || utils.IsPQName("SHA256-RSA") {
		t.Error("IsPQName")
	}
}

func TestUnparseableDERIsHandled(t *testing.T) {
	if _, err := utils.SigAlgOID([]byte{0x30, 0x03, 0x01}); err == nil {
		t.Error("garbage must return an error, not panic")
	}
	if _, err := utils.PubKeyAlgOID(nil); err == nil {
		t.Error("empty must return an error")
	}
}
