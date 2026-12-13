package utils

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strings"
)

// Post-quantum signatures and keys in certificates.
//
// Go's x509 package reports a signature algorithm it does not know as the number 0 ("0" in SignatureAlgorithm.String()), and a key algorithm it does not know
// as a nil public key. A certificate signed with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) therefore parses fine but names nothing. The algorithm OIDs are read
// from the DER here, only for the certificates Go could not name, so a normal certificate costs nothing extra.

// pqOIDs: NIST's registered OIDs (arc 2.16.840.1.101.3.4.3 for signatures, 2.16.840.1.101.3.4.4 for ML-KEM keys).
var pqOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// IsPQName says whether an algorithm name from AlgoName is a NIST post-quantum one.
func IsPQName(name string) bool {
	return strings.HasPrefix(name, "ML-DSA-") || strings.HasPrefix(name, "SLH-DSA-") || strings.HasPrefix(name, "ML-KEM-")
}

// AlgoName names an algorithm OID: the NIST post-quantum ones by name, anything else as "OID a.b.c" (so the index keeps what was seen and never a bare 0).
func AlgoName(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if name, ok := pqOIDs[s]; ok {
		return name
	}
	return "OID " + s
}

// certificateAlg and spkiAlg are the two places an algorithm identifier sits in a certificate (RFC 5280): the outer signatureAlgorithm, and the
// algorithm of the SubjectPublicKeyInfo.
type certificateAlg struct {
	TBS asn1.RawValue
	Sig pkix.AlgorithmIdentifier
	Val asn1.BitString
}

type spkiAlg struct {
	Alg pkix.AlgorithmIdentifier
	Key asn1.BitString
}

// SigAlgOID reads the outer signatureAlgorithm OID of a DER certificate.
func SigAlgOID(der []byte) (asn1.ObjectIdentifier, error) {
	var c certificateAlg
	if rest, err := asn1.Unmarshal(der, &c); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("trailing data after the certificate")
	}
	return c.Sig.Algorithm, nil
}

// PubKeyAlgOID reads the algorithm OID of a DER SubjectPublicKeyInfo.
func PubKeyAlgOID(spki []byte) (asn1.ObjectIdentifier, error) {
	var s spkiAlg
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		return nil, err
	}
	return s.Alg.Algorithm, nil
}

// SigAlgInfo describes how a certificate is signed. algo is Go's name for the algorithm, or for one Go cannot name the NIST name or "OID a.b.c"; oid is set
// only in the second case. pq is true for a NIST post-quantum signature.
func SigAlgInfo(c *x509.Certificate) (algo, oid string, pq bool) {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String(), "", false
	}
	o, err := SigAlgOID(c.Raw)
	if err != nil {
		return "unreadable", "", false
	}
	name := AlgoName(o)
	return name, o.String(), IsPQName(name)
}

// PubKeyInfo describes a certificate's public key beyond what CertKeyInfo knows: for a key Go cannot parse (a nil PublicKey) the NIST name or "OID a.b.c"
// and the OID. For a key Go parsed it returns ("", "").
func PubKeyInfo(c *x509.Certificate) (name, oid string) {
	if c.PublicKey != nil {
		return "", ""
	}
	o, err := PubKeyAlgOID(c.RawSubjectPublicKeyInfo)
	if err != nil {
		return "", ""
	}
	return AlgoName(o), o.String()
}

// ChainSigAlgos returns the signature algorithm of every certificate after the first in the presented chain, but only when at least one of them is not an
// ordinary classical one (a post-quantum or unnamed algorithm): the common case stays out of the output. The leaf is described by its own fields.
func ChainSigAlgos(chain []*x509.Certificate) []string {
	if len(chain) < 2 {
		return nil
	}
	out := make([]string, 0, len(chain)-1)
	odd := false
	for _, c := range chain[1:] {
		algo, _, pq := SigAlgInfo(c)
		out = append(out, algo)
		if pq || strings.HasPrefix(algo, "OID ") || algo == "unreadable" {
			odd = true
		}
	}
	if !odd {
		return nil
	}
	return out
}

// GroupName names a TLS key exchange group by its IANA id. Numbers instead of crypto/tls constants so the names do not depend on the Go version.
func GroupName(id uint16) string {
	switch id {
	case 0:
		return ""
	case 23:
		return "secp256r1"
	case 24:
		return "secp384r1"
	case 25:
		return "secp521r1"
	case 29:
		return "x25519"
	case 30:
		return "x448"
	case 256, 257, 258, 259, 260:
		return fmt.Sprintf("ffdhe-%d", id)
	case 4587:
		return "SecP256r1MLKEM768"
	case 4588:
		return "X25519MLKEM768"
	case 4589:
		return "SecP384r1MLKEM1024"
	case 25497:
		return "X25519Kyber768Draft00"
	}
	return fmt.Sprintf("0x%04x", id)
}

// IsPQGroup says whether a group name from GroupName is a post-quantum hybrid key exchange.
func IsPQGroup(name string) bool {
	return strings.Contains(name, "MLKEM") || strings.Contains(name, "Kyber")
}
