package types

import "net"

// Scraper Arg types
type ScrapeArgs struct {
	Concurrency    int
	Ports          []string
	Timeout        int
	ConnectTimeout int // seconds for the TCP connect (0 = one deadline for the whole probe, Timeout)
	PortList       string
	Help           bool
	Input          string
	Debug          bool
	JsonOutput     bool
	PrintWildcards bool
	PrintStats     bool
	Resume         bool // skip to checkpoint if one exists for args.Input
	NoCheckpoint   bool // disable auto-checkpoint (set for stdin/temp inputs)

	// Accuracy and pacing (all optional; the zero values behave exactly as before).
	Order      string // "sequential" (the input order, default) or "random" (a shuffled walk over every address:port, see package order)
	Seed       uint64 // random order: the seed (0 = pick one and print it); a resume must use the seed it started with
	Rate       int    // most probes started per second (0 = no cap; concurrency alone then decides)
	SynRetries int    // TCP_SYNCNT for each probe's socket (0 = the kernel default)
	FastClose  bool   // close sockets with a reset instead of FIN + TIME_WAIT

	// HTO output: when non-empty, every ip:port that completed TCP connect but
	// timed out during the TLS handshake is written to this file, one per line.
	// Use it to build a targeted follow-up scan with a longer -t.
	HTOOutput string
}

// Result Types
type CertificateInfo struct {
	OriginIP            string   `json:"originip"`
	Organization        []string `json:"org"`
	OrganizationUnit    []string `json:"orgunit"`
	CommonName          string   `json:"commonName"`
	SAN                 []string `json:"san"`
	Domains             []string `json:"domains"`
	Emails              []string `json:"emails"`
	IPAddrs             []net.IP `json:"ips"`
	CertFingerprint     string   `json:"cert_fingerprint"`
	PubkeyFingerprint   string   `json:"pubkey_fingerprint"`

	// TLS metadata for PQC gap analysis.
	// TLSVersion is the negotiated TLS version ("TLS 1.3", "TLS 1.2", …).
	// TLSCipher is the cipher suite name (e.g. "TLS_AES_256_GCM_SHA384").
	// CertSigAlgo is the certificate signature algorithm as reported by Go
	// (e.g. "ECDSA-SHA256", "SHA256-RSA", "Ed25519").  "Unknown" means the
	// OID is not in Go's x509 package — a likely indicator of a PQC cert.
	// CertKeyType / CertKeyBits are the leaf certificate's public key type
	// ("RSA", "EC", "Ed25519", "unknown") and size in bits (0 for Ed25519).
	TLSVersion  string `json:"tls_version,omitempty"`
	TLSCipher   string `json:"tls_cipher,omitempty"`
	CertSigAlgo string `json:"cert_sig_algo,omitempty"`
	CertKeyType string `json:"cert_key_type,omitempty"`
	CertKeyBits int    `json:"cert_key_bits,omitempty"`

	// Post-quantum metadata. CertSigAlgo/CertKeyType name an algorithm Go cannot ("ML-DSA-65", or "OID a.b.c" for an unregistered one) instead of "0"/"unknown";
	// the OID fields keep the raw identifier and are set only in that case, so a normal certificate adds nothing.
	// TLSGroup is the key exchange group the handshake used ("X25519MLKEM768" is the post-quantum hybrid); empty = not recorded (a build before Go 1.25, or a
	// TLS 1.2 RSA key exchange). ChainSigAlgos lists the signature algorithms of the presented chain after the leaf, only when one of them is post-quantum or unnamed.
	CertSigOID    string   `json:"cert_sig_oid,omitempty"`
	CertPubkeyOID string   `json:"cert_pubkey_oid,omitempty"`
	TLSGroup      string   `json:"tls_group,omitempty"`
	ChainSigAlgos []string `json:"chain_sig_algos,omitempty"`
}

type Result struct {
	IP          string
	Hit         bool
	Timeout     bool
	FailKind    int // utils.Fail: why there is no certificate (0 = there is one)
	Error       error
	Certificate *CertificateInfo
}

