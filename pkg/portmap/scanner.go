//go:build linux

// Scanner ties together the sender, receiver, permuter, and rate limiter into
// one coherent SYN port scanner. The public API is Run().

package portmap

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Config holds all runtime parameters for a port scan.
type Config struct {
	// InputFile is a path to a file of CIDR ranges (one per line), or "-" for stdin.
	InputFile string
	// Ports is the list of TCP ports to probe.
	Ports []uint16
	// PPS is the max SYN packets per second (0 = unlimited; use with care).
	PPS int
	// DeadTimeout is how long to wait after the last SYN for stragglers (default 8s).
	DeadTimeout time.Duration
	// Seed is the permutation seed (0 = random, printed to stderr).
	Seed uint64
	// Iface is the outbound network interface name (auto-detected if empty).
	Iface string
	// Output receives each Result. The caller must drain it; Run closes it on return.
	Output chan<- Result
	// Stderr is where log lines go (defaults to os.Stderr).
	Stderr io.Writer
}

// Run executes a full port scan with the given config. It blocks until the scan
// is complete and all results have been sent to cfg.Output.
func Run(cfg *Config) error {
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.DeadTimeout == 0 {
		cfg.DeadTimeout = 8 * time.Second
	}

	iface := cfg.Iface
	if iface == "" {
		var err error
		iface, err = defaultInterface()
		if err != nil {
			return fmt.Errorf("portmap: cannot find default interface: %w", err)
		}
	}

	// Generate a per-scan secret for the SYN cookie.
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return fmt.Errorf("portmap: cannot generate cookie key: %w", err)
	}

	// Find our source IP from the interface.
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("portmap: interface %q: %w", iface, err)
	}
	addrs, _ := ifi.Addrs()
	var srcIP uint32
	for _, a := range addrs {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil {
			if ip4 := ip.To4(); ip4 != nil {
				srcIP = binary.BigEndian.Uint32(ip4)
				break
			}
		}
	}
	if srcIP == 0 {
		return fmt.Errorf("portmap: no IPv4 address on interface %q", iface)
	}

	// Load all (IP, port) pairs from the input file.
	pairs, totalIPs, err := loadPairs(cfg.InputFile, cfg.Ports)
	if err != nil {
		return err
	}
	n := uint64(len(pairs))
	if n == 0 {
		fmt.Fprintln(cfg.Stderr, "[portmap] no addresses to scan")
		return nil
	}

	seed := cfg.Seed
	if seed == 0 {
		seed = randomUint64()
		fmt.Fprintf(cfg.Stderr, "[portmap] seed=%d\n", seed)
	}

	fmt.Fprintf(cfg.Stderr, "[portmap] scanning %d IPs × %d port(s) = %d pairs via %s\n",
		totalIPs, len(cfg.Ports), n, iface)

	perm := NewPermuter(n, seed)

	// Channel from coordinator → sender (permuted Probe objects)
	probes := make(chan Probe, 1024)
	// Channel from sender → (unused sent tracker; cookie validation is stateless)
	sentCh := make(chan SentProbe, 1024)

	var senderStats SenderStats

	// Stop channel for the receiver: closed after the dead window.
	stopRx := make(chan struct{})

	// Result channel (internal copy that we also drain into cfg.Output).
	resultCh := make(chan Result, 512)

	var wg sync.WaitGroup

	// Receiver goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(cfg.Output)
		RunReceiver(iface, key, srcIP, resultCh, stopRx)
	}()

	// Drain sent channel (not needed for stateless validation but sender must not block)
	go func() {
		for range sentCh {
		}
	}()

	// Output relay: forward resultCh → cfg.Output
	wg.Add(1)
	go func() {
		defer wg.Done()
		for r := range resultCh {
			cfg.Output <- r
		}
	}()

	// Sender goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(sentCh)
		if err := RunSender(iface, probes, sentCh, cfg.PPS, key, &senderStats); err != nil {
			fmt.Fprintf(cfg.Stderr, "[portmap] sender error: %v\n", err)
		}
		// Dead window: wait for stragglers
		time.Sleep(cfg.DeadTimeout)
		close(stopRx)
		close(resultCh)
	}()

	// Coordinate: feed permuted pairs into the probe channel
	total := perm.Size()
	var sent uint64
	for {
		idx, ok := perm.Next()
		if !ok {
			break
		}
		probes <- pairs[idx]
		sent++
		if sent%500_000 == 0 {
			pct := float64(sent) / float64(total) * 100
			fmt.Fprintf(cfg.Stderr, "[portmap] %d/%d (%.1f%%)  sent=%d\n", sent, total, pct, senderStats.Sent)
		}
	}
	close(probes)

	wg.Wait()
	fmt.Fprintf(cfg.Stderr, "[portmap] done: sent=%d errors=%d\n", senderStats.Sent, senderStats.Errors)
	return nil
}

// loadPairs reads CIDR ranges from a file and expands them into (IP, port) Probe pairs.
// Returns pairs in the original order; the permuter randomises the order.
func loadPairs(filename string, ports []uint16) ([]Probe, int, error) {
	var f io.Reader
	if filename == "-" || filename == "" {
		f = os.Stdin
	} else {
		fh, err := os.Open(filename)
		if err != nil {
			return nil, 0, fmt.Errorf("portmap: open %q: %w", filename, err)
		}
		defer fh.Close()
		f = fh
	}

	var pairs []Probe
	totalIPs := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Accept bare IPs (treat as /32) or CIDR notation.
		if !strings.Contains(line, "/") {
			line += "/32"
		}
		ip, network, err := net.ParseCIDR(line)
		if err != nil {
			continue
		}
		_ = ip
		for cur := cloneIP(network.IP); network.Contains(cur); inc(cur) {
			ipInt := binary.BigEndian.Uint32(cur.To4())
			// Skip network and broadcast addresses for /30 or smaller
			ones, bits := network.Mask.Size()
			if bits-ones >= 2 {
				hostBits := uint32(1) << uint(bits-ones)
				host := ipInt & (hostBits - 1)
				if host == 0 || host == hostBits-1 {
					inc(cur)
					continue
				}
			}
			for _, port := range ports {
				pairs = append(pairs, Probe{DstIP: ipInt, DstPort: port})
			}
			totalIPs++
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	return pairs, totalIPs, nil
}

func cloneIP(ip net.IP) net.IP {
	clone := make(net.IP, len(ip))
	copy(clone, ip)
	return clone
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
}

// defaultInterface finds the outbound interface by looking at the default route.
func defaultInterface() (string, error) {
	gw, err := defaultGateway()
	if err != nil {
		return "", err
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	// Find the interface whose network contains the gateway
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if _, network, err := net.ParseCIDR(a.String()); err == nil {
				if network.Contains(gw) {
					return iface.Name, nil
				}
			}
		}
	}
	// Fall back: first non-loopback up interface with IPv4
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ip, _, err := net.ParseCIDR(a.String()); err == nil && ip.To4() != nil {
				return iface.Name, nil
			}
		}
	}
	return "", fmt.Errorf("no suitable interface found")
}

func randomUint64() uint64 {
	var b [8]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}
