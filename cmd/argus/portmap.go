//go:build linux

// argus portmap — stateless SYN port scanner.
//
// Usage: argus portmap -i <CIDR-file> [-p <ports>] [-o <output>] [-rate N] [-timeout N] [-seed N] [-iface <if>]
//
// Outputs one JSON line per confirmed-open (ip, port) pair.

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mr-rizwan-syed/argus/pkg/portmap"
)

func runPortmap(args []string) int {
	fs := flag.NewFlagSet("portmap", flag.ContinueOnError)
	var (
		input   = fs.String("i", "", "Input file of CIDR ranges (one per line), or - for stdin")
		ports   = fs.String("p", portmap.DefaultTLSPorts, "Comma-separated port list")
		output  = fs.String("o", "-", "Output file (- = stdout)")
		pps     = fs.Int("rate", 500_000, "Max SYN packets per second (0 = unlimited)")
		timeout = fs.Int("timeout", 8, "Seconds to collect responses after last SYN")
		seed    = fs.Uint64("seed", 0, "Permutation seed (0 = random, printed to stderr)")
		iface   = fs.String("iface", "", "Network interface to use (auto-detected if empty)")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *input == "" {
		fmt.Fprintln(os.Stderr, "[portmap] -i <CIDR-file> is required")
		fs.Usage()
		return 2
	}

	parsedPorts, err := portmap.ParsePorts(*ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[portmap] %v\n", err)
		return 2
	}

	var out io.Writer
	if *output == "-" || *output == "" {
		out = os.Stdout
	} else {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[portmap] cannot create output file %q: %v\n", *output, err)
			return 1
		}
		defer f.Close()
		out = f
	}

	resultCh := make(chan portmap.Result, 512)

	cfg := &portmap.Config{
		InputFile:   *input,
		Ports:       parsedPorts,
		PPS:         *pps,
		DeadTimeout: time.Duration(*timeout) * time.Second,
		Seed:        *seed,
		Iface:       *iface,
		Output:      resultCh,
		Stderr:      os.Stderr,
	}

	// Drain results while the scanner runs
	done := make(chan struct{})
	var writeErr error
	go func() {
		defer close(done)
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		for r := range resultCh {
			rec := map[string]interface{}{
				"ip":   r.IP.String(),
				"port": r.Port,
				"ttl":  r.TTL,
				"win":  r.Win,
				"ts":   r.At.UTC().Format(time.RFC3339),
			}
			if r.MSS > 0 {
				rec["mss"] = r.MSS
			}
			if err := enc.Encode(rec); err != nil {
				writeErr = err
				return
			}
		}
	}()

	scanErr := portmap.Run(cfg)
	<-done

	if scanErr != nil {
		fmt.Fprintf(os.Stderr, "[portmap] scan error: %v\n", scanErr)
		return 1
	}
	if writeErr != nil {
		fmt.Fprintf(os.Stderr, "[portmap] output error: %v\n", writeErr)
		return 1
	}
	return 0
}
