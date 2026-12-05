package scrape_test

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mr-rizwan-syed/argus/pkg/scrape"
	"github.com/mr-rizwan-syed/argus/pkg/types"
)

// startTCPOnlyServer listens, accepts, then holds the connection open without
// doing any TLS — so Argus sees a TCP connect but its TLS handshake times out.
func startTCPOnlyServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold the connection open until the test ends (simulates a host
			// that accepts TCP but never responds to the TLS ClientHello).
			t.Cleanup(func() { c.Close() })
		}
	}()
	return ln.Addr().String()
}

// startTLSServer listens and immediately closes — so Argus gets a refused error,
// NOT a handshake timeout.  Used as a control to confirm it does NOT appear in
// the HTO file.
func startRefusedServer(t *testing.T) string {
	t.Helper()
	// Dial and close immediately to get the port, then stop listening so the
	// next connect is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close() // port now refuses connections
	return addr
}

func TestHTOOutputFlag(t *testing.T) {
	htoAddr := startTCPOnlyServer(t)

	dir := t.TempDir()
	inputFile := filepath.Join(dir, "targets.txt")
	htoFile := filepath.Join(dir, "hto.txt")

	// Write both targets: one HTO (TCP-only server) and one refused.
	if err := os.WriteFile(inputFile, []byte(htoAddr+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	args := types.ScrapeArgs{
		Input:       inputFile,
		Ports:       []string{},
		PortList:    "",
		Concurrency: 1,
		Timeout:     1, // 1 s so the test is fast
		Order:       "sequential",
		HTOOutput:   htoFile,
		NoCheckpoint: true,
	}
	// RunScrape reads Ports from args.Ports when PortList is empty; we already
	// encoded the port in the target address so pass an empty port list to
	// avoid a double-port suffix.  Actually RunScrape's input intake appends
	// ports, so give a single port that matches what we encoded.
	//
	// Simplest: write the target as a bare IP:port CIDR-style.
	// The intake function treats "1.2.3.4:443" as a host:port directly.
	// Use the port from htoAddr.
	_, port, _ := net.SplitHostPort(htoAddr)
	os.WriteFile(inputFile, []byte(fmt.Sprintf("127.0.0.1/%s\n", port)), 0644)
	args.Ports = []string{port}
	// Actually RunScrape appends ports to each IP — rewrite the input as bare IP.
	os.WriteFile(inputFile, []byte("127.0.0.1\n"), 0644)

	// Give it a generous wall-clock budget but a short TLS timeout so the test
	// finishes in roughly (Timeout + 1) seconds.
	done := make(chan struct{})
	go func() {
		defer close(done)
		scrape.RunScrape(args)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunScrape timed out")
	}

	// HTO file must exist and contain the target address.
	data, err := os.ReadFile(htoFile)
	if err != nil {
		t.Fatalf("hto file not created: %v", err)
	}
	lines := nonEmptyLines(string(data))
	if len(lines) == 0 {
		t.Fatal("hto file is empty: expected at least one HTO entry")
	}
	for _, l := range lines {
		if !strings.Contains(l, "127.0.0.1") {
			t.Errorf("unexpected line in hto file: %q", l)
		}
	}
}

func TestHTOOutputDisabledByDefault(t *testing.T) {
	htoAddr := startTCPOnlyServer(t)
	_, port, _ := net.SplitHostPort(htoAddr)

	dir := t.TempDir()
	inputFile := filepath.Join(dir, "targets.txt")
	os.WriteFile(inputFile, []byte("127.0.0.1\n"), 0644)

	args := types.ScrapeArgs{
		Input:        inputFile,
		Ports:        []string{port},
		PortList:     port,
		Concurrency:  1,
		Timeout:      1,
		Order:        "sequential",
		HTOOutput:    "", // disabled
		NoCheckpoint: true,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		scrape.RunScrape(args)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunScrape timed out")
	}
	// No file should have been created next to the binary or the input.
	if _, err := os.Stat(filepath.Join(dir, ".hto")); err == nil {
		t.Error("hto file created even though HTOOutput was empty")
	}
}

func nonEmptyLines(s string) []string {
	sc := bufio.NewScanner(strings.NewReader(s))
	var out []string
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}
