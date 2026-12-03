// Default port lists for different scan profiles.
// These are baked into the binary; the user can override with -p.

package portmap

import (
	"fmt"
	"strconv"
	"strings"
)

// DefaultTLSPorts is the recommended 3-port list for TLS/Web certificate scanning.
// Covers >95% of publicly reachable TLS endpoints with minimal scan time.
const DefaultTLSPorts = "443,8443,4443"

// DefaultWebPorts extends DefaultTLSPorts with common plain-HTTP ports.
const DefaultWebPorts = "443,8443,4443,8080,8000"

// ParsePorts splits a comma-separated port string into uint16 values.
// Returns an error for empty lists, duplicates, or ports out of range.
func ParsePorts(s string) ([]uint16, error) {
	if s == "" {
		return nil, fmt.Errorf("portmap: empty port list")
	}
	seen := make(map[uint16]bool)
	var out []uint16
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil || n == 0 || n > 65535 {
			return nil, fmt.Errorf("portmap: invalid port %q", part)
		}
		p := uint16(n)
		if seen[p] {
			return nil, fmt.Errorf("portmap: duplicate port %d", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("portmap: no valid ports in %q", s)
	}
	return out, nil
}
