// Bounded deduplication: prevent a host that sends many SYN-ACKs in reply to
// one SYN from flooding the output. Keeps at most maxEntries (IP, port) pairs
// in a simple hash map; when full, the oldest entries are evicted (ring buffer
// of keys). Thread-safe for concurrent receiver goroutine.

package portmap

import (
	"sync"
)

const defaultDedupCap = 1_000_000

type dedupKey struct {
	ip   uint32
	port uint16
}

// DedupWindow keeps the last cap (IP, port) pairs seen and reports duplicates.
type DedupWindow struct {
	mu   sync.Mutex
	seen map[dedupKey]struct{}
	ring []dedupKey
	head int
	cap  int
}

func newDedupWindow(cap int) *DedupWindow {
	if cap <= 0 {
		cap = defaultDedupCap
	}
	return &DedupWindow{
		seen: make(map[dedupKey]struct{}, cap),
		ring: make([]dedupKey, cap),
		cap:  cap,
	}
}

// Seen returns true if (ip, port) was already recorded (duplicate), false if
// it is new. If new, it records it, evicting the oldest entry when full.
func (d *DedupWindow) Seen(ip uint32, port uint16) bool {
	k := dedupKey{ip, port}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.seen[k]; ok {
		return true
	}
	// evict oldest when at capacity
	if len(d.seen) >= d.cap {
		old := d.ring[d.head]
		delete(d.seen, old)
	}
	d.seen[k] = struct{}{}
	d.ring[d.head] = k
	d.head = (d.head + 1) % d.cap
	return false
}
