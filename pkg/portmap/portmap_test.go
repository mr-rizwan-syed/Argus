package portmap

import (
	"testing"
	"time"
)

// ── SYN cookie tests ──────────────────────────────────────────────────────────

func TestCookieDeterministic(t *testing.T) {
	var key [16]byte
	for i := range key {
		key[i] = byte(i)
	}
	c1 := siphash32(0x01020304, 0x05060708, 61000, 443, key)
	c2 := siphash32(0x01020304, 0x05060708, 61000, 443, key)
	if c1 != c2 {
		t.Fatalf("cookie not deterministic: %x != %x", c1, c2)
	}
}

func TestCookieDifferentPorts(t *testing.T) {
	var key [16]byte
	c443 := siphash32(1, 2, 61000, 443, key)
	c8443 := siphash32(1, 2, 61000, 8443, key)
	if c443 == c8443 {
		t.Fatal("cookies for different dst ports must differ")
	}
}

func TestCookieDifferentIPs(t *testing.T) {
	var key [16]byte
	c1 := siphash32(1, 2, 100, 443, key)
	c2 := siphash32(1, 3, 100, 443, key)
	if c1 == c2 {
		t.Fatal("cookies for different dst IPs must differ")
	}
}

func TestCookieDifferentKeys(t *testing.T) {
	var k1, k2 [16]byte
	k2[0] = 1
	c1 := siphash32(1, 2, 3, 4, k1)
	c2 := siphash32(1, 2, 3, 4, k2)
	if c1 == c2 {
		t.Fatal("cookies with different keys must differ")
	}
}

// ── Permuter tests ────────────────────────────────────────────────────────────

func TestPermuterAllVisited(t *testing.T) {
	const n = 1000
	perm := NewPermuter(n, 42)
	seen := make(map[uint64]bool, n)
	for {
		v, ok := perm.Next()
		if !ok {
			break
		}
		if v >= n {
			t.Fatalf("permuter returned %d outside [0, %d)", v, n)
		}
		if seen[v] {
			t.Fatalf("permuter returned %d twice", v)
		}
		seen[v] = true
	}
	if len(seen) != n {
		t.Fatalf("permuter visited %d elements, want %d", len(seen), n)
	}
}

func TestPermuterDifferentSeeds(t *testing.T) {
	const n = 100
	perm1 := NewPermuter(n, 1)
	perm2 := NewPermuter(n, 2)
	same := true
	for i := 0; i < n; i++ {
		v1, _ := perm1.Next()
		v2, _ := perm2.Next()
		if v1 != v2 {
			same = false
			break
		}
	}
	if same {
		t.Fatal("two different seeds produced the same sequence (very unlikely; check permuter)")
	}
}

func TestPermuterSameSeedReproducible(t *testing.T) {
	const n = 200
	perm1 := NewPermuter(n, 99)
	perm2 := NewPermuter(n, 99)
	for i := 0; i < n; i++ {
		v1, _ := perm1.Next()
		v2, _ := perm2.Next()
		if v1 != v2 {
			t.Fatalf("same seed produced different element at step %d: %d vs %d", i, v1, v2)
		}
	}
}

// ── Dedup tests ───────────────────────────────────────────────────────────────

func TestDedupNewEntry(t *testing.T) {
	d := newDedupWindow(10)
	if d.Seen(1, 443) {
		t.Fatal("first entry should not be a duplicate")
	}
}

func TestDedupDuplicate(t *testing.T) {
	d := newDedupWindow(10)
	d.Seen(1, 443)
	if !d.Seen(1, 443) {
		t.Fatal("second identical entry should be a duplicate")
	}
}

func TestDedupDifferentPort(t *testing.T) {
	d := newDedupWindow(10)
	d.Seen(1, 443)
	if d.Seen(1, 8443) {
		t.Fatal("different port should not be a duplicate")
	}
}

func TestDedupEviction(t *testing.T) {
	const cap = 5
	d := newDedupWindow(cap)
	for i := 0; i < cap; i++ {
		d.Seen(uint32(i), 443)
	}
	// Adding one more evicts entry 0
	d.Seen(uint32(cap), 443)
	// Entry 0 should no longer be in the window
	if d.Seen(0, 443) {
		t.Fatal("evicted entry should no longer be a duplicate")
	}
}

// ── Port parser tests ─────────────────────────────────────────────────────────

func TestParsePortsValid(t *testing.T) {
	ports, err := ParsePorts("443,8443,4443")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 3 {
		t.Fatalf("want 3 ports, got %d", len(ports))
	}
	if ports[0] != 443 || ports[1] != 8443 || ports[2] != 4443 {
		t.Fatalf("unexpected ports: %v", ports)
	}
}

func TestParsePortsSingle(t *testing.T) {
	ports, err := ParsePorts("443")
	if err != nil || len(ports) != 1 || ports[0] != 443 {
		t.Fatalf("single port parse failed: %v %v", ports, err)
	}
}

func TestParsePortsInvalid(t *testing.T) {
	cases := []string{"", "0", "65536", "abc", "443,443"}
	for _, c := range cases {
		if _, err := ParsePorts(c); err == nil {
			t.Fatalf("expected error for %q, got nil", c)
		}
	}
}

// ── Rate limiter smoke tests ──────────────────────────────────────────────────

func TestRateLimiterUnlimited(t *testing.T) {
	rl := newRateLimiter(0)
	// Should return immediately with no blocking
	for i := 0; i < 1000; i++ {
		rl.Take()
	}
}

func TestRateLimiterLimited(t *testing.T) {
	// At 1M pps each Take should take ~1 µs; 100 tokens = ~100 µs total.
	rl := newRateLimiter(1_000_000)
	start := time.Now()
	for i := 0; i < 100; i++ {
		rl.Take()
	}
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("rate limiter took too long: %v for 100 tokens at 1M pps", elapsed)
	}
}
