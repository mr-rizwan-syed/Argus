package scrape

import (
	"os"
	"testing"
)

// The argus binary carries `//go:debug tlsmlkem=1` (cmd/argus/main.go); a test binary does not, so it is set here before any TLS use.
func TestMain(m *testing.M) {
	os.Setenv("GODEBUG", "tlsmlkem=1")
	os.Exit(m.Run())
}
