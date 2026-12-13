//go:build !go1.25

package scrape

import "testing"

func TestGroupNotRecordedBeforeGo125(t *testing.T) {
	if got, ok := probeInfo(t, serve(t, nil))["tls_group"]; ok {
		t.Errorf("a build that cannot know the group must not claim one: %v", got)
	}
}
