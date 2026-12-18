//go:build integration

package finder

import (
	"context"
	"os"
	"testing"
)

// TestLivePPACandidates performs an opt-in Launchpad archive lookup when
// APT_FIND_REPO_LIVE_PPA is set to a ppa:owner/name reference.
func TestLivePPACandidates(t *testing.T) {
	ref := os.Getenv("APT_FIND_REPO_LIVE_PPA")
	if ref == "" {
		t.Skip("set APT_FIND_REPO_LIVE_PPA=ppa:owner/name to run live Launchpad archive lookup")
	}

	sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
	if detected, err := DetectSystem(); err == nil && len(allowedSuites(*detected, true)) > 0 {
		sys = *detected
	}

	candidates, err := ppaCandidates(context.Background(), NewFetch(nil), "https://launchpad.net", ref, sys)
	if err != nil {
		t.Fatalf("ppaCandidates(%q) failed: %v", ref, err)
	}
	if len(candidates) == 0 {
		t.Fatalf("ppaCandidates(%q) returned no candidates", ref)
	}
	for _, cand := range candidates {
		if len(cand.Fingerprint) != 40 || !isValidFingerprint(cand.Fingerprint) {
			t.Fatalf("invalid fingerprint in candidate %+v", cand)
		}
		t.Logf("suite=%s uri=%s key=%s fallback=%q", cand.Source.Suite, cand.Source.URI, cand.KeyURL, cand.Fallback)
	}
}
