//go:build integration

package finder

import (
	"testing"
)

func TestKeyFetchAndNormalize(t *testing.T) {
	testURLs := []struct {
		url      string
		wantType string
	}{
		{
			url:      "https://mirror.mwt.me/zoom/gpgkey",
			wantType: "armored",
		},
		{
			url:      "https://pkgs.tailscale.com/stable/ubuntu/jammy.noarmor.gpg",
			wantType: "binary",
		},
	}

	for _, tc := range testURLs {
		t.Run(tc.url, func(t *testing.T) {
			key, err := FetchKey(tc.url)
			if err != nil {
				t.Fatalf("Failed to fetch key: %v", err)
			}

			normalized, err := NormalizeKey(key)
			if err != nil {
				t.Fatalf("Failed to normalize: %v", err)
			}

			format, _ := detectKeyFormat(normalized)
			if format != tc.wantType {
				t.Errorf("Expected %s, got %s", tc.wantType, format)
			}
		})
	}
}

// TestCodenameMapping verifies the current system's codename can be mapped successfully.
// This test will fail if running on a Debian system with an unknown codename, prompting
// us to update the mapping table.
func TestCodenameMapping(t *testing.T) {
	sysInfo, err := DetectSystem()
	if err != nil {
		t.Skipf("Could not detect system: %v", err)
	}

	// Try to get Ubuntu codename
	ubuntuCodename, err := sysInfo.GetUbuntuCodename()

	if sysInfo.OSName == "debian" {
		// For Debian systems, this should either succeed with a known mapping
		// or fail with an error prompting us to update the mapping
		if err != nil {
			t.Fatalf("Unknown Debian codename '%s' detected!\n"+
				"Please update the Debian→Ubuntu mapping table in system.go\n"+
				"Error: %v",
				sysInfo.Codename, err)
		}
		t.Logf("Debian %s maps to Ubuntu %s", sysInfo.Codename, ubuntuCodename)
	} else if sysInfo.OSName == "ubuntu" {
		// For Ubuntu systems, mapping should always succeed
		if err != nil {
			t.Fatalf("Unexpected error for Ubuntu system: %v", err)
		}
		t.Logf("Ubuntu codename: %s (LTS: %v)", ubuntuCodename, IsUbuntuLTS(ubuntuCodename))

		// Test LTS fallback for non-LTS systems
		if !IsUbuntuLTS(ubuntuCodename) {
			lts := GetNearestPastLTS(ubuntuCodename)
			if lts == "" {
				t.Errorf("Non-LTS Ubuntu %s has no LTS fallback defined", ubuntuCodename)
			} else {
				t.Logf("Non-LTS Ubuntu %s falls back to %s LTS", ubuntuCodename, lts)
			}
		}
	}
}

// TestAPIFallback verifies that the API-based mapping works for known Debian releases.
func TestAPIFallback(t *testing.T) {
	// Test with a known Debian release
	ubuntuCodename, err := GetUbuntuCodenameFromAPI("bookworm")
	if err != nil {
		t.Fatalf("API fallback failed for bookworm: %v", err)
	}

	// bookworm (June 2023) should map to jammy (April 2022) or noble (April 2024)
	if ubuntuCodename != "jammy" && ubuntuCodename != "noble" {
		t.Logf("Warning: bookworm mapped to %s (expected jammy or noble)", ubuntuCodename)
	} else {
		t.Logf("API correctly mapped Debian bookworm to Ubuntu %s", ubuntuCodename)
	}
}
