package finder

import (
	"testing"
)

// TestLTSMapping verifies that all known non-LTS releases have valid LTS fallbacks
func TestLTSMapping(t *testing.T) {
	knownNonLTS := []string{
		"questing", "plucky", "oracular", "mantic", "lunar", "kinetic",
		"impish", "hirsute", "groovy", "eoan", "disco", "cosmic",
	}

	for _, codename := range knownNonLTS {
		lts := GetNearestPastLTS(codename)
		if lts == "" {
			t.Errorf("Non-LTS release %s has no LTS fallback", codename)
			continue
		}

		if !IsUbuntuLTS(lts) {
			t.Errorf("Fallback for %s (%s) is not marked as LTS", codename, lts)
		}
	}

	if got := GetNearestPastLTS("future"); got != "" {
		t.Errorf("Unknown release future got fallback %q, want empty string", got)
	}
}

// TestDebianMapping verifies that all known Debian releases have Ubuntu mappings
func TestDebianMapping(t *testing.T) {
	knownDebian := []struct {
		debian string
		ubuntu string
	}{
		{"trixie", "noble"},
		{"bookworm", "jammy"},
		{"bullseye", "focal"},
		{"buster", "bionic"},
		{"stretch", "xenial"},
	}

	for _, pair := range knownDebian {
		sysInfo := &SystemInfo{
			OSName:       "debian",
			Codename:     pair.debian,
			Architecture: "amd64",
		}

		ubuntuCodename, err := sysInfo.GetUbuntuCodename()
		if err != nil {
			t.Errorf("Debian %s mapping failed: %v", pair.debian, err)
			continue
		}

		if ubuntuCodename != pair.ubuntu {
			t.Errorf("Debian %s maps to %s, expected %s",
				pair.debian, ubuntuCodename, pair.ubuntu)
		}
	}

	unmapped := []SystemInfo{
		{OSName: "debian", Codename: "forky", Architecture: "amd64"},
		{OSName: "linuxmint", Codename: "zena", Architecture: "amd64"},
	}
	for _, sysInfo := range unmapped {
		if ubuntuCodename, err := sysInfo.GetUbuntuCodename(); err == nil {
			t.Errorf("Unmapped system %+v returned %q with nil error, want error", sysInfo, ubuntuCodename)
		}
	}
}
