package finder

import (
	"slices"
	"strings"
	"testing"
)

func TestMintBase(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		wantOS       string
		wantCodename string
		wantErr      bool
	}{
		{
			name:         "mint-ubuntu-codename-first",
			input:        "ID=linuxmint\nUBUNTU_CODENAME=noble\nVERSION_CODENAME=zena\n",
			wantOS:       "ubuntu",
			wantCodename: "noble",
		},
		{
			name:         "mint-version-codename-first",
			input:        "ID=linuxmint\nVERSION_CODENAME=zena\nUBUNTU_CODENAME=noble\n",
			wantOS:       "ubuntu",
			wantCodename: "noble",
		},
		{
			name:         "mint-quoted-values-with-comments",
			input:        "# os-release\n\nID=\"linuxmint\"\nVERSION_CODENAME=\"zena\"\nUBUNTU_CODENAME=\"noble\"\n",
			wantOS:       "ubuntu",
			wantCodename: "noble",
		},
		{
			name:         "ubuntu",
			input:        "ID=ubuntu\nVERSION_CODENAME=jammy\nUBUNTU_CODENAME=jammy\n",
			wantOS:       "ubuntu",
			wantCodename: "jammy",
		},
		{
			name:         "ubuntu-without-ubuntu-codename",
			input:        "ID=ubuntu\nVERSION_CODENAME=noble\n",
			wantOS:       "ubuntu",
			wantCodename: "noble",
		},
		{
			name:         "debian",
			input:        "ID=debian\nVERSION_CODENAME=bookworm\n",
			wantOS:       "debian",
			wantCodename: "bookworm",
		},
		{
			name:         "unknown-derivative-without-base-codename",
			input:        "ID=customos\nVERSION_CODENAME=mystery\n",
			wantOS:       "customos",
			wantCodename: "mystery",
		},
		{
			name:         "empty-ubuntu-codename-falls-back-to-version-codename",
			input:        "ID=linuxmint\nUBUNTU_CODENAME=\"\"\nVERSION_CODENAME=zena\n",
			wantOS:       "linuxmint",
			wantCodename: "zena",
		},
		{
			name:    "missing-id",
			input:   "VERSION_CODENAME=noble\n",
			wantErr: true,
		},
		{
			name:    "missing-codename",
			input:   "ID=ubuntu\n",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			osName, code, err := parseOSRelease(strings.NewReader(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got os=%q code=%q", osName, code)
				}
				return
			}
			if err != nil || osName != tc.wantOS || code != tc.wantCodename {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, nil)", osName, code, err, tc.wantOS, tc.wantCodename)
			}
		})
	}
}

func TestAllowedSuites(t *testing.T) {
	tests := []struct {
		name string
		sys  SystemInfo
		ppa  bool
		want []string
	}{
		{
			name: "ubuntu-non-lts-ppa",
			sys:  SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "arm64"},
			ppa:  true,
			want: []string{"questing", "noble"},
		},
		{
			name: "ubuntu-non-lts-ordinary",
			sys:  SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "arm64"},
			ppa:  false,
			want: []string{"questing"},
		},
		{
			name: "ubuntu-lts-ppa",
			sys:  SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"},
			ppa:  true,
			want: []string{"noble"},
		},
		{
			name: "ubuntu-unknown-ppa-no-invented-fallback",
			sys:  SystemInfo{OSName: "ubuntu", Codename: "future", Architecture: "amd64"},
			ppa:  true,
			want: []string{"future"},
		},
		{
			name: "debian-bookworm-ppa",
			sys:  SystemInfo{OSName: "debian", Codename: "bookworm", Architecture: "amd64"},
			ppa:  true,
			want: []string{"jammy"},
		},
		{
			name: "debian-bookworm-ordinary",
			sys:  SystemInfo{OSName: "debian", Codename: "bookworm", Architecture: "amd64"},
			ppa:  false,
			want: []string{"bookworm"},
		},
		{
			name: "debian-unknown-ppa",
			sys:  SystemInfo{OSName: "debian", Codename: "forky", Architecture: "amd64"},
			ppa:  true,
			want: nil,
		},
		{
			name: "debian-unknown-ordinary",
			sys:  SystemInfo{OSName: "debian", Codename: "forky", Architecture: "amd64"},
			ppa:  false,
			want: []string{"forky"},
		},
		{
			name: "unknown-derivative-ppa",
			sys:  SystemInfo{OSName: "linuxmint", Codename: "zena", Architecture: "amd64"},
			ppa:  true,
			want: nil,
		},
		{
			name: "unknown-derivative-ordinary",
			sys:  SystemInfo{OSName: "linuxmint", Codename: "zena", Architecture: "amd64"},
			ppa:  false,
			want: []string{"zena"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowedSuites(tc.sys, tc.ppa); !slices.Equal(got, tc.want) {
				t.Fatalf("allowedSuites(%+v, %v) = %v, want %v", tc.sys, tc.ppa, got, tc.want)
			}
		})
	}

	if GetNearestPastLTS("future") != "" {
		t.Fatal("invented fallback")
	}
}

func TestFilterSourcesForSystem(t *testing.T) {
	tests := []struct {
		name     string
		sources  []string
		sysInfo  *SystemInfo
		expected []string // Expected order (first is best match)
	}{
		{
			name: "exact-codename-match",
			sources: []string{
				"deb https://example.com focal main",
				"deb https://example.com jammy main",
				"deb https://example.com bookworm main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com jammy main",
				// focal and bookworm are filtered out
			},
		},
		{
			name: "architecture-filtering",
			sources: []string{
				"deb [arch=arm64] https://example.com jammy main",
				"deb [arch=amd64] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			expected: []string{
				"deb [arch=amd64] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
		},
		{
			name: "dpkg-architecture-expression-rejected",
			sources: []string{
				"deb [arch=$(dpkg --print-architecture)] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com jammy main",
			},
		},
		{
			name: "exact-architecture-token-matching",
			sources: []string{
				"deb [arch=amd640] https://example.com jammy main",
				"deb [arch=arm64] https://example.com jammy main",
				"deb https://example.com jammy main",
				"deb [arch=amd64,arm64] https://example.com jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			expected: []string{
				"deb [arch=amd64,arm64] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
		},
		{
			name: "stable-vs-testing",
			sources: []string{
				"deb https://example.com testing main",
				"deb https://example.com stable main",
				"deb https://example.com unstable main",
				"deb https://example.com sid main",
			},
			sysInfo: &SystemInfo{
				OSName:       "debian",
				Codename:     "stable",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com stable main",
			},
		},
		{
			name: "debian-testing-retains-testing-and-generic-only",
			sources: []string{
				"deb https://example.com unstable main",
				"deb https://example.com sid main",
				"deb https://example.com stable main",
				"deb https://example.com testing main",
			},
			sysInfo: &SystemInfo{
				OSName:       "debian",
				Codename:     "testing",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com testing main",
				"deb https://example.com stable main",
			},
		},
		{
			name: "os-name-vs-other-os",
			sources: []string{
				"deb https://example.com bookworm main", // debian
				"deb https://example.com jammy main",    // ubuntu
				"deb https://example.com focal main",    // ubuntu
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "noble",
				Architecture: "amd64",
			},
			expected: []string{},
		},
		{
			name: "debian-bookworm-ordinary-retains-native-and-generic",
			sources: []string{
				"deb https://example.com jammy main",
				"deb https://example.com focal main",
				"deb https://example.com testing main",
				"deb https://example.com unstable main",
				"deb https://example.com sid main",
				"deb https://example.com stable main",
				"deb https://example.com any main",
				"deb https://example.com bookworm main",
			},
			sysInfo: &SystemInfo{
				OSName:       "debian",
				Codename:     "bookworm",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com bookworm main",
				"deb https://example.com stable main",
				"deb https://example.com any main",
			},
		},
		{
			name: "debian-bookworm-ppa-uses-mapped-jammy-only",
			sources: []string{
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu bookworm main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu noble main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu focal main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu stable main",
				"deb http://ppa.launchpad.net/owner/repo/ubuntu jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "debian",
				Codename:     "bookworm",
				Architecture: "amd64",
			},
			expected: []string{
				"deb http://ppa.launchpad.net/owner/repo/ubuntu jammy main",
			},
		},
		{
			name: "ubuntu-questing-ppa-allows-questing-then-noble",
			sources: []string{
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu noble main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu jammy main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu questing main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "questing",
				Architecture: "arm64",
			},
			expected: []string{
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu questing main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu noble main",
			},
		},
		{
			name: "ubuntu-questing-ordinary-rejects-noble-fallback",
			sources: []string{
				"deb https://example.com noble main",
				"deb https://example.com/ppa.launchpad.net/owner/repo/ubuntu noble main",
				"deb https://example.com questing main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "questing",
				Architecture: "arm64",
			},
			expected: []string{
				"deb https://example.com questing main",
			},
		},
		{
			name: "unmapped-system-rejects-all-ppas",
			sources: []string{
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu noble main",
				"deb http://ppa.launchpad.net/owner/repo/ubuntu stable main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu zena main",
				"deb https://example.com zena main",
				"deb https://example.com stable main",
			},
			sysInfo: &SystemInfo{
				OSName:       "linuxmint",
				Codename:     "zena",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com zena main",
				"deb https://example.com stable main",
			},
		},
		{
			name: "generic-any-dist",
			sources: []string{
				"deb https://example.com any main",
				"deb https://example.com jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			expected: []string{
				"deb https://example.com jammy main",
				"deb https://example.com any main",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := FilterSourcesForSystem(tc.sources, tc.sysInfo)

			if !slices.Equal(result, tc.expected) {
				t.Errorf("got %v, want %v", result, tc.expected)
			}
		})
	}
}

func TestScoreSource(t *testing.T) {
	sysInfo := &SystemInfo{
		OSName:       "ubuntu",
		Codename:     "jammy",
		Architecture: "amd64",
	}

	tests := []struct {
		name   string
		source string
		want   string // "positive", "negative", or "zero"
	}{
		{
			name:   "exact-match",
			source: "deb [arch=amd64] https://example.com jammy main",
			want:   "positive",
		},
		{
			name:   "wrong-architecture",
			source: "deb [arch=arm64] https://example.com jammy main",
			want:   "negative",
		},
		{
			name:   "wrong-os",
			source: "deb https://example.com bookworm main",
			want:   "negative",
		},
		{
			name:   "same-os-different-version",
			source: "deb https://example.com focal main",
			want:   "negative",
		},
		{
			name:   "invalid-source",
			source: "invalid line",
			want:   "negative",
		},
		{
			name:   "trust-override-rejected",
			source: "deb [trusted=yes] https://example.com jammy main",
			want:   "negative",
		},
		{
			name:   "placeholder-rejected",
			source: "deb https://example.com YOUR_UBUNTU_VERSION_HERE main",
			want:   "negative",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			score := scoreSource(tc.source, sysInfo)
			switch tc.want {
			case "positive":
				if score <= 0 {
					t.Errorf("Expected positive score, got %d", score)
				}
			case "negative":
				if score >= 0 {
					t.Errorf("Expected negative score, got %d", score)
				}
			case "zero":
				if score != 0 {
					t.Errorf("Expected zero score, got %d", score)
				}
			}
		})
	}
}

func TestMatchKeysToSourcesWithSystem(t *testing.T) {
	tests := []struct {
		name      string
		gpgURLs   []string
		debLines  []string
		sysInfo   *SystemInfo
		wantFirst string // Expected first match debLine
		wantErr   bool
	}{
		{
			name: "prefer-matching-codename",
			gpgURLs: []string{
				"https://pkgs.example.com/gpg.key",
			},
			debLines: []string{
				"deb https://pkgs.example.com focal main",
				"deb https://pkgs.example.com jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			wantFirst: "deb https://pkgs.example.com jammy main",
			wantErr:   false,
		},
		{
			name: "filter-wrong-architecture",
			gpgURLs: []string{
				"https://pkgs.example.com/gpg.key",
			},
			debLines: []string{
				"deb [arch=arm64] https://pkgs.example.com jammy main",
				"deb [arch=amd64] https://pkgs.example.com jammy main",
			},
			sysInfo: &SystemInfo{
				OSName:       "ubuntu",
				Codename:     "jammy",
				Architecture: "amd64",
			},
			wantFirst: "deb [arch=amd64] https://pkgs.example.com jammy main",
			wantErr:   false,
		},
		{
			name: "no-system-info-uses-first",
			gpgURLs: []string{
				"https://pkgs.example.com/gpg.key",
			},
			debLines: []string{
				"deb https://pkgs.example.com focal main",
				"deb https://pkgs.example.com jammy main",
			},
			sysInfo:   nil,
			wantFirst: "deb https://pkgs.example.com focal main",
			wantErr:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			matches, err := MatchKeysToSourcesWithSystem(tc.gpgURLs, tc.debLines, tc.sysInfo)

			if tc.wantErr {
				if err == nil {
					t.Error("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if len(matches) == 0 {
				t.Fatal("Expected at least one match, got none")
			}

			if matches[0].DebLine != tc.wantFirst {
				t.Errorf("Expected first match to be %q, got %q", tc.wantFirst, matches[0].DebLine)
			}
		})
	}
}

func TestIsUbuntuLTS(t *testing.T) {
	for _, codename := range []string{"noble", "Noble", "JAMMY"} {
		if !IsUbuntuLTS(codename) {
			t.Errorf("IsUbuntuLTS(%q) = false, want true", codename)
		}
	}
	for _, codename := range []string{"questing", "Questing", "future", ""} {
		if IsUbuntuLTS(codename) {
			t.Errorf("IsUbuntuLTS(%q) = true, want false", codename)
		}
	}
}
