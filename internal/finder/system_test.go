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
			name:         "mint-27-adrien-resolute",
			input:        "ID=linuxmint\nVERSION_CODENAME=adrien\nUBUNTU_CODENAME=resolute\n",
			wantOS:       "ubuntu",
			wantCodename: "resolute",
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
			name: "ubuntu-resolute-lts-ppa",
			sys:  SystemInfo{OSName: "ubuntu", Codename: "resolute", Architecture: "amd64"},
			ppa:  true,
			want: []string{"resolute"},
		},
		{
			name: "ubuntu-resolute-lts-ordinary",
			sys:  SystemInfo{OSName: "ubuntu", Codename: "resolute", Architecture: "amd64"},
			ppa:  false,
			want: []string{"resolute"},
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

func TestIsUbuntuLTS(t *testing.T) {
	for _, codename := range []string{"resolute", "Resolute", "noble", "Noble", "JAMMY"} {
		if !IsUbuntuLTS(codename) {
			t.Errorf("IsUbuntuLTS(%q) = false, want true", codename)
		}
	}
	for _, codename := range []string{"questing", "Questing", "future", ""} {
		if IsUbuntuLTS(codename) {
			t.Errorf("IsUbuntuLTS(%q) = true, want false", codename)
		}
	}
	if got := GetNearestPastLTS("resolute"); got != "" {
		t.Errorf("GetNearestPastLTS(resolute) = %q, want empty", got)
	}
	if got := GetNearestPastLTS("questing"); got != "noble" {
		t.Errorf("GetNearestPastLTS(questing) = %q, want noble", got)
	}
	if !isKnownReleaseCodename("resolute") {
		t.Errorf("isKnownReleaseCodename(resolute) = false, want true")
	}
}

func makeCandidatesFromLines(t *testing.T, lines []string, sys SystemInfo) []Candidate {
	t.Helper()
	var cands []Candidate
	for _, line := range lines {
		parsed, err := parseSources(line, sys)
		if err != nil {
			continue
		}
		for _, src := range parsed {
			cands = append(cands, Candidate{
				Page:   "https://example.com/docs",
				KeyURL: "https://example.com/key.gpg",
				Source: src,
			})
		}
	}
	return cands
}

func renderCandidateKeys(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Source.URI + "|" + c.Source.Suite + "|[" + strings.Join(c.Source.Architectures, ",") + "]"
	}
	return out
}

func TestRankCandidates(t *testing.T) {
	tests := []struct {
		name     string
		sources  []string
		sysInfo  SystemInfo
		expected []string
	}{
		{
			name: "exact-codename-match",
			sources: []string{
				"deb https://example.com focal main",
				"deb https://example.com jammy main",
				"deb https://example.com bookworm main",
			},
			sysInfo:  SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{"https://example.com|jammy|[]"},
		},
		{
			name: "architecture-filtering",
			sources: []string{
				"deb [arch=arm64] https://example.com jammy main",
				"deb [arch=amd64] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{
				"https://example.com|jammy|[amd64]",
				"https://example.com|jammy|[]",
			},
		},
		{
			name: "dpkg-architecture-expression-rejected",
			sources: []string{
				"deb [arch=$(dpkg --print-architecture)] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
			sysInfo:  SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{"https://example.com|jammy|[]"},
		},
		{
			name: "exact-architecture-token-matching",
			sources: []string{
				"deb [arch=amd640] https://example.com jammy main",
				"deb [arch=arm64] https://example.com jammy main",
				"deb https://example.com jammy main",
				"deb [arch=amd64,arm64] https://example.com jammy main",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{
				"https://example.com|jammy|[]",
				"https://example.com|jammy|[amd64,arm64]",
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
			sysInfo:  SystemInfo{OSName: "debian", Codename: "stable", Architecture: "amd64"},
			expected: []string{"https://example.com|stable|[]"},
		},
		{
			name: "debian-testing-retains-testing-and-generic-only",
			sources: []string{
				"deb https://example.com unstable main",
				"deb https://example.com sid main",
				"deb https://example.com stable main",
				"deb https://example.com testing main",
			},
			sysInfo: SystemInfo{OSName: "debian", Codename: "testing", Architecture: "amd64"},
			expected: []string{
				"https://example.com|testing|[]",
				"https://example.com|stable|[]",
			},
		},
		{
			name: "os-name-vs-other-os",
			sources: []string{
				"deb https://example.com bookworm main",
				"deb https://example.com jammy main",
				"deb https://example.com focal main",
			},
			sysInfo:  SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"},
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
			sysInfo: SystemInfo{OSName: "debian", Codename: "bookworm", Architecture: "amd64"},
			expected: []string{
				"https://example.com|bookworm|[]",
				"https://example.com|stable|[]",
				"https://example.com|any|[]",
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
			sysInfo:  SystemInfo{OSName: "debian", Codename: "bookworm", Architecture: "amd64"},
			expected: []string{"http://ppa.launchpad.net/owner/repo/ubuntu|jammy|[]"},
		},
		{
			name: "ubuntu-questing-ppa-allows-questing-then-noble",
			sources: []string{
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu noble main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu jammy main",
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu questing main",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "arm64"},
			expected: []string{
				"https://ppa.launchpadcontent.net/owner/repo/ubuntu|questing|[]",
				"https://ppa.launchpadcontent.net/owner/repo/ubuntu|noble|[]",
			},
		},
		{
			name: "ubuntu-questing-ordinary-rejects-noble-fallback",
			sources: []string{
				"deb https://example.com noble main",
				"deb https://example.com/ppa.launchpad.net/owner/repo/ubuntu noble main",
				"deb https://example.com questing main",
			},
			sysInfo:  SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "arm64"},
			expected: []string{"https://example.com|questing|[]"},
		},
		{
			name: "labeled-fallback-ranked-after-generic",
			sources: []string{
				"deb https://ppa.launchpadcontent.net/owner/repo/ubuntu noble main",
				"deb https://example.com stable main",
				"deb https://example.com questing main",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "amd64"},
			expected: []string{
				"https://example.com|questing|[]",
				"https://example.com|stable|[]",
				"https://ppa.launchpadcontent.net/owner/repo/ubuntu|noble|[]",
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
			sysInfo: SystemInfo{OSName: "linuxmint", Codename: "zena", Architecture: "amd64"},
			expected: []string{
				"https://example.com|zena|[]",
				"https://example.com|stable|[]",
			},
		},
		{
			name: "generic-any-dist",
			sources: []string{
				"deb https://example.com any main",
				"deb https://example.com jammy main",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{
				"https://example.com|jammy|[]",
				"https://example.com|any|[]",
			},
		},
		{
			name: "flat-stable-allowed-unknown-flat-rejected",
			sources: []string{
				"deb https://example.com/ubuntu/focal/ ./",
				"deb https://repo.test/ ./",
				"deb https://example.com/repo/ apt/focal/",
				"deb https://example.com/repo/ apt/stable/",
				"deb https://github.com/ hazptr/paseo-packages/releases/download/apt/",
				"deb https://example.com/repo/ /",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"},
			expected: []string{
				"https://repo.test/|./|[]",
				"https://example.com/repo/|apt/stable/|[]",
				"https://github.com/|hazptr/paseo-packages/releases/download/apt/|[]",
				"https://example.com/repo/|/|[]",
			},
		},
		{
			name: "generic-suite-with-mismatched-path-codename-rejected",
			sources: []string{
				"deb https://example.com/ubuntu/focal stable main",
				"deb https://example.com/ubuntu/focal any main",
				"deb https://example.com/ubuntu/focal ubuntu main",
				"deb https://example.com/ubuntu/noble stable main",
			},
			sysInfo:  SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"},
			expected: []string{"https://example.com/ubuntu/noble|stable|[]"},
		},
		{
			name: "trust-override-rejected",
			sources: []string{
				"deb [trusted=yes] https://example.com jammy main",
				"deb https://example.com jammy main",
			},
			sysInfo:  SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{"https://example.com|jammy|[]"},
		},
		{
			name: "encounter-order-breaks-ties",
			sources: []string{
				"deb https://first-generic.test any main",
				"deb https://second-generic.test stable main",
				"deb https://first-native.test jammy main",
				"deb https://second-native.test jammy main",
			},
			sysInfo: SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"},
			expected: []string{
				"https://first-native.test|jammy|[]",
				"https://second-native.test|jammy|[]",
				"https://first-generic.test|any|[]",
				"https://second-generic.test|stable|[]",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cands := makeCandidatesFromLines(t, tc.sources, tc.sysInfo)
			ranked, _ := rankCandidates(cands, tc.sysInfo, nil)
			got := renderCandidateKeys(ranked)
			if !slices.Equal(got, tc.expected) {
				t.Errorf("got %v, want %v", got, tc.expected)
			}
			if tc.name == "labeled-fallback-ranked-after-generic" && len(ranked) == 3 && ranked[2].Fallback == "" {
				t.Errorf("expected fallback label on %+v", ranked[2])
			}
		})
	}
}

func TestClassifyCandidate(t *testing.T) {
	sysInfo := SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"}

	tests := []struct {
		name     string
		cand     Candidate
		wantOK   bool
		wantTier int
	}{
		{
			name: "exact-match",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com", Suite: "jammy", Components: []string{"main"}, Architectures: []string{"amd64"}},
			},
			wantOK:   true,
			wantTier: rankNative,
		},
		{
			name: "wrong-architecture",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com", Suite: "jammy", Components: []string{"main"}, Architectures: []string{"arm64"}},
			},
			wantOK: false,
		},
		{
			name: "wrong-os",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com", Suite: "bookworm", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "same-os-different-version",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com", Suite: "focal", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "invalid-source",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "ftp://example.com", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "placeholder-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com", Suite: "YOUR_UBUNTU_VERSION_HERE", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "incompatible-labeled-fallback-rejected",
			cand: Candidate{
				KeyURL:   "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x" + strings.Repeat("A", 40),
				Fallback: "LTS fallback from questing to noble",
				Source:   Source{URI: "https://ppa.launchpadcontent.net/o/r/ubuntu", Suite: "noble", Components: []string{"main"}},
			},
			wantOK: false, // noble is not allowed on jammy
		},
		{
			name: "compound-app-name-with-next-not-prerelease",
			cand: Candidate{
				KeyURL: "https://example.com/my-next-app/key.gpg",
				Source: Source{URI: "https://example.com/my-next-app/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK:   true,
			wantTier: rankNative,
		},
		{
			name: "standalone-next-segment-rejected-as-prerelease",
			cand: Candidate{
				KeyURL: "https://example.com/next/key.gpg",
				Source: Source{URI: "https://example.com/next/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "next-suffix-rejected-as-prerelease",
			cand: Candidate{
				KeyURL: "https://example.com/app-next/key.gpg",
				Source: Source{URI: "https://example.com/app-next/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "pre-release-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/pre-release/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "app-underscore-pre-release-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/app_pre-release/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "unhyphenated-prerelease-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/prerelease/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "staging-channel-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/staging/apt", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "mainline-channel-rejected",
			cand: Candidate{
				KeyURL: "https://nginx.org/packages/mainline/ubuntu",
				Source: Source{URI: "https://nginx.org/packages/mainline/ubuntu", Suite: "jammy", Components: []string{"nginx"}},
			},
			wantOK: false,
		},
		{
			name: "any-version-generic-allowed",
			cand: Candidate{
				KeyURL: "https://dl.cloudsmith.io/public/caddy/stable/gpg.key",
				Source: Source{URI: "https://dl.cloudsmith.io/public/caddy/stable/deb/debian", Suite: "any-version", Components: []string{"main"}},
			},
			wantOK:   true,
			wantTier: rankGeneric,
		},
		{
			name: "native-codename-pgdg-allowed",
			cand: Candidate{
				KeyURL: "https://www.postgresql.org/media/keys/ACCC4CF8.asc",
				Source: Source{URI: "https://apt.postgresql.org/pub/repos/apt", Suite: "jammy-pgdg", Components: []string{"main"}},
			},
			wantOK:   true,
			wantTier: rankNative,
		},
		{
			name: "foreign-codename-pgdg-rejected",
			cand: Candidate{
				KeyURL: "https://www.postgresql.org/media/keys/ACCC4CF8.asc",
				Source: Source{URI: "https://apt.postgresql.org/pub/repos/apt", Suite: "focal-pgdg", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "native-codename-prerelease-suffix-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/apt", Suite: "jammy-beta", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "native-codename-testing-suffix-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/apt", Suite: "jammy-testing", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "vendor-host-label-suite-syncthing-allowed",
			cand: Candidate{
				KeyURL: "https://syncthing.net/release-key.gpg",
				Source: Source{URI: "https://apt.syncthing.net/", Suite: "syncthing", Components: []string{"stable-v2"}},
			},
			wantOK:   true,
			wantTier: rankGeneric,
		},
		{
			name: "foreign-codename-xenial-rejected",
			cand: Candidate{
				KeyURL: "https://updates.signal.org/desktop/apt/keys.asc",
				Source: Source{URI: "https://updates.signal.org/static/desktop/apt", Suite: "xenial", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "universal-vendor-sources-list-xenial-labeled-fallback",
			cand: Candidate{
				Page:    "https://signal.org/download/linux/",
				ListURL: "https://updates.signal.org/static/desktop/apt/signal-desktop.sources",
				KeyURL:  "https://updates.signal.org/desktop/apt/keys.asc",
				Source:  Source{URI: "https://updates.signal.org/desktop/apt", Suite: "xenial", Components: []string{"main"}},
			},
			wantOK:   true,
			wantTier: rankFallback,
		},
		{
			name: "release-specific-list-url-not-universal-fallback",
			cand: Candidate{
				Page:    "https://tailscale.com/download/linux/ubuntu-2204",
				ListURL: "https://pkgs.tailscale.com/stable/ubuntu/focal.tailscale-keyring.list",
				KeyURL:  "https://pkgs.tailscale.com/stable/ubuntu/focal.noarmor.gpg",
				Source:  Source{URI: "https://pkgs.tailscale.com/stable/ubuntu", Suite: "focal", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "unrelated-non-host-suite-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/repo", Suite: "unrelated", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "generic-host-label-apt-suite-rejected",
			cand: Candidate{
				KeyURL: "https://apt.example.com/key.gpg",
				Source: Source{URI: "https://apt.example.com/repo", Suite: "apt", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "prerelease-rejected-by-default",
			cand: Candidate{
				KeyURL: "https://apt.grafana.com/gpg.key",
				Source: Source{URI: "https://apt.grafana.com", Suite: "beta", Components: []string{"main"}},
			},
			wantOK: false,
		},
		{
			name: "flat-matching-codename-allowed",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/ubuntu/jammy/", Suite: "./"},
			},
			wantOK:   true,
			wantTier: rankGeneric,
		},
		{
			name: "flat-mismatched-codename-rejected",
			cand: Candidate{
				KeyURL: "https://example.com/key.gpg",
				Source: Source{URI: "https://example.com/ubuntu/focal/", Suite: "./"},
			},
			wantOK: false,
		},
		{
			name: "inkscape-dev-owner-not-prerelease",
			cand: Candidate{
				KeyURL: "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x" + strings.Repeat("A", 40),
				Source: Source{URI: "https://ppa.launchpadcontent.net/inkscape.dev/stable/ubuntu", Suite: "jammy", Components: []string{"main"}},
			},
			wantOK:   true,
			wantTier: rankNative,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tier, _, ok, reason := classifyCandidate(tc.cand, sysInfo, nil)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v (reason=%q), want %v", ok, reason, tc.wantOK)
			}
			if ok && tier != tc.wantTier {
				t.Fatalf("tier = %d, want %d", tier, tc.wantTier)
			}
		})
	}
}
