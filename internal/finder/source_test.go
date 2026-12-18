package finder

import (
	"slices"
	"strings"
	"testing"
)

func TestSourceRoundTrip(t *testing.T) {
	sys := SystemInfo{
		OSName:       "ubuntu",
		Codename:     "noble",
		Architecture: "amd64",
	}

	t.Run("brief-required-examples", func(t *testing.T) {
		got, err := parseSources("deb [arch=amd64,arm64] https://repo.test noble main extras\ndeb-src https://repo.test noble main", sys)
		want := "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main extras\nArchitectures: amd64 arm64\nSigned-By: /tmp/key.asc\n"
		if err != nil || len(got) != 1 || got[0].Render("/tmp/key.asc") != want {
			t.Fatalf("got=%#v err=%v, want %q", got, err, want)
		}

		flat, err := parseSources("deb https://repo.test/ ./", sys)
		if err != nil || len(flat) != 1 || strings.Contains(flat[0].Render("/tmp/k.gpg"), "Components:") {
			t.Fatalf("flat=%#v err=%v", flat, err)
		}
	})

	t.Run("deb822-comma-separated-architectures", func(t *testing.T) {
		input := "Types: deb\nURIs: https://packages.microsoft.com/repos/code\nSuites: stable\nComponents: main\nArchitectures: amd64,arm64,armhf\n"
		got, err := parseSources(input, sys)
		if err != nil || len(got) != 1 || !slices.Equal(got[0].Architectures, []string{"amd64", "arm64", "armhf"}) {
			t.Fatalf("got=%#v err=%v", got, err)
		}
		for _, bad := range []string{
			"Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nArchitectures: amd64,,arm64\n",
			"Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nArchitectures: ,amd64\n",
			"Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nArchitectures: amd64,\n",
		} {
			if gotBad, err := parseSources(bad, sys); err == nil {
				t.Fatalf("expected error for %q, got %#v", bad, gotBad)
			}
		}
	})

	t.Run("equivalent-one-line-and-deb822", func(t *testing.T) {
		oneLine := strings.Join([]string{
			"# leading comment",
			"deb [arch=amd64,arm64 signed-by=https://remote.test/ignored.gpg by-hash=force] \\",
			"  https://repo.test noble main extras # inline comment",
			"deb-src https://repo.test noble main",
			"deb https://repo.test/ ./",
			"deb https://repo.test/ apt/stable/",
			"deb https://repo.test /",
		}, "\n")

		deb822 := strings.Join([]string{
			"# leading comment",
			"Types: deb deb-src",
			"URIs: https://repo.test",
			"Suites: noble",
			"# comment inside stanza",
			"Components: main",
			" extras",
			"Architectures: amd64",
			"\tarm64",
			"Signed-By: https://remote.test/ignored.asc",
			"Enabled: yes",
			"",
			"Types: deb-src",
			"URIs: https://src.test",
			"Suites: noble",
			"Components: main",
			" ",
			"Types: deb",
			"URIs: https://disabled.test",
			"Suites: noble",
			"Components: main",
			"Enabled: no",
			"",
			"Types: deb",
			"URIs: https://repo.test/",
			"Suites: ./ apt/stable/",
			"",
			"Types: deb",
			"URIs: https://repo.test",
			"Suites: /",
		}, "\n")

		fromOneLine, err := parseSources(oneLine, sys)
		if err != nil {
			t.Fatalf("parse one-line: %v", err)
		}
		fromDeb822, err := parseSources(deb822, sys)
		if err != nil {
			t.Fatalf("parse deb822: %v", err)
		}

		if len(fromOneLine) != 4 || len(fromDeb822) != 4 {
			t.Fatalf("len mismatch: oneLine=%d (%#v) deb822=%d (%#v)", len(fromOneLine), fromOneLine, len(fromDeb822), fromDeb822)
		}

		for i := range fromOneLine {
			r1 := fromOneLine[i].Render("/tmp/local.gpg")
			r2 := fromDeb822[i].Render("/tmp/local.gpg")
			if r1 != r2 {
				t.Errorf("source[%d] mismatch:\none-line:\n%s\ndeb822:\n%s", i, r1, r2)
			}
			if strings.Contains(r1, "remote.test") {
				t.Errorf("source[%d] leaked remote Signed-By: %s", i, r1)
			}
		}

		if !slices.Equal(fromOneLine[0].Components, []string{"main", "extras"}) {
			t.Errorf("components = %v, want [main extras]", fromOneLine[0].Components)
		}
		if !slices.Equal(fromOneLine[0].Architectures, []string{"amd64", "arm64"}) {
			t.Errorf("architectures = %v, want [amd64 arm64]", fromOneLine[0].Architectures)
		}
		for _, idx := range []int{1, 2, 3} {
			if len(fromOneLine[idx].Components) != 0 {
				t.Errorf("flat source[%d] has components %v", idx, fromOneLine[idx].Components)
			}
			if strings.Contains(fromOneLine[idx].Render("/tmp/local.gpg"), "Components:") {
				t.Errorf("flat source[%d] rendered Components line", idx)
			}
		}
	})

	t.Run("split-multiple-uris-and-suites", func(t *testing.T) {
		input := strings.Join([]string{
			"Types: deb",
			"URIs: https://a.test",
			" https://b.test",
			"Suites: noble noble-updates",
			"Components: main universe",
		}, "\n")
		got, err := parseSources(input, sys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []Source{
			{URI: "https://a.test", Suite: "noble", Components: []string{"main", "universe"}},
			{URI: "https://a.test", Suite: "noble-updates", Components: []string{"main", "universe"}},
			{URI: "https://b.test", Suite: "noble", Components: []string{"main", "universe"}},
			{URI: "https://b.test", Suite: "noble-updates", Components: []string{"main", "universe"}},
		}
		if len(got) != len(want) {
			t.Fatalf("got %d sources (%#v), want %d", len(got), got, len(want))
		}
		for i := range want {
			if got[i].URI != want[i].URI || got[i].Suite != want[i].Suite ||
				!slices.Equal(got[i].Components, want[i].Components) ||
				!slices.Equal(got[i].Architectures, want[i].Architectures) {
				t.Errorf("[%d] got %#v, want %#v", i, got[i], want[i])
			}
		}
	})

	t.Run("deduplicates-deb822-uris-and-suites", func(t *testing.T) {
		input := strings.Join([]string{
			"Types: deb",
			"URIs: https://a.test https://a.test https://b.test",
			"Suites: noble noble noble-updates noble",
			"Components: main main",
		}, "\n")
		got, err := parseSources(input, sys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []Source{
			{URI: "https://a.test", Suite: "noble", Components: []string{"main"}},
			{URI: "https://a.test", Suite: "noble-updates", Components: []string{"main"}},
			{URI: "https://b.test", Suite: "noble", Components: []string{"main"}},
			{URI: "https://b.test", Suite: "noble-updates", Components: []string{"main"}},
		}
		if len(got) != len(want) {
			t.Fatalf("got %d sources (%#v), want %d", len(got), got, len(want))
		}
		for i := range want {
			if got[i].URI != want[i].URI || got[i].Suite != want[i].Suite ||
				!slices.Equal(got[i].Components, want[i].Components) {
				t.Errorf("[%d] got %#v, want %#v", i, got[i], want[i])
			}
		}
	})

	t.Run("crlf-and-exact-arch-selection", func(t *testing.T) {
		input := "deb [arch=arm64] https://repo.test noble main\r\n" +
			"deb [arch=amd640] https://repo.test noble main\r\n" +
			"deb [arch=amd64,arm64] https://repo.test noble main\r\n"
		got, err := parseSources(input, sys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || !slices.Equal(got[0].Architectures, []string{"amd64", "arm64"}) {
			t.Fatalf("got %#v, want single amd64,arm64 source", got)
		}
	})

	t.Run("enabled-no-and-deb-src-only-skipped", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
		}{
			{
				name:  "deb-src-only",
				input: "deb-src https://repo.test noble main",
			},
			{
				name:  "deb822-deb-src-only",
				input: "Types: deb-src\nURIs: https://repo.test\nSuites: noble\nComponents: main\n",
			},
			{
				name:  "deb822-enabled-no",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nEnabled: no\n",
			},
			{
				name:  "arm64-only-on-amd64-oneline",
				input: "deb [arch=arm64] https://repo.test noble main",
			},
			{
				name:  "arm64-only-on-amd64-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nArchitectures: arm64\n",
			},
			{
				name:  "amd640-does-not-match-amd64",
				input: "deb [arch=amd640] https://repo.test noble main",
			},
			{
				name:  "comments-only",
				input: "# just a comment\n\n   # another\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := parseSources(tc.input, sys)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(got) != 0 {
					t.Fatalf("got %#v, want empty", got)
				}
			})
		}
	})

	t.Run("parse-rejections", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
		}{
			{
				name:  "injected-newline-header-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nInjected: yes\n",
			},
			{
				name:  "injected-bare-cr-deb822",
				input: "Types: deb\nURIs: https://repo.test\rTrusted: yes\nSuites: noble\nComponents: main\n",
			},
			{
				name:  "injected-bare-cr-oneline",
				input: "deb https://repo.test\r noble main",
			},
			{
				name:  "control-char-nul",
				input: "deb https://repo.test noble main\x00",
			},
			{
				name:  "control-char-esc",
				input: "deb https://repo.test noble main\x1b[31m",
			},
			{
				name:  "placeholder-your-ubuntu-version-here",
				input: "deb https://ppa.launchpadcontent.net/owner/repo/ubuntu YOUR_UBUNTU_VERSION_HERE main",
			},
			{
				name:  "placeholder-angle-brackets",
				input: "deb https://repo.test <codename> main",
			},
			{
				name:  "trusted-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nTrusted: yes\n",
			},
			{
				name:  "trusted-oneline",
				input: "deb [trusted=yes] https://repo.test noble main",
			},
			{
				name:  "allow-insecure-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nAllow-Insecure: yes\n",
			},
			{
				name:  "allow-insecure-oneline",
				input: "deb [allow-insecure=yes] https://repo.test noble main",
			},
			{
				name:  "allow-weak-oneline",
				input: "deb [allow-weak=yes] https://repo.test noble main",
			},
			{
				name:  "allow-downgrade-to-insecure-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nAllow-Downgrade-To-Insecure: yes\n",
			},
			{
				name:  "check-valid-until-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nCheck-Valid-Until: no\n",
			},
			{
				name:  "check-date-oneline",
				input: "deb [check-date=no] https://repo.test noble main",
			},
			{
				name:  "valid-until-min-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nValid-Until-Min: 0\n",
			},
			{
				name:  "valid-until-min-oneline",
				input: "deb [valid-until-min=0] https://repo.test noble main",
			},
			{
				name:  "valid-until-max-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nValid-Until-Max: 999999999\n",
			},
			{
				name:  "valid-until-max-oneline",
				input: "deb [valid-until-max=999999999] https://repo.test noble main",
			},
			{
				name:  "date-max-future-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nDate-Max-Future: 999999999\n",
			},
			{
				name:  "date-max-future-oneline",
				input: "deb [date-max-future=999999999] https://repo.test noble main",
			},
			{
				name:  "signed-by-placeholder-deb822",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nComponents: main\nSigned-By: YOUR_KEY_HERE\n",
			},
			{
				name:  "unknown-oneline-option",
				input: "deb [unknown-opt=yes] https://repo.test noble main",
			},
			{
				name:  "unresolved-dpkg-arch",
				input: "deb [arch=$(dpkg --print-architecture)] https://repo.test noble main",
			},
			{
				name:  "unresolved-os-release-deb822",
				input: "Types: deb\nURIs: https://download.docker.com/linux/ubuntu\nSuites: $(. /etc/os-release && echo \"${UBUNTU_CODENAME:-$VERSION_CODENAME}\")\nComponents: stable\n",
			},
			{
				name:  "unresolved-backtick",
				input: "deb https://repo.test `lsb_release -cs` main",
			},
			{
				name:  "non-http-ftp",
				input: "deb ftp://repo.test noble main",
			},
			{
				name:  "non-http-file",
				input: "deb file:///var/cache/apt noble main",
			},
			{
				name:  "missing-component-non-flat",
				input: "deb https://repo.test noble",
			},
			{
				name:  "component-on-flat-dot-slash",
				input: "deb https://repo.test/ ./ main",
			},
			{
				name:  "component-on-flat-apt-stable",
				input: "deb https://repo.test/ apt/stable/ main",
			},
			{
				name:  "suite-path-traversal",
				input: "deb https://repo.test apt/../stable/",
			},
			{
				name:  "uri-fragment",
				input: "deb https://repo.test/repo#frag noble main",
			},
			{
				name:  "uri-trailing-hash",
				input: "deb https://repo.test/repo# noble main",
			},
			{
				name:  "uri-userinfo",
				input: "deb https://user:pass@repo.test/repo noble main",
			},
			{
				name:  "unterminated-continuation",
				input: "deb https://repo.test \\",
			},
			{
				name:  "unterminated-options",
				input: "deb [arch=amd64 https://repo.test noble main",
			},
			{
				name:  "duplicate-deb822-field",
				input: "Types: deb\nURIs: https://repo.test\nSuites: noble\nSuites: jammy\nComponents: main\n",
			},
			{
				name:  "line-too-long",
				input: "deb https://repo.test noble " + strings.Repeat("a", maxSourceLineBytes+1),
			},
			{
				name:  "comma-in-suite",
				input: "deb https://repo.test noble,main main",
			},
			{
				name:  "comma-in-component",
				input: "deb https://repo.test noble main,contrib",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := parseSources(tc.input, sys)
				if err == nil {
					t.Fatalf("expected error for %q, got %#v", tc.name, got)
				}
			})
		}
	})

	t.Run("render-rejects-injected-newline-in-fields", func(t *testing.T) {
		cases := []struct {
			name    string
			src     Source
			keyPath string
		}{
			{
				name:    "uri-newline",
				src:     Source{URI: "https://repo.test\nTrusted: yes", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/key.asc",
			},
			{
				name:    "suite-newline",
				src:     Source{URI: "https://repo.test", Suite: "noble\nTrusted: yes", Components: []string{"main"}},
				keyPath: "/tmp/key.asc",
			},
			{
				name:    "component-newline",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main\nTrusted: yes"}},
				keyPath: "/tmp/key.asc",
			},
			{
				name:    "arch-newline",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}, Architectures: []string{"amd64\nTrusted: yes"}},
				keyPath: "/tmp/key.asc",
			},
			{
				name:    "keypath-newline",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/key.asc\nTrusted: yes",
			},
			{
				name:    "keypath-remote",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: "https://remote.test/key.asc",
			},
			{
				name:    "uri-userinfo",
				src:     Source{URI: "https://user@repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/key.asc",
			},
			{
				name:    "uri-trailing-hash",
				src:     Source{URI: "https://repo.test#", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/key.asc",
			},
			{
				name:    "keypath-space",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/my key.asc",
			},
			{
				name:    "keypath-tab",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/key\t.asc",
			},
			{
				name:    "keypath-leading-space",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: " /tmp/key.asc",
			},
			{
				name:    "keypath-trailing-space",
				src:     Source{URI: "https://repo.test", Suite: "noble", Components: []string{"main"}},
				keyPath: "/tmp/key.asc ",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if out := tc.src.Render(tc.keyPath); out != "" {
					t.Fatalf("Render returned %q, want empty string", out)
				}
			})
		}
	})
}
