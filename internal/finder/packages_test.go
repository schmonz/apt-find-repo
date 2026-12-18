package finder

import (
	"bytes"
	"os"
	"slices"
	"testing"
)

type PackagesTestCase struct {
	name         string
	packagesFile string
	wantPackages []string
}

var packagesTestCases = []PackagesTestCase{
	{
		name:         "simple-packages",
		packagesFile: "../../testdata/packages/simple.txt",
		wantPackages: []string{"package-a", "package-b", "package-c"},
	},
	{
		name:         "packages-with-source",
		packagesFile: "../../testdata/packages/with-source.txt",
		wantPackages: []string{"real-package", "another-package"},
	},
	{
		name:         "multiarch",
		packagesFile: "../../testdata/packages/multiarch.txt",
		wantPackages: []string{"amd64-pkg", "arm64-pkg", "all-arch-pkg"},
	},
	{
		name:         "empty",
		packagesFile: "../../testdata/packages/empty.txt",
		wantPackages: []string{},
	},
	{
		name:         "zoom-real",
		packagesFile: "../../testdata/packages/zoom-real.txt",
		wantPackages: []string{"zoom"}, // actual package name in their repo
	},
	{
		name:         "tailscale-real",
		packagesFile: "../../testdata/packages/tailscale-real.txt",
		wantPackages: []string{"tailscale", "tailscale-nginx-auth"},
	},
}

func TestParsePackages(t *testing.T) {
	for _, tc := range packagesTestCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(tc.packagesFile)
			if err != nil {
				t.Fatalf("Test file not found: %s: %v", tc.packagesFile, err)
			}

			got, err := parsePackages(bytes.NewReader(data), "")
			if err != nil {
				t.Fatalf("parsePackages failed: %v", err)
			}
			want := slices.Clone(tc.wantPackages)
			slices.Sort(got)
			slices.Sort(want)

			if !slices.Equal(got, want) {
				t.Errorf("Package list mismatch.\nGot:  %v (len=%d)\nWant: %v (len=%d)",
					got, len(got), want, len(want))
			}
		})
	}
}

func TestParseSourcesSingleLine(t *testing.T) {
	tests := []struct {
		name     string
		debLine  string
		wantURL  string
		wantDist string
		wantComp []string
	}{
		{
			name:     "simple",
			debLine:  "deb http://example.com/repo stable main",
			wantURL:  "http://example.com/repo",
			wantDist: "stable",
			wantComp: []string{"main"},
		},
		{
			name:     "with-options",
			debLine:  "deb [arch=amd64 signed-by=/path/to/key] https://repo.example.com any main",
			wantURL:  "https://repo.example.com",
			wantDist: "any",
			wantComp: []string{"main"},
		},
		{
			name:     "multiple-components",
			debLine:  "deb https://repo.example.com focal main restricted universe",
			wantURL:  "https://repo.example.com",
			wantDist: "focal",
			wantComp: []string{"main", "restricted", "universe"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sources, err := parseSources(tc.debLine, SystemInfo{})
			if err != nil {
				t.Fatalf("parseSources failed: %v", err)
			}
			if len(sources) != 1 {
				t.Fatalf("got %d sources, want 1: %+v", len(sources), sources)
			}

			got := sources[0]
			if got.URI != tc.wantURL {
				t.Errorf("URI: got %s, want %s", got.URI, tc.wantURL)
			}
			if got.Suite != tc.wantDist {
				t.Errorf("Suite: got %s, want %s", got.Suite, tc.wantDist)
			}
			if !slices.Equal(got.Components, tc.wantComp) {
				t.Errorf("Components: got %v, want %v", got.Components, tc.wantComp)
			}
		})
	}
}

func TestMatchPackages(t *testing.T) {
	packages := []string{"g++", "g++-13", "gxx", "libg++", "g++", "demo.1", "demox1", "demo.12", "foo[0]", "foo0", "tailscale", "tailscale-nginx-auth"}
	tests := []struct {
		pattern string
		want    []string
	}{
		{pattern: "g++", want: []string{"g++"}},
		{pattern: "g++*", want: []string{"g++", "g++-13"}},
		{pattern: "demo.?", want: []string{"demo.1"}},
		{pattern: "foo[0]", want: []string{"foo[0]"}},
		{pattern: "tailscale*", want: []string{"tailscale", "tailscale-nginx-auth"}},
		{pattern: "missing*", want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.pattern, func(t *testing.T) {
			got := matchPackages(tc.pattern, packages)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("matchPackages(%q) = %v, want %v", tc.pattern, got, tc.want)
			}
		})
	}
}
