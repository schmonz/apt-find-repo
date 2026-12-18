package finder

import (
	"slices"
	"testing"
)

func TestPairCandidates(t *testing.T) {
	page := "https://example.com/docs"
	tests := []struct {
		name      string
		group     Evidence
		wantPairs []string
		wantErr   bool
	}{
		{
			name: "single-match",
			group: Evidence{
				Keys:    []string{"https://example.com/key.gpg"},
				Sources: []Source{{URI: "https://example.com/repo", Suite: "stable", Components: []string{"main"}}},
			},
			wantPairs: []string{"https://example.com/key.gpg|https://example.com/repo|stable"},
		},
		{
			name: "same-domain-match",
			group: Evidence{
				Keys:    []string{"https://mirror.mwt.me/zoom/gpgkey"},
				Sources: []Source{{URI: "https://mirror.mwt.me/zoom/deb", Suite: "any", Components: []string{"main"}}},
			},
			wantPairs: []string{"https://mirror.mwt.me/zoom/gpgkey|https://mirror.mwt.me/zoom/deb|any"},
		},
		{
			name: "multiple-matches-by-domain",
			group: Evidence{
				Keys: []string{
					"https://repo-a.com/key.gpg",
					"https://repo-b.com/key.gpg",
				},
				Sources: []Source{
					{URI: "https://repo-a.com/deb", Suite: "stable", Components: []string{"main"}},
					{URI: "https://repo-b.com/deb", Suite: "stable", Components: []string{"main"}},
				},
			},
			wantPairs: []string{
				"https://repo-a.com/key.gpg|https://repo-a.com/deb|stable",
				"https://repo-b.com/key.gpg|https://repo-b.com/deb|stable",
			},
		},
		{
			name: "ambiguous-multiple-keys-one-source",
			group: Evidence{
				Keys: []string{"https://a.com/key1.gpg", "https://a.com/key2.gpg"},
				Sources: []Source{
					{URI: "https://a.com/repo", Suite: "stable", Components: []string{"main"}},
				},
			},
			wantErr: true,
		},
		{
			name: "one-key-multiple-sources-same-domain",
			group: Evidence{
				Keys: []string{"https://mirror.mwt.me/zoom/gpgkey"},
				Sources: []Source{
					{URI: "https://mirror.mwt.me/zoom/deb", Suite: "any", Components: []string{"main"}, Architectures: []string{"amd64"}},
					{URI: "https://mirror.mwt.me/rstudio/deb/jammy", Suite: "jammy", Components: []string{"main"}, Architectures: []string{"amd64"}},
				},
			},
			wantPairs: []string{
				"https://mirror.mwt.me/zoom/gpgkey|https://mirror.mwt.me/zoom/deb|any",
				"https://mirror.mwt.me/zoom/gpgkey|https://mirror.mwt.me/rstudio/deb/jammy|jammy",
			},
		},
		{
			name: "multiple-keys-and-sources-suite-match",
			group: Evidence{
				Keys: []string{
					"https://pkgs.tailscale.com/stable/ubuntu/jammy.noarmor.gpg",
					"https://pkgs.tailscale.com/stable/ubuntu/focal.noarmor.gpg",
				},
				Sources: []Source{
					{URI: "https://pkgs.tailscale.com/stable/ubuntu", Suite: "jammy", Components: []string{"main"}},
					{URI: "https://pkgs.tailscale.com/stable/ubuntu", Suite: "focal", Components: []string{"main"}},
				},
			},
			wantPairs: []string{
				"https://pkgs.tailscale.com/stable/ubuntu/jammy.noarmor.gpg|https://pkgs.tailscale.com/stable/ubuntu|jammy",
				"https://pkgs.tailscale.com/stable/ubuntu/focal.noarmor.gpg|https://pkgs.tailscale.com/stable/ubuntu|focal",
			},
		},
		{
			name:    "no-matches",
			group:   Evidence{},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cands, err := pair(page, tc.group)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Expected error, got %+v", cands)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			var got []string
			for _, c := range cands {
				got = append(got, c.KeyURL+"|"+c.Source.URI+"|"+c.Source.Suite)
			}
			if !slices.Equal(got, tc.wantPairs) {
				t.Fatalf("pairs = %v, want %v", got, tc.wantPairs)
			}
		})
	}
}
