package finder

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestGitHubProvider(t *testing.T) {
	const secret = "ghp_secret_token_12345"

	t.Run("ranks-apt-ppa-repos-and-uses-token-header", func(t *testing.T) {
		var gotAuth, gotAccept, gotQ string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotAccept = r.Header.Get("Accept")
			gotQ = r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"items": [
					{"html_url": "https://github.com/user/awesome-zoom", "name": "awesome-zoom", "description": "Curated links", "stargazers_count": 500},
					{"html_url": "https://github.com/mwt/zoom-apt-repo", "name": "zoom-apt-repo", "description": "Unofficial APT repository for Zoom on Debian/Ubuntu", "stargazers_count": 120},
					{"html_url": "https://github.com/other/zoom-deb-ppa", "name": "zoom-deb-ppa", "description": "Debian package repo", "stargazers_count": 20}
				]
			}`))
		}))
		defer srv.Close()

		p := newGitHubProvider(secret, srv.URL, srv.Client())
		if p.Name() != "github" {
			t.Fatalf("Name = %q", p.Name())
		}
		urls, err := p.Search(context.Background(), "zoom*")
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		if gotAuth != "Bearer "+secret || gotAccept != "application/vnd.github+json" {
			t.Fatalf("headers auth=%q accept=%q", gotAuth, gotAccept)
		}
		if !strings.Contains(gotQ, "zoom") || strings.Contains(gotQ, "*") || strings.Contains(gotQ, secret) {
			t.Fatalf("unexpected query %q", gotQ)
		}
		if len(urls) < 2 || urls[0] != "https://github.com/mwt/zoom-apt-repo" {
			t.Fatalf("expected zoom-apt-repo ranked first, got %v", urls)
		}
	})

	t.Run("rate-limited-and-secret-never-leaked", func(t *testing.T) {
		for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "rate limit exceeded "+secret, status)
			}))
			p := newGitHubProvider(secret, srv.URL, srv.Client())
			_, err := p.Search(context.Background(), "zoom")
			srv.Close()
			if err == nil {
				t.Fatalf("status %d: expected error", status)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("status %d: token leaked in error: %v", status, err)
			}
			if !errors.Is(err, errSearchRateLimited) {
				t.Fatalf("status %d: expected errSearchRateLimited, got %v", status, err)
			}
		}
	})
}

func TestLaunchpadProvider(t *testing.T) {
	t.Run("extracts-ppas-skips-prerelease-and-caps-at-8", func(t *testing.T) {
		var gotURL string
		fetch := func(_ context.Context, rawURL string) ([]byte, error) {
			gotURL = rawURL
			return []byte(`<html><body>
				<a href="/~dev/+archive/ubuntu/noson-testing">testing</a>
				<a href="/~dev/+archive/ubuntu/noson-beta">beta</a>
				<a href="/~dev/+archive/ubuntu/noson-nightly">nightly</a>
				<a href="/~other/+archive/ubuntu/misc">misc</a>
				<a href="/~jlbarriere68/+archive/ubuntu/noson-app">noson-app</a>
				<a href="/~jlbarriere68/+archive/ubuntu/noson-app">dup</a>
				<a href="/~u1/+archive/ubuntu/p1">p1</a>
				<a href="/~u2/+archive/ubuntu/p2">p2</a>
				<a href="/~u3/+archive/ubuntu/p3">p3</a>
				<a href="/~u4/+archive/ubuntu/p4">p4</a>
				<a href="/~u5/+archive/ubuntu/p5">p5</a>
				<a href="/~u6/+archive/ubuntu/p6">p6</a>
				<a href="/~u7/+archive/ubuntu/p7">p7</a>
				<a href="/~u8/+archive/ubuntu/p8">p8</a>
			</body></html>`), nil
		}

		p := NewLaunchpadProvider(fetch)
		if p.Name() != "launchpad" {
			t.Fatalf("Name = %q", p.Name())
		}
		got, err := p.Search(context.Background(), "noson*")
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		if !strings.Contains(gotURL, "name_filter=noson") {
			t.Fatalf("unexpected launchpad search URL: %q", gotURL)
		}
		if len(got) != maxLinkedDocsPerPage {
			t.Fatalf("expected %d PPAs (cap), got %d: %v", maxLinkedDocsPerPage, len(got), got)
		}
		if got[0] != "ppa:jlbarriere68/noson-app" {
			t.Fatalf("expected term-matching noson-app ranked first, got %v", got)
		}
		for _, ref := range got {
			if strings.Contains(ref, "testing") || strings.Contains(ref, "beta") || strings.Contains(ref, "nightly") {
				t.Fatalf("prerelease PPA leaked into results: %v", got)
			}
		}
	})

	t.Run("allows-prerelease-when-term-requests-it", func(t *testing.T) {
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			return []byte(`<html><body><a href="/~dev/+archive/ubuntu/app-beta">beta</a></body></html>`), nil
		}
		p := NewLaunchpadProvider(fetch)
		got, err := p.Search(context.Background(), "app-beta")
		if err != nil || !slices.Equal(got, []string{"ppa:dev/app-beta"}) {
			t.Fatalf("got=%v err=%v", got, err)
		}
	})
}
