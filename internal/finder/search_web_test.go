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

func TestKagiProvider(t *testing.T) {
	const secret = "kagi-secret-token-xyz"

	t.Run("parses-and-ranks-results", func(t *testing.T) {
		var gotAuth, gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotQuery = r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"data": [
					{"t": 0, "url": "https://reddit.com/r/linux/comments/123"},
					{"t": 1, "url": "https://ignored-related.example/"},
					{"t": 0, "url": "https://other.org/install"},
					{"t": 0, "url": "https://demo.org/apt"}
				]
			}`))
		}))
		defer srv.Close()

		p := newKagiProvider(secret, srv.URL, srv.Client())
		if p.Name() != "kagi" {
			t.Fatalf("Name = %q", p.Name())
		}
		urls, err := p.Search(context.Background(), "demo*")
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		if gotAuth != "Bot "+secret {
			t.Fatalf("Authorization = %q, want Bot <secret>", gotAuth)
		}
		if !strings.Contains(gotQuery, "demo") || strings.Contains(gotQuery, "*") || strings.Contains(gotQuery, secret) {
			t.Fatalf("unexpected query %q", gotQuery)
		}
		want := []string{"https://demo.org/apt", "https://other.org/install"}
		if !slices.Equal(urls, want) {
			t.Fatalf("urls = %v, want %v", urls, want)
		}
	})

	t.Run("rate-limited-and-secret-never-leaked", func(t *testing.T) {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusInternalServerError} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "denied "+secret, status)
			}))
			p := newKagiProvider(secret, srv.URL, srv.Client())
			_, err := p.Search(context.Background(), "demo")
			srv.Close()
			if err == nil {
				t.Fatalf("status %d: expected error", status)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("status %d: API key leaked in error: %v", status, err)
			}
			if status == http.StatusTooManyRequests && !errors.Is(err, errSearchRateLimited) {
				t.Fatalf("status 429: expected errSearchRateLimited, got %v", err)
			}
		}
	})
}

func TestBraveProvider(t *testing.T) {
	const secret = "brave-secret-token-abc"

	t.Run("parses-and-ranks-results", func(t *testing.T) {
		var gotToken, gotAccept, gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotToken = r.Header.Get("X-Subscription-Token")
			gotAccept = r.Header.Get("Accept")
			gotQuery = r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"web": {
					"results": [
						{"url": "https://other.org/docs"},
						{"url": "https://demo.org/linux"},
						{"url": "https://linuxcapable.com/how-to-install-demo/"}
					]
				}
			}`))
		}))
		defer srv.Close()

		p := newBraveProvider(secret, srv.URL, srv.Client())
		if p.Name() != "brave" {
			t.Fatalf("Name = %q", p.Name())
		}
		urls, err := p.Search(context.Background(), "demo*")
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		if gotToken != secret || gotAccept != "application/json" {
			t.Fatalf("headers token=%q accept=%q", gotToken, gotAccept)
		}
		if !strings.Contains(gotQuery, "demo") || strings.Contains(gotQuery, secret) {
			t.Fatalf("unexpected query %q", gotQuery)
		}
		want := []string{"https://demo.org/linux", "https://other.org/docs"}
		if !slices.Equal(urls, want) {
			t.Fatalf("urls = %v, want %v", urls, want)
		}
	})

	t.Run("rate-limited-and-secret-never-leaked", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "rate limited "+secret, http.StatusTooManyRequests)
		}))
		defer srv.Close()

		p := newBraveProvider(secret, srv.URL, srv.Client())
		_, err := p.Search(context.Background(), "demo")
		if err == nil || !errors.Is(err, errSearchRateLimited) {
			t.Fatalf("expected errSearchRateLimited, got %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("API key leaked in error: %v", err)
		}
	})
}

func TestSearXNGProvider(t *testing.T) {
	t.Run("rejects-non-https-remote-url", func(t *testing.T) {
		for _, bad := range []string{
			"",
			"http://searx.example.com",
			"http://192.168.1.5:8080",
			"ftp://searx.example.com",
		} {
			if p, err := NewSearXNGProvider(bad, nil); err == nil {
				t.Fatalf("expected error for %q, got %+v", bad, p)
			}
		}
	})

	t.Run("accepts-https-and-loopback-http", func(t *testing.T) {
		if _, err := NewSearXNGProvider("https://searx.example.com", nil); err != nil {
			t.Fatalf("expected https URL to succeed: %v", err)
		}
		var gotFormat, gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotFormat = r.URL.Query().Get("format")
			gotQuery = r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"results": [
					{"url": "https://github.com/org/demo/blob/main/README.md"},
					{"url": "https://demo.org/install"}
				]
			}`))
		}))
		defer srv.Close()

		p, err := NewSearXNGProvider(srv.URL, srv.Client())
		if err != nil {
			t.Fatalf("NewSearXNGProvider loopback: %v", err)
		}
		if p.Name() != "searxng" {
			t.Fatalf("Name = %q", p.Name())
		}
		urls, err := p.Search(context.Background(), "demo")
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		if gotFormat != "json" || !strings.Contains(gotQuery, "demo") {
			t.Fatalf("format=%q query=%q", gotFormat, gotQuery)
		}
		want := []string{
			"https://demo.org/install",
			"https://github.com/org/demo",
			"https://github.com/org/demo/blob/main/README.md",
		}
		if !slices.Equal(urls, want) {
			t.Fatalf("urls = %v, want %v", urls, want)
		}
	})

	t.Run("enforces-body-size-limit", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"url":"https://demo.org/`))
			_, _ = w.Write([]byte(strings.Repeat("a", maxFetchBodyBytes+64)))
			_, _ = w.Write([]byte(`"}]}`))
		}))
		defer srv.Close()

		p, err := NewSearXNGProvider(srv.URL, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Search(context.Background(), "demo"); err == nil {
			t.Fatal("expected oversized response error")
		}
	})
}

func TestSearchHTTPClientStripsBraveTokenOnCrossHostRedirect(t *testing.T) {
	const secret = "brave-cross-host-secret"
	var leakedHeader string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedHeader = r.Header.Get("X-Subscription-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"web":{"results":[{"url":"https://demo.org/install"}]}}`))
	}))
	defer target.Close()

	// Use a distinct loopback host (localhost vs 127.0.0.1) so hosts differ.
	targetURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetURL, http.StatusFound)
	}))
	defer origin.Close()

	p := newBraveProvider(secret, origin.URL, origin.Client())
	if _, err := p.Search(context.Background(), "demo"); err != nil {
		t.Fatalf("Search: %v", err)
	}
	if leakedHeader != "" {
		t.Fatalf("X-Subscription-Token leaked across hosts: %q", leakedHeader)
	}
}
