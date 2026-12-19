package finder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRankURLs(t *testing.T) {
	t.Run("filters-dedups-and-ranks", func(t *testing.T) {
		data := []byte(`[
			{"url": "https://other.org/reddit.com"},
			{"url": "https://old.reddit.com/r/linux"},
			{"url": "not a url"},
			{"url": "ftp://demo.org/install"},
			{"url": "://missing-scheme"},
			{"url": "https://www.digitalocean.com/community/tutorials/demo"},
			{"url": "https://demo.org/install#section"},
			{"url": "https://demo.org/install#other"}
		]`)
		urls, err := rankURLs("demo*", data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(urls, []string{"https://demo.org/install", "https://other.org/reddit.com"}) {
			t.Fatal(urls)
		}
	})

	t.Run("boundary-checks", func(t *testing.T) {
		data := []byte(`[
			{"url": "https://notreddit.com/install"},
			{"url": "https://reddit.com./r/linux"},
			{"url": "https://www.digitalocean.com/community/tutorials-extra/demo"},
			{"url": "https://example.org/digitalocean.com/community/tutorials/demo"},
			{"url": "https://example.org/guide.pdf"},
			{"url": "https://example.org/guide.pdf.html"}
		]`)
		urls, err := rankURLs("demo", data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"https://notreddit.com/install",
			"https://www.digitalocean.com/community/tutorials-extra/demo",
			"https://example.org/digitalocean.com/community/tutorials/demo",
			"https://example.org/guide.pdf.html",
		}
		if !slices.Equal(urls, want) {
			t.Fatalf("got %v, want %v", urls, want)
		}
	})

	t.Run("prefers-hostname-label-preserving-order-and-caps-at-ten", func(t *testing.T) {
		var entries []string
		for i := 1; i <= 11; i++ {
			entries = append(entries, fmt.Sprintf(`{"url": "https://site%d.example.org/demo"}`, i))
		}
		entries = append(entries,
			`{"url": "https://mydemo.org/install"}`,
			`{"url": "https://pkgs.demo.org/apt"}`,
			`{"url": "https://demo.net/install"}`,
		)
		data := []byte("[" + strings.Join(entries, ",") + "]")

		urls, err := rankURLs("demo", data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(urls) != 10 {
			t.Fatalf("got %d URLs, want 10: %v", len(urls), urls)
		}
		if urls[0] != "https://pkgs.demo.org/apt" || urls[1] != "https://demo.net/install" {
			t.Fatalf("preferred URLs not first in order: %v", urls)
		}
		if urls[2] != "https://site1.example.org/demo" || urls[9] != "https://site8.example.org/demo" {
			t.Fatalf("tie order not preserved: %v", urls)
		}
	})

	t.Run("malformed-json", func(t *testing.T) {
		for _, bad := range [][]byte{
			[]byte(`{not json`),
			[]byte(`null`),
			[]byte(``),
			[]byte(`{}`),
		} {
			if _, err := rankURLs("demo", bad); err == nil {
				t.Errorf("expected error for malformed JSON %q", bad)
			}
		}
	})

	t.Run("empty-results", func(t *testing.T) {
		urls, err := rankURLs("demo", []byte(`[]`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(urls) != 0 {
			t.Fatalf("got %v, want empty", urls)
		}
	})

	t.Run("github-blob-and-tree-expand-repo-root-dedup-and-cap", func(t *testing.T) {
		data := []byte(`[
			{"url": "https://github.com/org/app/blob/main/README.md"},
			{"url": "https://github.com/org/app/tree/main/docs"},
			{"url": "https://github.com/org/app"},
			{"url": "https://github.com/already/root"},
			{"url": "https://github.com/already/root/tree/main/debian"},
			{"url": "https://github.com/short/repo/blob"},
			{"url": "https://github.com/other/repo/issues/1"},
			{"url": "https://gitlab.com/org/app/blob/main/README.md"}
		]`)
		urls, err := rankURLs("app", data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"https://github.com/org/app",
			"https://github.com/org/app/blob/main/README.md",
			"https://github.com/org/app/tree/main/docs",
			"https://github.com/already/root",
			"https://github.com/already/root/tree/main/debian",
			"https://github.com/short/repo/blob",
			"https://github.com/other/repo/issues/1",
			"https://gitlab.com/org/app/blob/main/README.md",
		}
		if !slices.Equal(urls, want) {
			t.Fatalf("got %v, want %v", urls, want)
		}

		// Expansion at the 10-page boundary still honors maxSearchResults.
		var entries []string
		for i := 1; i <= 9; i++ {
			entries = append(entries, fmt.Sprintf(`{"url": "https://site%d.example.org/app"}`, i))
		}
		entries = append(entries, `{"url": "https://github.com/last/repo/blob/main/README.md"}`)
		capped, err := rankURLs("app", []byte("["+strings.Join(entries, ",")+"]"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(capped) != 10 {
			t.Fatalf("got %d URLs, want 10: %v", len(capped), capped)
		}
		if capped[9] != "https://github.com/last/repo" {
			t.Fatalf("expected repo root at index 9, got %v", capped)
		}
	})
}

func TestSearch(t *testing.T) {
	writeFakeDDGR := func(t *testing.T, script string) string {
		t.Helper()
		dir := t.TempDir()
		bin := filepath.Join(dir, "ddgr")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("empty-and-wildcard-terms-rejected", func(t *testing.T) {
		for _, term := range []string{"", "   ", "*", "**??*"} {
			if _, err := Search(context.Background(), term); err == nil {
				t.Errorf("expected error for term %q", term)
			}
		}
	})

	t.Run("missing-ddgr", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, err := Search(context.Background(), "demo")
		if err == nil {
			t.Fatal("expected error for missing ddgr")
		}
		if !errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("expected exec.ErrNotFound, got %v", err)
		}
	})

	t.Run("failed-search", func(t *testing.T) {
		dir := writeFakeDDGR(t, `echo "boom" >&2; exit 2`)
		t.Setenv("PATH", dir)
		_, err := Search(context.Background(), "demo")
		if err == nil {
			t.Fatal("expected error for failed ddgr")
		}
		if errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("unexpected ErrNotFound: %v", err)
		}
		if !strings.Contains(err.Error(), "search failed") {
			t.Fatalf("expected search failed error, got %v", err)
		}
	})

	t.Run("invalid-json", func(t *testing.T) {
		dir := writeFakeDDGR(t, `printf '{not json'`)
		t.Setenv("PATH", dir)
		_, err := Search(context.Background(), "demo")
		if err == nil || !strings.Contains(err.Error(), "invalid search JSON") {
			t.Fatalf("expected invalid search JSON error, got %v", err)
		}
	})

	t.Run("no-candidates", func(t *testing.T) {
		dir := writeFakeDDGR(t, `printf '[{"url":"https://old.reddit.com/r/linux"}]'`)
		t.Setenv("PATH", dir)
		_, err := Search(context.Background(), "demo")
		if err == nil || !strings.Contains(err.Error(), "no candidate") {
			t.Fatalf("expected no candidates error, got %v", err)
		}
	})

	t.Run("exit-zero-stderr-rate-limited", func(t *testing.T) {
		dir := writeFakeDDGR(t, `echo "[ERROR] HTTP Error 202: Accepted" >&2; printf '[]'`)
		t.Setenv("PATH", dir)
		_, err := Search(context.Background(), "demo")
		if err == nil {
			t.Fatal("expected error for rate-limited ddgr exiting 0")
		}
		if strings.Contains(err.Error(), "no candidate URLs found") {
			t.Fatalf("error masked rate-limit as no candidate URLs found: %v", err)
		}
		if !strings.Contains(err.Error(), "HTTP Error 202") {
			t.Fatalf("expected HTTP Error 202 detail, got %v", err)
		}
		if !errors.Is(err, errSearchRateLimited) {
			t.Fatalf("expected errSearchRateLimited sentinel, got %v", err)
		}
	})

	t.Run("exit-zero-stderr-other-error", func(t *testing.T) {
		dir := writeFakeDDGR(t, `echo "[ERROR] TLS handshake failed" >&2; printf '[]'`)
		t.Setenv("PATH", dir)
		_, err := Search(context.Background(), "demo")
		if err == nil {
			t.Fatal("expected error for stderr error on exit 0")
		}
		if strings.Contains(err.Error(), "no candidate URLs found") {
			t.Fatalf("error masked stderr as no candidate URLs found: %v", err)
		}
		if !strings.Contains(err.Error(), "TLS handshake failed") {
			t.Fatalf("expected stderr detail, got %v", err)
		}
		if errors.Is(err, errSearchRateLimited) {
			t.Fatalf("unexpected errSearchRateLimited sentinel: %v", err)
		}
	})

	t.Run("exit-nonzero-rate-limited", func(t *testing.T) {
		dir := writeFakeDDGR(t, `echo "[ERROR] HTTP Error 429: Too Many Requests" >&2; exit 1`)
		t.Setenv("PATH", dir)
		_, err := Search(context.Background(), "demo")
		if err == nil {
			t.Fatal("expected error for rate-limited ddgr exiting non-zero")
		}
		if !strings.Contains(err.Error(), "HTTP Error 429") {
			t.Fatalf("expected HTTP Error 429 detail, got %v", err)
		}
		if !errors.Is(err, errSearchRateLimited) {
			t.Fatalf("expected errSearchRateLimited sentinel, got %v", err)
		}
	})

	t.Run("canceled-context", func(t *testing.T) {
		sleepBin, err := exec.LookPath("sleep")
		if err != nil {
			t.Fatalf("sleep not found: %v", err)
		}
		ready := filepath.Join(t.TempDir(), "ready")
		dir := writeFakeDDGR(t, fmt.Sprintf(": > %q\nexec %q 5", ready, sleepBin))
		t.Setenv("PATH", dir)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			defer close(done)
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(ready); err == nil {
					cancel()
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
			cancel()
		}()

		start := time.Now()
		_, err = Search(ctx, "demo")
		<-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("expected mid-flight cancellation before sleep finished, elapsed=%v", elapsed)
		}
	})

	t.Run("success-uses-25-results-and-strips-wildcards", func(t *testing.T) {
		dir := writeFakeDDGR(t, `
if [ "$1" != "--json" ] || [ "$2" != "--num" ] || [ "$3" != "25" ] || [ "$4" != "--np" ] || [ "$5" != "--" ]; then
  echo "unexpected args: $*" >&2
  exit 3
fi
case "$6" in
  *"*"*|*"?"*)
    echo "wildcard leaked: $6" >&2
    exit 4
    ;;
esac
printf '[{"url":"https://other.org/reddit.com"},{"url":"https://demo.org/install#top"}]'
`)
		t.Setenv("PATH", dir)
		urls, err := Search(context.Background(), "demo*?")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(urls, []string{"https://demo.org/install", "https://other.org/reddit.com"}) {
			t.Fatal(urls)
		}
	})

	t.Run("search-ppa-uses-ppa-query-and-shared-flags", func(t *testing.T) {
		dir := writeFakeDDGR(t, `
if [ "$1" != "--json" ] || [ "$2" != "--num" ] || [ "$3" != "25" ] || [ "$4" != "--np" ] || [ "$5" != "--" ]; then
  echo "unexpected args: $*" >&2
  exit 3
fi
if [ "$6" != "demo ppa" ]; then
  echo "unexpected query: $6" >&2
  exit 4
fi
printf '[{"url":"https://old.reddit.com/r/linux"},{"url":"https://launchpad.net/~demo/+archive/ubuntu/ppa#top"}]'
`)
		t.Setenv("PATH", dir)
		urls, err := SearchPPA(context.Background(), "demo*?")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(urls, []string{"https://launchpad.net/~demo/+archive/ubuntu/ppa"}) {
			t.Fatalf("got %v", urls)
		}
	})
}

type stubSearchProvider struct {
	name   string
	calls  int
	result []string
	err    error
}

func (s *stubSearchProvider) Name() string { return s.name }

func (s *stubSearchProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	s.calls++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.result, s.err
}

func TestMultiSearch(t *testing.T) {
	t.Run("fails-over-on-rate-limit-and-missing-binary", func(t *testing.T) {
		p1 := &stubSearchProvider{name: "brave", err: fmt.Errorf("brave (%w): HTTP 429", errSearchRateLimited)}
		p2 := &stubSearchProvider{name: "ddgr", err: fmt.Errorf("ddgr not found: %w", exec.ErrNotFound)}
		p3 := &stubSearchProvider{name: "github", result: []string{"https://github.com/org/demo", "https://github.com/org/demo"}}

		var log bytes.Buffer
		fn := NewMultiSearch([]SearchProvider{p1, p2, p3}, true, &log)
		urls, err := fn(context.Background(), "demo*")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(urls, []string{"https://github.com/org/demo"}) {
			t.Fatalf("urls = %v", urls)
		}
		if p1.calls != 1 || p2.calls != 1 || p3.calls != 1 {
			t.Fatalf("calls = %d,%d,%d", p1.calls, p2.calls, p3.calls)
		}
		if !strings.Contains(log.String(), "brave") || !strings.Contains(log.String(), "ddgr") {
			t.Fatalf("expected provider failures logged, got:\n%s", log.String())
		}
	})

	t.Run("stop-on-first-hit-vs-merge", func(t *testing.T) {
		p1 := &stubSearchProvider{name: "p1", result: []string{"https://a.example/one", "https://shared.example/x"}}
		p2 := &stubSearchProvider{name: "p2", result: []string{"https://shared.example/x", "https://b.example/two"}}

		chain := NewMultiSearch([]SearchProvider{p1, p2}, true, nil)
		gotChain, err := chain(context.Background(), "demo")
		if err != nil || !slices.Equal(gotChain, []string{"https://a.example/one", "https://shared.example/x"}) || p2.calls != 0 {
			t.Fatalf("chain got=%v err=%v p2.calls=%d", gotChain, err, p2.calls)
		}

		p1.calls, p2.calls = 0, 0
		merged := NewMultiSearch([]SearchProvider{p1, p2}, false, nil)
		gotMerged, err := merged(context.Background(), "demo")
		if err != nil || !slices.Equal(gotMerged, []string{"https://a.example/one", "https://shared.example/x", "https://b.example/two"}) {
			t.Fatalf("merged got=%v err=%v", gotMerged, err)
		}
	})

	t.Run("stops-immediately-on-canceled-context", func(t *testing.T) {
		p1 := &stubSearchProvider{name: "p1", err: context.Canceled}
		p2 := &stubSearchProvider{name: "p2", result: []string{"https://never.example"}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		fn := NewMultiSearch([]SearchProvider{p1, p2}, false, nil)
		_, err := fn(ctx, "demo")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if p2.calls != 0 {
			t.Fatalf("expected p2 not called after cancellation, got %d", p2.calls)
		}
	})

	t.Run("returns-error-when-all-providers-fail", func(t *testing.T) {
		p1 := &stubSearchProvider{name: "p1", err: errors.New("boom1")}
		p2 := &stubSearchProvider{name: "p2", err: errors.New("boom2")}
		fn := NewMultiSearch([]SearchProvider{p1, p2}, true, nil)
		_, err := fn(context.Background(), "demo")
		if err == nil || !strings.Contains(err.Error(), "boom2") {
			t.Fatalf("expected combined/last error, got %v", err)
		}
	})
}

func TestConfiguredSearch(t *testing.T) {
	t.Run("rejects-unknown-mode", func(t *testing.T) {
		if _, _, err := NewConfiguredSearch("frogfind", nil, nil); err == nil {
			t.Fatal("expected error for unknown mode frogfind")
		}
	})

	t.Run("rejects-unconfigured-explicit-api-mode", func(t *testing.T) {
		t.Setenv("KAGI_API_KEY", "")
		t.Setenv("BRAVE_API_KEY", "")
		t.Setenv("APT_FIND_REPO_SEARXNG_URL", "")
		for _, mode := range []string{"kagi", "brave", "searxng"} {
			if _, _, err := NewConfiguredSearch(mode, nil, nil); err == nil {
				t.Fatalf("expected error for unconfigured %q", mode)
			}
		}
	})

	t.Run("rejects-non-https-searxng-env", func(t *testing.T) {
		t.Setenv("APT_FIND_REPO_SEARXNG_URL", "http://searx.example.com")
		if _, _, err := NewConfiguredSearch("searxng", nil, nil); err == nil {
			t.Fatal("expected error for non-https remote SearXNG URL")
		}
	})

	t.Run("auto-accepts-empty-env", func(t *testing.T) {
		t.Setenv("KAGI_API_KEY", "")
		t.Setenv("BRAVE_API_KEY", "")
		t.Setenv("APT_FIND_REPO_SEARXNG_URL", "")
		primary, fallback, err := NewConfiguredSearch("auto", nil, nil)
		if err != nil || primary == nil || fallback == nil {
			t.Fatalf("auto got primary=%v fallback=%v err=%v", primary != nil, fallback != nil, err)
		}
	})
}
