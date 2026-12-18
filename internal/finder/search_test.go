package finder

import (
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
}
