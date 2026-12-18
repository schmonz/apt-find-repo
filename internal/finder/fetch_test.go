package finder

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type trackingReadCloser struct {
	io.Reader
	closed bool
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestFetchLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello"))
		case "/exact":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxFetchBodyBytes))
		case "/oversized":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxFetchBodyBytes+1))
		case "/notfound":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("missing"))
		case "/slow":
			select {
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		case "/bad-redirect":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		case "/good-redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	t.Run("ok", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		body, err := fetch(context.Background(), srv.URL+"/ok")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(body) != "hello" {
			t.Fatalf("got %q, want %q", body, "hello")
		}
	})

	t.Run("exact-8mib-allowed", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		body, err := fetch(context.Background(), srv.URL+"/exact")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(body) != maxFetchBodyBytes {
			t.Fatalf("got %d bytes, want %d", len(body), maxFetchBodyBytes)
		}
	})

	t.Run("oversized-rejected", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		if _, err := fetch(context.Background(), srv.URL+"/oversized"); err == nil {
			t.Fatal("expected error for oversized body")
		}
	})

	t.Run("non-200-rejected", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		if _, err := fetch(context.Background(), srv.URL+"/notfound"); err == nil {
			t.Fatal("expected error for 404 response")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		client := *srv.Client()
		client.Timeout = 50 * time.Millisecond
		fetch := NewFetch(&client)
		if _, err := fetch(context.Background(), srv.URL+"/slow"); err == nil {
			t.Fatal("expected timeout error")
		}
	})

	t.Run("canceled", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := fetch(ctx, srv.URL+"/slow")
		if err == nil {
			t.Fatal("expected cancellation error")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("non-http-scheme-rejected", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		for _, bad := range []string{"file:///etc/passwd", "ftp://example.com/a", "javascript:alert(1)", "http:nohost", ""} {
			if _, err := fetch(context.Background(), bad); err == nil {
				t.Errorf("expected error for URL %q", bad)
			}
		}
	})

	t.Run("redirect-to-non-http-rejected", func(t *testing.T) {
		fetch := NewFetch(srv.Client())
		if _, err := fetch(context.Background(), srv.URL+"/bad-redirect"); err == nil {
			t.Fatal("expected error for redirect to file://")
		}
	})

	t.Run("deadline-capped-and-body-closed", func(t *testing.T) {
		rc := &trackingReadCloser{Reader: strings.NewReader("ok")}
		var hasDeadline bool
		var remaining time.Duration
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var dl time.Time
				dl, hasDeadline = req.Context().Deadline()
				if hasDeadline {
					remaining = time.Until(dl)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       rc,
					Header:     make(http.Header),
				}, nil
			}),
		}
		fetch := NewFetch(client)
		if _, err := fetch(context.Background(), "https://example.com/test"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hasDeadline {
			t.Fatal("expected request context deadline")
		}
		if remaining <= 0 || remaining > 15*time.Second {
			t.Fatalf("unexpected remaining deadline %v", remaining)
		}
		if !rc.closed {
			t.Fatal("expected response body to be closed")
		}
	})

	t.Run("caller-client-not-mutated-and-check-redirect-preserved", func(t *testing.T) {
		callerRedirectCalled := false
		client := *srv.Client()
		origRedirect := func(req *http.Request, via []*http.Request) error {
			callerRedirectCalled = true
			return nil
		}
		client.CheckRedirect = origRedirect

		fetch := NewFetch(&client)
		if client.CheckRedirect == nil {
			t.Fatal("caller CheckRedirect unexpectedly cleared")
		}

		// Valid HTTP redirect invokes caller's CheckRedirect.
		body, err := fetch(context.Background(), srv.URL+"/good-redirect")
		if err != nil {
			t.Fatalf("unexpected error on valid redirect: %v", err)
		}
		if string(body) != "hello" {
			t.Fatalf("got %q, want %q", body, "hello")
		}
		if !callerRedirectCalled {
			t.Fatal("expected caller CheckRedirect to be called")
		}

		// Blocked redirect to file:// is rejected before reaching caller's CheckRedirect.
		callerRedirectCalled = false
		if _, err := fetch(context.Background(), srv.URL+"/bad-redirect"); err == nil {
			t.Fatal("expected error for redirect to file://")
		}
		if callerRedirectCalled {
			t.Fatal("blocked redirect must not invoke caller CheckRedirect")
		}

		// Calling the original client directly still allows its own CheckRedirect without our wrapper.
		callerRedirectCalled = false
		resp, err := client.Get(srv.URL + "/bad-redirect")
		if err == nil {
			resp.Body.Close()
		}
		if !callerRedirectCalled {
			t.Fatal("caller client CheckRedirect was mutated")
		}
	})

	t.Run("nil-client-works", func(t *testing.T) {
		fetch := NewFetch(nil)
		body, err := fetch(context.Background(), srv.URL+"/ok")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(body) != "hello" {
			t.Fatalf("got %q, want %q", body, "hello")
		}
	})
}
