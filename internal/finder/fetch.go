package finder

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	fetchTimeout      = 15 * time.Second
	maxFetchBodyBytes = 8 << 20 // 8 MiB
)

// Fetch retrieves raw response bytes from an HTTP(S) URL with context cancellation.
type Fetch func(context.Context, string) ([]byte, error)

// NewFetch returns a Fetch bounded to 15-second request deadlines, HTTP(S) URLs
// (including redirects), HTTP 200 OK responses, closed bodies, and 8 MiB decoded bodies.
func NewFetch(client *http.Client) Fetch {
	var base http.Client
	if client != nil {
		base = *client
	}
	prevCheckRedirect := base.CheckRedirect
	base.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL == nil {
			return fmt.Errorf("redirect missing URL")
		}
		if err := validateFetchURL(req.URL.String()); err != nil {
			return fmt.Errorf("blocked redirect: %w", err)
		}
		if prevCheckRedirect != nil {
			return prevCheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}

	return func(ctx context.Context, rawURL string) ([]byte, error) {
		if err := validateFetchURL(rawURL); err != nil {
			return nil, err
		}

		reqCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
		defer cancel()

		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, fmt.Errorf("build request for %s: %w", rawURL, err)
		}

		resp, err := base.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", rawURL, err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
		}

		data, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", rawURL, err)
		}
		if int64(len(data)) > maxFetchBodyBytes {
			return nil, fmt.Errorf("response from %s exceeds %d bytes", rawURL, maxFetchBodyBytes)
		}

		return data, nil
	}
}

func parseFetchURL(rawURL string) (*url.URL, error) {
	if rawURL == "" || hasControlChars(rawURL) {
		return nil, fmt.Errorf("invalid URL %q", rawURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid URL %q: missing host", rawURL)
	}
	return u, nil
}

func validateFetchURL(rawURL string) error {
	_, err := parseFetchURL(rawURL)
	return err
}
