package finder

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const (
	defaultKagiEndpoint  = "https://kagi.com/api/v0/search"
	defaultBraveEndpoint = "https://api.search.brave.com/res/v1/web/search"
	webSearchQuerySuffix = "debian ubuntu apt repository install"
)

func searchHTTPClient(client *http.Client) *http.Client {
	var c http.Client
	if client != nil {
		c = *client
	}
	prevRedirect := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL == nil {
			return fmt.Errorf("redirect blocked: empty URL")
		}
		if err := validateFetchURL(req.URL.String()); err != nil {
			return fmt.Errorf("redirect blocked: %w", err)
		}
		if len(via) > 0 && via[0].URL != nil {
			orig := via[0].URL
			if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("redirect blocked: scheme downgrade from https to %s", req.URL.Scheme)
			}
			if !strings.EqualFold(orig.Host, req.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("X-Subscription-Token")
			}
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

func fetchSearchJSON(ctx context.Context, client *http.Client, providerName, reqURL string, headers map[string]string) ([]byte, error) {
	if err := validateFetchURL(reqURL); err != nil {
		return nil, fmt.Errorf("%s search: %w", providerName, err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%s search request: %w", providerName, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "apt-find-repo")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := searchHTTPClient(client).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s search failed: %w", providerName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusAccepted {
		return nil, fmt.Errorf("%s search failed (%w): HTTP %d", providerName, errSearchRateLimited, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s search failed: HTTP %d", providerName, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s search read failed: %w", providerName, err)
	}
	if len(data) > maxFetchBodyBytes {
		return nil, fmt.Errorf("%s search response exceeded %d bytes", providerName, maxFetchBodyBytes)
	}
	return data, nil
}

type kagiProvider struct {
	apiKey   string
	endpoint string
	client   *http.Client
}

// NewKagiProvider returns a SearchProvider backed by the Kagi Search API.
func NewKagiProvider(apiKey string, client *http.Client) SearchProvider {
	return newKagiProvider(apiKey, defaultKagiEndpoint, client)
}

func newKagiProvider(apiKey, endpoint string, client *http.Client) SearchProvider {
	return &kagiProvider{
		apiKey:   strings.TrimSpace(apiKey),
		endpoint: strings.TrimSpace(endpoint),
		client:   client,
	}
}

func (p *kagiProvider) Name() string { return "kagi" }

func (p *kagiProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	term := normalizeSearchTerm(pattern)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}
	if p.apiKey == "" {
		return nil, fmt.Errorf("kagi API key is not configured")
	}
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return nil, fmt.Errorf("kagi endpoint: %w", err)
	}
	q := u.Query()
	q.Set("q", term+" "+webSearchQuerySuffix)
	q.Set("limit", "20")
	u.RawQuery = q.Encode()

	data, err := fetchSearchJSON(ctx, p.client, "kagi", u.String(), map[string]string{
		"Authorization": "Bot " + p.apiKey,
	})
	if err != nil {
		return nil, err
	}

	var payload struct {
		Data []struct {
			T   int    `json:"t"`
			URL string `json:"url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("kagi invalid JSON: %w", err)
	}
	var rawURLs []string
	for _, item := range payload.Data {
		if item.T == 0 && item.URL != "" {
			rawURLs = append(rawURLs, item.URL)
		}
	}
	urls := rankRawURLs(term, rawURLs)
	if len(urls) == 0 {
		return nil, fmt.Errorf("kagi: no candidate URLs found for %q", term)
	}
	return urls, nil
}

type braveProvider struct {
	apiKey   string
	endpoint string
	client   *http.Client
}

// NewBraveProvider returns a SearchProvider backed by the Brave Search API.
func NewBraveProvider(apiKey string, client *http.Client) SearchProvider {
	return newBraveProvider(apiKey, defaultBraveEndpoint, client)
}

func newBraveProvider(apiKey, endpoint string, client *http.Client) SearchProvider {
	return &braveProvider{
		apiKey:   strings.TrimSpace(apiKey),
		endpoint: strings.TrimSpace(endpoint),
		client:   client,
	}
}

func (p *braveProvider) Name() string { return "brave" }

func (p *braveProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	term := normalizeSearchTerm(pattern)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}
	if p.apiKey == "" {
		return nil, fmt.Errorf("brave API key is not configured")
	}
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return nil, fmt.Errorf("brave endpoint: %w", err)
	}
	q := u.Query()
	q.Set("q", term+" "+webSearchQuerySuffix)
	q.Set("count", "20")
	u.RawQuery = q.Encode()

	data, err := fetchSearchJSON(ctx, p.client, "brave", u.String(), map[string]string{
		"X-Subscription-Token": p.apiKey,
	})
	if err != nil {
		return nil, err
	}

	var payload struct {
		Web struct {
			Results []struct {
				URL string `json:"url"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("brave invalid JSON: %w", err)
	}
	var rawURLs []string
	for _, item := range payload.Web.Results {
		if item.URL != "" {
			rawURLs = append(rawURLs, item.URL)
		}
	}
	urls := rankRawURLs(term, rawURLs)
	if len(urls) == 0 {
		return nil, fmt.Errorf("brave: no candidate URLs found for %q", term)
	}
	return urls, nil
}

type searxngProvider struct {
	baseURL string
	client  *http.Client
}

// NewSearXNGProvider returns a SearchProvider backed by a SearXNG instance's JSON endpoint.
// Non-HTTPS URLs are rejected unless the host is loopback (localhost, 127.0.0.1, ::1).
func NewSearXNGProvider(baseURL string, client *http.Client) (SearchProvider, error) {
	u, err := parseFetchURL(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("invalid SearXNG URL: %w", err)
	}
	if strings.ToLower(u.Scheme) != "https" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("SearXNG URL must use https for non-loopback host %q", u.Hostname())
	}
	return &searxngProvider{
		baseURL: strings.TrimRight(u.String(), "/"),
		client:  client,
	}, nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (p *searxngProvider) Name() string { return "searxng" }

func (p *searxngProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	term := normalizeSearchTerm(pattern)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}
	endpoint := p.baseURL
	if !strings.HasSuffix(endpoint, "/search") {
		endpoint += "/search"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("searxng endpoint: %w", err)
	}
	q := u.Query()
	q.Set("q", term+" "+webSearchQuerySuffix)
	q.Set("format", "json")
	u.RawQuery = q.Encode()

	data, err := fetchSearchJSON(ctx, p.client, "searxng", u.String(), nil)
	if err != nil {
		return nil, err
	}

	var payload struct {
		Results []struct {
			URL string `json:"url"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("searxng invalid JSON: %w", err)
	}
	var rawURLs []string
	for _, item := range payload.Results {
		if item.URL != "" {
			rawURLs = append(rawURLs, item.URL)
		}
	}
	urls := rankRawURLs(term, rawURLs)
	if len(urls) == 0 {
		return nil, fmt.Errorf("searxng: no candidate URLs found for %q", term)
	}
	return urls, nil
}
