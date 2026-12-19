package finder

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

const (
	defaultGitHubSearchEndpoint = "https://api.github.com/search/repositories"
	launchpadPPASearchBaseURL   = "https://launchpad.net/ubuntu/+ppas"
)

var launchpadPPAHrefRe = regexp.MustCompile(`^/~([^/]+)/\+archive/ubuntu/([^/?#]+)$`)

type githubProvider struct {
	token    string
	endpoint string
	client   *http.Client
}

// NewGitHubProvider returns a SearchProvider querying GitHub's repository search API.
// token is optional; when set it is sent via Authorization: Bearer and never logged.
func NewGitHubProvider(token string, client *http.Client) SearchProvider {
	return newGitHubProvider(token, defaultGitHubSearchEndpoint, client)
}

func newGitHubProvider(token, endpoint string, client *http.Client) SearchProvider {
	return &githubProvider{
		token:    strings.TrimSpace(token),
		endpoint: strings.TrimSpace(endpoint),
		client:   client,
	}
}

func (p *githubProvider) Name() string { return "github" }

func (p *githubProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	term := normalizeSearchTerm(pattern)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return nil, fmt.Errorf("github endpoint: %w", err)
	}
	q := u.Query()
	q.Set("q", term+" apt OR deb OR ppa in:name,description")
	q.Set("per_page", "15")
	u.RawQuery = q.Encode()

	headers := map[string]string{
		"Accept": "application/vnd.github+json",
	}
	if p.token != "" {
		headers["Authorization"] = "Bearer " + p.token
	}

	data, err := fetchGitHubSearchJSON(ctx, p.client, u.String(), headers)
	if err != nil {
		return nil, err
	}

	var payload struct {
		Items []struct {
			HTMLURL     string `json:"html_url"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Stars       int    `json:"stargazers_count"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("github invalid JSON: %w", err)
	}

	type scoredRepo struct {
		url   string
		score int
		stars int
		order int
	}
	cleanTerm := strings.ToLower(term)
	var scored []scoredRepo
	for idx, item := range payload.Items {
		if strings.TrimSpace(item.HTMLURL) == "" {
			continue
		}
		nameLower := strings.ToLower(item.Name)
		descLower := strings.ToLower(item.Description)
		score := 0
		if strings.Contains(nameLower, cleanTerm) {
			score += 2
		}
		for _, kw := range []string{"apt", "ppa", "deb", "debian", "ubuntu"} {
			if strings.Contains(nameLower, kw) {
				score += 4
			}
			if strings.Contains(descLower, kw) {
				score += 2
			}
		}
		scored = append(scored, scoredRepo{
			url:   item.HTMLURL,
			score: score,
			stars: item.Stars,
			order: idx,
		})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].stars != scored[j].stars {
			return scored[i].stars > scored[j].stars
		}
		return scored[i].order < scored[j].order
	})

	rawURLs := make([]string, 0, len(scored))
	for _, s := range scored {
		rawURLs = append(rawURLs, s.url)
	}
	urls := rankRawURLs(term, rawURLs)
	if len(urls) == 0 {
		return nil, fmt.Errorf("github: no candidate URLs found for %q", term)
	}
	return urls, nil
}

func fetchGitHubSearchJSON(ctx context.Context, client *http.Client, reqURL string, headers map[string]string) ([]byte, error) {
	data, err := fetchSearchJSON(ctx, client, "github", reqURL, headers)
	if err != nil {
		// GitHub unauthenticated/authenticated search rate-limits return HTTP 403 or 429.
		if strings.Contains(err.Error(), "HTTP 403") {
			return nil, fmt.Errorf("github search failed (%w): HTTP 403", errSearchRateLimited)
		}
		return nil, err
	}
	return data, nil
}

type launchpadProvider struct {
	fetch   Fetch
	baseURL string
}

// NewLaunchpadProvider returns a SearchProvider that searches Launchpad's static
// PPA listing page and returns bounded, prerelease-filtered ppa:OWNER/NAME refs.
func NewLaunchpadProvider(fetch Fetch) SearchProvider {
	return newLaunchpadProvider(fetch, launchpadPPASearchBaseURL)
}

func newLaunchpadProvider(fetch Fetch, baseURL string) SearchProvider {
	return &launchpadProvider{
		fetch:   fetch,
		baseURL: strings.TrimSpace(baseURL),
	}
}

func (p *launchpadProvider) Name() string { return "launchpad" }

func (p *launchpadProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	term := normalizeSearchTerm(pattern)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}
	if p.fetch == nil {
		return nil, fmt.Errorf("launchpad search: fetch function is nil")
	}
	u, err := url.Parse(p.baseURL)
	if err != nil {
		return nil, fmt.Errorf("launchpad endpoint: %w", err)
	}
	q := u.Query()
	q.Set("name_filter", term)
	u.RawQuery = q.Encode()

	body, err := p.fetch(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("launchpad search failed: %w", err)
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("launchpad parse HTML: %w", err)
	}

	allowedPrerelease := make(map[string]bool)
	prereleaseTokensFromSegment(strings.ToLower(term), func(tok string) {
		allowedPrerelease[tok] = true
	})

	cleanTerm := strings.ToLower(term)
	seen := make(map[string]bool)
	var preferred []string
	var others []string

	doc.Find("a[href]").Each(func(_ int, sel *goquery.Selection) {
		href, ok := sel.Attr("href")
		if !ok {
			return
		}
		m := launchpadPPAHrefRe.FindStringSubmatch(strings.TrimSpace(href))
		if len(m) != 3 {
			return
		}
		owner, name := m[1], m[2]
		if !ppaTokenRe.MatchString(owner) || !ppaTokenRe.MatchString(name) {
			return
		}
		// Skip prerelease archive names unless explicitly requested in the search term.
		disallowed := false
		prereleaseTokensFromSegment(strings.ToLower(name), func(tok string) {
			if !allowedPrerelease[tok] {
				disallowed = true
			}
		})
		if disallowed {
			return
		}

		ref := "ppa:" + owner + "/" + name
		key := strings.ToLower(ref)
		if seen[key] {
			return
		}
		seen[key] = true

		lowerName := strings.ToLower(name)
		if strings.Contains(lowerName, cleanTerm) {
			preferred = append(preferred, ref)
		} else {
			others = append(others, ref)
		}
	})

	ranked := append(preferred, others...)
	if len(ranked) > maxLinkedDocsPerPage {
		ranked = ranked[:maxLinkedDocsPerPage]
	}
	if len(ranked) == 0 {
		return nil, fmt.Errorf("launchpad: no candidate PPAs found for %q", term)
	}
	return ranked, nil
}
