package finder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	searchTimeout    = 15 * time.Second
	maxSearchResults = 10
	ddgrResultCount  = "25"
)

var errSearchRateLimited = errors.New("rate-limited")

func isSearchRateLimited(detail string) bool {
	lower := strings.ToLower(detail)
	return strings.Contains(lower, "http error 202") ||
		strings.Contains(lower, "http error 429") ||
		strings.Contains(lower, "429") ||
		strings.Contains(lower, "rate")
}

type excludedRule struct {
	host       string
	pathPrefix string
}

var excludedSearchRules = []excludedRule{
	// Social media and general knowledge sites
	{host: "wikipedia.org"},
	{host: "youtube.com"},
	{host: "facebook.com"},
	{host: "twitter.com"},
	{host: "reddit.com"},
	// Generic tutorial sites (high SEO, low signal)
	{host: "tecadmin.net"},
	{host: "tecmint.com"},
	{host: "linuxize.com"},
	{host: "linuxvox.com"},
	{host: "computingforgeeks.com"},
	{host: "linuxhint.com"},
	{host: "itsfoss.com"},
	{host: "itsfoss.gitlab.io"},
	{host: "howtogeek.com"},
	{host: "digitalocean.com", pathPrefix: "/community/tutorials"},
	{host: "deepwiki.com"},
	{host: "learnubuntumate.weebly.com"},
	{host: "ubuntuhandbook.org"},
	{host: "www.nom.one"},
	{host: "howtouselinux.com"},
	{host: "linuxbash.sh"},
	{host: "geekersdigest.com"},
	{host: "linuxcapable.com"},
	{host: "ubuntushell.com"},
	{host: "thelinuxvault.net"},
	{host: "kifarunix.com"},
	{host: "datacamp.com"},
	{host: "dev.to"},
	{host: "phoenixnap.com"},
	{host: "tech2geek.net"},
	{host: "m.ac"},
	{host: "thelinuxcode.com"},
	{host: "devengoratela.com"},
	{host: "atulhost.com"},
	{host: "zakops.com"},
	{host: "linuxconfig.org"},
	{host: "vitux.com"},
	{host: "geeksforgeeks.org"},
	{host: "linuxiac.com"},
	{host: "omgubuntu.co.uk"},
	{host: "baeldung.com"},
	{host: "sqlshack.com"},
	{host: "slingacademy.com"},
	{host: "fossguides.com"},
	{host: "w3resource.com"},
	{host: "makeuseof.com"},
	{host: "helpdeskgeek.com"},
	{host: "hostman.com"},
	{host: "airbyte.com"},
	{host: "dotlinux.net"},
	{host: "sysadminsage.com"},
	{host: "osnote.com"},
	{host: "centlinux.com"},
	{host: "pimylifeup.com"},
	{host: "geekrewind.com"},
	{host: "linuxtldr.com"},
	{host: "infotechys.com"},
	{host: "cyberpanel.net"},
	{host: "linux.how2shout.com"},
	{host: "lynxbee.com"},
	{host: "ubuntubuzz.com"},
	{host: "lindevs.com"},
	{host: "kanger.dev"},
	{host: "fostips.com"},
	{host: "tuxtrix.com"},
	{host: "vuink.com"},
	{host: "acciyo.com"},
	{host: "itsubuntu.com"},
	{host: "linuxfordevices.com"},
	{host: "linuxadictos.com"},
	{host: "clrn.org"},
	{host: "linux.digibeatrix.com"},
	{host: "configserverfirewall.com"},
	{host: "simplified.guide"},
	{host: "debian.griffo.io"},
	{host: "sysadminxpert.com"},
	{host: "mundobytes.com"},
	{host: "app.studyraid.com"},
	{host: "en.libre-office.fr"},
	{host: "imaginelinux.com"},
	// Generic documentation (not package-specific)
	{host: "documentation.ubuntu.com"},
	{host: "ubuntu.com", pathPrefix: "/tutorials"},
	{host: "debian.org", pathPrefix: "/doc"},
	{host: "wiki.debian.org"},
	// VPS/hosting provider blogs (generic tutorials)
	{host: "jumpcloud.com", pathPrefix: "/blog"},
	{host: "operavps.com"},
	{host: "hostinger.com"},
	{host: "help.time4vps.com"},
	{host: "youstable.com"},
	{host: "scohostings.com"},
	{host: "hostperl.com"},
	{host: "psb.hosting"},
	{host: "ipv6.rs"},
	// Other (non-APT package sources)
	{host: "snapcraft.io"},
}

// SearchProvider discovers candidate repository URLs or ppa: refs for a package pattern.
type SearchProvider interface {
	Name() string
	Search(ctx context.Context, pattern string) ([]string, error)
}

type funcSearchProvider struct {
	name string
	fn   func(context.Context, string) ([]string, error)
}

func (p funcSearchProvider) Name() string { return p.name }

func (p funcSearchProvider) Search(ctx context.Context, pattern string) ([]string, error) {
	return p.fn(ctx, pattern)
}

// NewDDGRProvider returns a SearchProvider backed by ddgr for general APT repository queries.
func NewDDGRProvider() SearchProvider {
	return funcSearchProvider{name: "ddgr", fn: Search}
}

// NewDDGRPPAProvider returns a SearchProvider backed by ddgr for PPA queries.
func NewDDGRPPAProvider() SearchProvider {
	return funcSearchProvider{name: "ddgr-ppa", fn: SearchPPA}
}

// NewMultiSearch combines providers in priority order, failing over gracefully when an
// individual provider is rate-limited, missing, or returns no usable results. When
// stopOnFirstHit is true, it returns as soon as one provider yields results; otherwise
// it merges and deduplicates results across all providers.
func NewMultiSearch(providers []SearchProvider, stopOnFirstHit bool, log io.Writer) func(context.Context, string) ([]string, error) {
	list := slices.Clone(providers)
	return func(ctx context.Context, pattern string) ([]string, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var (
			combined []string
			seen     = make(map[string]bool)
			lastErr  error
		)
		for _, p := range list {
			if p == nil {
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			urls, err := p.Search(ctx, pattern)
			if err != nil {
				if errors.Is(err, context.Canceled) || ctx.Err() != nil {
					return nil, err
				}
				lastErr = err
				if log != nil {
					fmt.Fprintf(log, "search provider=%s reason=%v\n", p.Name(), err)
				}
				continue
			}
			added := 0
			for _, u := range urls {
				key := strings.TrimSpace(u)
				if key == "" || seen[key] {
					continue
				}
				seen[key] = true
				combined = append(combined, key)
				added++
			}
			if stopOnFirstHit && added > 0 {
				return combined, nil
			}
		}
		if len(combined) > 0 {
			return combined, nil
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no search providers returned candidates")
	}
}

// NewConfiguredSearch builds primary and optional fallback search functions for the
// selected backend mode ("auto", "kagi", "brave", "searxng", "ddgr", "github", "launchpad").
func NewConfiguredSearch(mode string, client *http.Client, log io.Writer) (func(context.Context, string) ([]string, error), func(context.Context, string) ([]string, error), error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "auto"
	}

	kagiKey := strings.TrimSpace(os.Getenv("KAGI_API_KEY"))
	braveKey := strings.TrimSpace(os.Getenv("BRAVE_API_KEY"))
	searxURL := strings.TrimSpace(os.Getenv("APT_FIND_REPO_SEARXNG_URL"))
	githubToken := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	fetch := NewFetch(client)

	switch m {
	case "auto":
		var primary []SearchProvider
		if kagiKey != "" {
			primary = append(primary, NewKagiProvider(kagiKey, client))
		}
		if braveKey != "" {
			primary = append(primary, NewBraveProvider(braveKey, client))
		}
		if searxURL != "" {
			sp, err := NewSearXNGProvider(searxURL, client)
			if err != nil {
				return nil, nil, err
			}
			primary = append(primary, sp)
		}
		primary = append(primary, NewDDGRProvider())
		fallback := []SearchProvider{
			NewGitHubProvider(githubToken, client),
			NewLaunchpadProvider(fetch),
			NewDDGRPPAProvider(),
		}
		return NewMultiSearch(primary, true, log), NewMultiSearch(fallback, false, log), nil

	case "kagi":
		if kagiKey == "" {
			return nil, nil, fmt.Errorf("search backend %q requires KAGI_API_KEY", m)
		}
		p := NewKagiProvider(kagiKey, client)
		return p.Search, nil, nil

	case "brave":
		if braveKey == "" {
			return nil, nil, fmt.Errorf("search backend %q requires BRAVE_API_KEY", m)
		}
		p := NewBraveProvider(braveKey, client)
		return p.Search, nil, nil

	case "searxng":
		if searxURL == "" {
			return nil, nil, fmt.Errorf("search backend %q requires APT_FIND_REPO_SEARXNG_URL", m)
		}
		p, err := NewSearXNGProvider(searxURL, client)
		if err != nil {
			return nil, nil, err
		}
		return p.Search, nil, nil

	case "ddgr":
		return Search, SearchPPA, nil

	case "github":
		p := NewGitHubProvider(githubToken, client)
		return p.Search, nil, nil

	case "launchpad":
		p := NewLaunchpadProvider(fetch)
		return p.Search, nil, nil

	default:
		return nil, nil, fmt.Errorf("unsupported search backend %q (supported: auto, kagi, brave, searxng, ddgr, github, launchpad)", mode)
	}
}

// Search invokes ddgr with a 15-second context cap to discover up to ten ranked
// candidate pages for pattern. It distinguishes empty terms, missing ddgr,
// failed search execution, invalid JSON, and no remaining candidates.
func Search(ctx context.Context, pattern string) ([]string, error) {
	return runSearch(ctx, pattern, "debian ubuntu apt repository install")
}

// SearchPPA invokes ddgr with a 15-second context cap to discover up to ten ranked
// candidate PPA pages for pattern.
func SearchPPA(ctx context.Context, pattern string) ([]string, error) {
	return runSearch(ctx, pattern, "ppa")
}

func runSearch(ctx context.Context, pattern, suffix string) ([]string, error) {
	term := normalizeSearchTerm(pattern)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}

	if _, err := exec.LookPath("ddgr"); err != nil {
		return nil, fmt.Errorf("ddgr not found: %w", err)
	}

	searchCtx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()

	query := term + " " + suffix
	cmd := exec.CommandContext(searchCtx, "ddgr", "--json", "--num", ddgrResultCount, "--np", "--", query)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	output, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("ddgr not found: %w", err)
		}
		if searchCtx.Err() != nil {
			return nil, fmt.Errorf("ddgr search failed: %w", searchCtx.Err())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			if isSearchRateLimited(msg) {
				return nil, fmt.Errorf("ddgr search failed (%w): %w: %s", errSearchRateLimited, err, msg)
			}
			return nil, fmt.Errorf("ddgr search failed: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("ddgr search failed: %w", err)
	}

	urls, err := rankURLs(term, output)
	if err != nil {
		return nil, err
	}
	if len(urls) == 0 {
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			if isSearchRateLimited(detail) {
				return nil, fmt.Errorf("ddgr search failed (%w): %s (try again later or pass an explicit URL)", errSearchRateLimited, detail)
			}
			return nil, fmt.Errorf("ddgr search failed: %s (try again later or pass an explicit URL)", detail)
		}
		return nil, fmt.Errorf("no candidate URLs found for %q", term)
	}
	return urls, nil
}

func normalizeSearchTerm(pattern string) string {
	term := strings.ReplaceAll(pattern, "*", "")
	term = strings.ReplaceAll(term, "?", "")
	return strings.TrimSpace(term)
}

// rankURLs parses ddgr JSON results, drops malformed and excluded URLs using
// hostname and path boundaries, deduplicates fragments, prefers URLs with a
// hostname label equal to term while preserving input order for ties, and
// returns at most ten URLs.
func rankURLs(term string, data []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, fmt.Errorf("invalid search JSON: expected array")
	}

	var results []struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(trimmed, &results); err != nil {
		return nil, fmt.Errorf("invalid search JSON: %w", err)
	}

	rawURLs := make([]string, 0, len(results))
	for _, res := range results {
		rawURLs = append(rawURLs, res.URL)
	}
	return rankRawURLs(term, rawURLs), nil
}

func rankRawURLs(term string, rawURLs []string) []string {
	cleanTerm := strings.ToLower(normalizeSearchTerm(term))
	seen := make(map[string]bool)
	var preferred []string
	var others []string

	for _, rawItem := range rawURLs {
		raw := strings.TrimSpace(rawItem)
		u, err := parseFetchURL(raw)
		if err != nil {
			continue
		}
		if isExcludedSearchURL(u) {
			continue
		}

		u.Fragment = ""
		u.RawFragment = ""
		dedupKey := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.RequestURI()
		if seen[dedupKey] {
			continue
		}

		isPreferred := cleanTerm != "" && hasHostnameLabel(u.Hostname(), cleanTerm)
		if root := githubRepoRoot(u); root != "" && !seen[root] {
			seen[root] = true
			if isPreferred {
				preferred = append(preferred, root)
			} else {
				others = append(others, root)
			}
		}

		seen[dedupKey] = true
		cleaned := u.String()
		if isPreferred {
			preferred = append(preferred, cleaned)
		} else {
			others = append(others, cleaned)
		}
	}

	ranked := append(preferred, others...)
	if len(ranked) > maxSearchResults {
		ranked = ranked[:maxSearchResults]
	}
	return ranked
}

func githubRepoRoot(u *url.URL) string {
	if strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") != "github.com" {
		return ""
	}
	var segs []string
	for _, s := range strings.Split(u.EscapedPath(), "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) < 4 || (segs[2] != "blob" && segs[2] != "tree") {
		return ""
	}
	return "https://github.com/" + segs[0] + "/" + segs[1]
}

func isExcludedSearchURL(u *url.URL) bool {
	lowerPath := strings.ToLower(u.Path)
	if strings.HasSuffix(lowerPath, ".pdf") {
		return true
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	for _, rule := range excludedSearchRules {
		if host != rule.host && !strings.HasSuffix(host, "."+rule.host) {
			continue
		}
		if rule.pathPrefix == "" {
			return true
		}
		if lowerPath == rule.pathPrefix || strings.HasPrefix(lowerPath, rule.pathPrefix+"/") {
			return true
		}
	}
	return false
}

func hasHostnameLabel(hostname, label string) bool {
	host := strings.TrimSuffix(strings.ToLower(hostname), ".")
	if host == "" {
		return false
	}
	return slices.Contains(strings.Split(host, "."), label)
}
