package finder

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Candidate represents one paired signing key and structured APT source from a page.
type Candidate struct {
	Page        string
	KeyURL      string
	Fingerprint string
	Fallback    string
	Source      Source
}

// pair matches signing keys to structured sources within one instruction group,
// preserving source encounter order and skipping ambiguous entries.
func pair(page string, group Evidence) ([]Candidate, error) {
	keys := dedupPreserveOrder(group.Keys)
	if len(keys) == 0 || len(group.Sources) == 0 {
		return nil, fmt.Errorf("no keys or sources found")
	}

	var candidates []Candidate
	seen := make(map[string]bool)

	for _, src := range group.Sources {
		keyURL, ok := matchSourceKey(src, keys, group)
		if !ok {
			continue
		}
		cand := Candidate{
			Page:   page,
			KeyURL: keyURL,
			Source: src,
		}
		id := keyURL + "\x00" + sourceIdentity(src)
		if !seen[id] {
			seen[id] = true
			candidates = append(candidates, cand)
		}
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no unambiguous key/source pairs found")
	}
	return candidates, nil
}

func matchSourceKey(src Source, keys []string, group Evidence) (string, bool) {
	// 1. Explicit local key filename match when recorded from download commands.
	signedBy := ""
	if group.sourceKeys != nil {
		signedBy = group.sourceKeys[sourceIdentity(src)]
	}
	candidateKeys := keys
	if signedBy != "" {
		target := path.Clean(signedBy)
		var exact []string
		for _, k := range keys {
			for _, p := range group.keyPaths[k] {
				if path.Clean(p) == target {
					exact = append(exact, k)
					break
				}
			}
		}
		if len(exact) == 1 {
			return exact[0], true
		}
		if len(exact) > 1 {
			return "", false
		}
		// Exclude keys whose recorded download path explicitly contradicts signedBy.
		var unpathed []string
		for _, k := range keys {
			if len(group.keyPaths[k]) == 0 {
				unpathed = append(unpathed, k)
			}
		}
		if len(unpathed) == 0 {
			return "", false
		}
		candidateKeys = unpathed
	}

	// 2. Host match, refined by unique path prefix or suite token match.
	keyURL, sameHostCount, ok := matchKeyByHostAndPathOrSuite(src, candidateKeys)
	if ok {
		return keyURL, true
	}
	if sameHostCount > 0 {
		return "", false
	}

	// 3. Unique cross-host pair in a single instruction group (e.g. JetBrains).
	if len(keys) == 1 && len(candidateKeys) == 1 && len(group.Sources) == 1 {
		return candidateKeys[0], true
	}
	return "", false
}

func matchKeyByHostAndPathOrSuite(src Source, keys []string) (string, int, bool) {
	su, err := url.Parse(src.URI)
	if err != nil {
		return "", 0, false
	}
	srcHost := strings.ToLower(su.Hostname())
	var sameHost []*url.URL
	var sameHostRaw []string
	for _, k := range keys {
		ku, err := url.Parse(k)
		if err != nil {
			continue
		}
		if strings.ToLower(ku.Hostname()) == srcHost {
			sameHost = append(sameHost, ku)
			sameHostRaw = append(sameHostRaw, k)
		}
	}
	if len(sameHost) == 0 {
		return "", 0, false
	}
	if len(sameHost) == 1 {
		return sameHostRaw[0], 1, true
	}

	// Unique longest shared directory path prefix.
	srcDir := pathDirPrefix(su.Path)
	bestLen := 0
	bestIdx := -1
	tie := false
	for i, ku := range sameHost {
		shared := sharedPathPrefixLen(srcDir, pathDirPrefix(ku.Path))
		if shared > bestLen {
			bestLen = shared
			bestIdx = i
			tie = false
		} else if shared == bestLen && shared > 0 {
			tie = true
		}
	}
	if bestLen > 0 && !tie {
		return sameHostRaw[bestIdx], len(sameHost), true
	}

	// Unique suite segment match.
	if src.Suite != "" && src.Suite != "/" && src.Suite != "./" {
		var suiteMatches []string
		for i, ku := range sameHost {
			if pathContainsSuiteToken(ku.Path, src.Suite) {
				suiteMatches = append(suiteMatches, sameHostRaw[i])
			}
		}
		if len(suiteMatches) == 1 {
			return suiteMatches[0], len(sameHost), true
		}
	}

	return "", len(sameHost), false
}

func pathDirPrefix(p string) []string {
	clean := strings.Trim(path.Clean("/"+p), "/")
	if clean == "" {
		return nil
	}
	return strings.Split(clean, "/")
}

func sharedPathPrefixLen(a, b []string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func pathContainsSuiteToken(keyPath, suite string) bool {
	parts := strings.FieldsFunc(strings.ToLower(keyPath), func(r rune) bool {
		return r == '/' || r == '.' || r == '-' || r == '_'
	})
	return slices.Contains(parts, strings.ToLower(suite))
}

// Match represents a paired GPG key and deb source line
type Match struct {
	GPGURL  string
	DebLine string
}

// MatchKeysToSources pairs GPG keys with deb sources by domain matching
func MatchKeysToSources(gpgURLs, debLines []string) ([]Match, error) {
	return MatchKeysToSourcesWithSystem(gpgURLs, debLines, nil)
}

// MatchKeysToSourcesWithSystem pairs GPG keys with deb sources, preferring sources that match the system
func MatchKeysToSourcesWithSystem(gpgURLs, debLines []string, sysInfo *SystemInfo) ([]Match, error) {
	if len(gpgURLs) == 0 || len(debLines) == 0 {
		return nil, fmt.Errorf("no keys or sources found")
	}

	// Filter and rank sources by system match if system info provided
	if sysInfo != nil {
		debLines = FilterSourcesForSystem(debLines, sysInfo)
	}

	// Simple case: exactly one of each
	if len(gpgURLs) == 1 && len(debLines) == 1 {
		return []Match{{GPGURL: gpgURLs[0], DebLine: debLines[0]}}, nil
	}

	// Special handling for PPAs: keys from keyserver.ubuntu.com match sources from ppa.launchpad.net
	// PPAs are added in pairs, so we can match by index
	var matches []Match
	ppaKeyIndices := []int{}
	ppaSourceIndices := []int{}

	for i, gpgURL := range gpgURLs {
		if strings.Contains(gpgURL, "keyserver.ubuntu.com") {
			ppaKeyIndices = append(ppaKeyIndices, i)
		}
	}

	for i, debLine := range debLines {
		if strings.Contains(debLine, "ppa.launchpad.net") {
			ppaSourceIndices = append(ppaSourceIndices, i)
		}
	}

	// Match PPAs by index (they're added in pairs)
	minPPA := len(ppaKeyIndices)
	if len(ppaSourceIndices) < minPPA {
		minPPA = len(ppaSourceIndices)
	}

	for i := 0; i < minPPA; i++ {
		matches = append(matches, Match{
			GPGURL:  gpgURLs[ppaKeyIndices[i]],
			DebLine: debLines[ppaSourceIndices[i]],
		})
	}

	// If we matched all keys and sources with PPAs, return
	if len(matches) == len(gpgURLs) && len(matches) == len(debLines) {
		return matches, nil
	}

	// For mixed cases, filter out already-matched PPAs and continue with domain matching
	remainingKeys := []string{}
	remainingSources := []string{}
	matchedKeyIndices := make(map[int]bool)
	matchedSourceIndices := make(map[int]bool)

	for _, idx := range ppaKeyIndices[:minPPA] {
		matchedKeyIndices[idx] = true
	}
	for _, idx := range ppaSourceIndices[:minPPA] {
		matchedSourceIndices[idx] = true
	}

	for i, key := range gpgURLs {
		if !matchedKeyIndices[i] {
			remainingKeys = append(remainingKeys, key)
		}
	}

	for i, source := range debLines {
		if !matchedSourceIndices[i] {
			remainingSources = append(remainingSources, source)
		}
	}

	// If no remaining keys/sources, we're done
	if len(remainingKeys) == 0 || len(remainingSources) == 0 {
		if len(matches) > 0 {
			return matches, nil
		}
		return nil, fmt.Errorf("no matching keys and sources found")
	}

	// Continue with domain-based matching for non-PPA keys/sources
	gpgURLs = remainingKeys
	debLines = remainingSources

	// Build domain map for sources (allow multiple sources per domain)
	sourcesByDomain := make(map[string][]string)
	for _, deb := range debLines {
		debURL, _, _, err := parseDebLine(deb)
		if err != nil {
			continue
		}
		u, err := url.Parse(debURL)
		if err != nil {
			continue
		}
		domain := u.Host
		sourcesByDomain[domain] = append(sourcesByDomain[domain], deb)
	}

	// Build domain map for keys
	keysByDomain := make(map[string][]string)
	for _, gpgURL := range gpgURLs {
		u, err := url.Parse(gpgURL)
		if err != nil {
			continue
		}
		domain := u.Host
		keysByDomain[domain] = append(keysByDomain[domain], gpgURL)
	}

	// Add domain-based matches to existing PPA matches
	for domain, sources := range sourcesByDomain {
		keys := keysByDomain[domain]
		if len(keys) == 0 {
			return nil, fmt.Errorf("no key found for domain %s", domain)
		}

		// If multiple keys but one source, that's ambiguous
		if len(keys) > 1 && len(sources) == 1 {
			return nil, fmt.Errorf("ambiguous: multiple keys for domain %s", domain)
		}

		// If one key and any number of sources, use the same key for all
		if len(keys) == 1 {
			for _, source := range sources {
				matches = append(matches, Match{
					GPGURL:  keys[0],
					DebLine: source,
				})
			}
			continue
		}

		// If multiple keys and multiple sources, try path-based matching
		if len(keys) > 1 && len(sources) > 1 {
			pathMatches, err := matchByPath(keys, sources)
			if err != nil {
				return nil, fmt.Errorf("ambiguous: multiple keys and sources for domain %s: %w", domain, err)
			}
			matches = append(matches, pathMatches...)
		}
	}

	if len(matches) == 0 {
		return nil, fmt.Errorf("could not match keys to sources")
	}

	// Sort for deterministic output
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].GPGURL < matches[j].GPGURL
	})

	return matches, nil
}

// matchByPath attempts to match keys to sources by finding common keywords in paths
func matchByPath(keys, sources []string) ([]Match, error) {
	var matches []Match
	matched := make(map[string]bool)

	for _, key := range keys {
		// Extract path components from key URL
		keyURL, err := url.Parse(key)
		if err != nil {
			continue
		}
		keyPath := keyURL.Path

		// Try to find a matching source
		for _, source := range sources {
			if matched[source] {
				continue
			}

			// Extract distribution from deb line
			_, dist, _, err := parseDebLine(source)
			if err != nil {
				continue
			}

			// Check if the distribution name appears in the key path
			// e.g., "jammy" in "stable/ubuntu/jammy.noarmor.gpg"
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(dist) + `\b`).MatchString(keyPath) {
				matches = append(matches, Match{
					GPGURL:  key,
					DebLine: source,
				})
				matched[source] = true
				break
			}
		}
	}

	// Check if all sources were matched
	if len(matches) != len(sources) {
		return nil, fmt.Errorf("could not match all sources (matched %d of %d)", len(matches), len(sources))
	}

	return matches, nil
}

// GenerateKeyPath creates the filesystem path for a key
func GenerateKeyPath(gpgURL, repoName string) (path, format string) {
	// Sanitize repo name for filesystem
	safe := regexp.MustCompile(`[^a-z0-9-]`)
	name := safe.ReplaceAllString(strings.ToLower(repoName), "-")
	name = regexp.MustCompile(`-+`).ReplaceAllString(name, "-")
	name = strings.Trim(name, "-")

	// Determine extension from URL
	ext := ".gpg"
	if strings.HasSuffix(gpgURL, ".asc") {
		ext = ".asc"
		format = "armored"
	} else {
		format = "binary"
	}

	path = filepath.Join("/etc/apt/keyrings", name+ext)
	return path, format
}

// GenerateSourcesEntry creates a deb822 format sources file
func GenerateSourcesEntry(debLine, keyPath string) (entry, filename string) {
	sources, err := parseSources(debLine, SystemInfo{})
	if err != nil || len(sources) != 1 {
		return "", ""
	}
	rendered := sources[0].Render(keyPath)
	if rendered == "" {
		return "", ""
	}

	// Generate filename from key path
	base := filepath.Base(keyPath)
	filename = strings.TrimSuffix(base, filepath.Ext(base)) + ".sources"

	return strings.TrimSuffix(rendered, "\n"), filename
}

// CheckPrivileges returns true if running as root
func CheckPrivileges() bool {
	return os.Geteuid() == 0
}

// CheckDebianSystem returns true if running on Debian or derivative
func CheckDebianSystem() bool {
	// Check for dpkg
	if _, err := os.Stat("/usr/bin/dpkg"); err != nil {
		return false
	}
	// Check for apt
	if _, err := os.Stat("/usr/bin/apt"); err != nil {
		return false
	}
	return true
}

// CheckAptDirectories verifies required APT directories exist
func CheckAptDirectories() error {
	dirs := []string{
		"/etc/apt/keyrings",
		"/etc/apt/sources.list.d",
	}

	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("directory %s does not exist", dir)
			}
			return fmt.Errorf("cannot access %s: %v", dir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
	}

	return nil
}

// CheckConflicts checks if key or sources file already exist
func CheckConflicts(keyPath, sourcesFilename string) (keyExists, sourceExists bool) {
	_, err := os.Stat(keyPath)
	keyExists = err == nil

	sourcesPath := filepath.Join("/etc/apt/sources.list.d", sourcesFilename)
	_, err = os.Stat(sourcesPath)
	sourceExists = err == nil

	return keyExists, sourceExists
}

// FilterSourcesForSystem filters deb sources to prefer those matching the running system
func FilterSourcesForSystem(sources []string, sysInfo *SystemInfo) []string {
	if sysInfo == nil || len(sources) == 0 {
		return sources
	}

	type scoredSource struct {
		source string
		score  int
	}

	scored := make([]scoredSource, 0, len(sources))

	for _, source := range sources {
		score := scoreSource(source, sysInfo)
		// Only include sources with non-negative scores
		if score >= 0 {
			scored = append(scored, scoredSource{source, score})
		}
	}

	// Sort by score (highest first)
	sort.Slice(scored, func(i, j int) bool {
		return scored[i].score > scored[j].score
	})

	// Return sorted sources
	result := make([]string, len(scored))
	for i, s := range scored {
		result[i] = s.source
	}

	return result
}

func isPPASource(debURL string) bool {
	u, err := url.Parse(debURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "ppa.launchpad.net" || host == "ppa.launchpadcontent.net"
}

// scoreSource assigns a score to a deb source based on system match
// Higher score = better match
func scoreSource(source string, sysInfo *SystemInfo) int {
	if sysInfo == nil {
		return -1000
	}
	parsed, err := parseSources(source, *sysInfo)
	if err != nil || len(parsed) == 0 {
		return -1000
	}

	best := -1000
	for _, s := range parsed {
		if sc := scoreParsedSource(s, *sysInfo); sc > best {
			best = sc
		}
	}
	return best
}

func scoreParsedSource(s Source, sys SystemInfo) int {
	score := 0

	dist := strings.ToLower(s.Suite)
	osName := strings.ToLower(sys.OSName)
	arch := strings.ToLower(strings.TrimSpace(sys.Architecture))

	// Check architecture match using exact parsed tokens
	if len(s.Architectures) > 0 && arch != "" {
		if !slices.Contains(s.Architectures, arch) {
			return -1000
		}
		score += 100
	}

	ppa := isPPASource(s.URI)
	allowed := allowedSuites(sys, ppa)

	// Check distribution/codename match
	if idx := slices.Index(allowed, dist); idx == 0 {
		score += 1000 // Exact primary suite match (highest priority)
	} else if idx > 0 {
		score += 500 // Allowed mapped fallback suite (PPA only)
	} else if ppa {
		return -1000 // PPAs allow only exact or explicitly mapped suites
	} else if dist == osName {
		score += 500 // OS name match (ubuntu, debian)
	} else if dist == "stable" || dist == "any" {
		score += 100 // Generic stable/any
	} else {
		return -1000 // Unmatched or unrelated release suite
	}

	hasComp := func(target string) bool {
		for _, c := range s.Components {
			if strings.EqualFold(c, target) {
				return true
			}
		}
		return false
	}

	// Prefer stable over testing/unstable
	if strings.Contains(dist, "stable") && !strings.Contains(dist, "unstable") {
		score += 20
	}
	if hasComp("main") && !strings.Contains(dist, "testing") && !hasComp("testing") {
		score += 10
	}
	if strings.Contains(dist, "testing") || hasComp("testing") {
		score -= 10
	}
	if strings.Contains(dist, "unstable") || hasComp("unstable") {
		score -= 20
	}

	return score
}
