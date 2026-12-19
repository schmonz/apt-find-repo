package finder

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
)

// Candidate represents one paired signing key and structured APT source from a page.
type Candidate struct {
	Page        string
	ListURL     string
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
	if signedBy == ambiguousSignedBy {
		return "", false
	}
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

const (
	rankNative = iota
	rankGeneric
	rankFallback
)

var prereleaseChannelTokens = map[string]bool{
	"alpha":        true,
	"beta":         true,
	"canary":       true,
	"candidate":    true,
	"daily":        true,
	"dev":          true,
	"devel":        true,
	"edge":         true,
	"experimental": true,
	"insider":      true,
	"insiders":     true,
	"mainline":     true,
	"next":         true,
	"nightly":      true,
	"pre-release":  true,
	"prerelease":   true,
	"preview":      true,
	"rc":           true,
	"snapshot":     true,
	"staging":      true,
	"testing":      true,
	"unstable":     true,
}

type rejectedCandidate struct {
	Candidate Candidate
	Reason    string
}

func prereleaseTokensFromSegment(seg string, add func(string)) {
	lower := strings.ToLower(strings.TrimSpace(seg))
	if lower == "" {
		return
	}
	for _, piece := range strings.Split(lower, "_") {
		if piece == "pre-release" || strings.Contains(piece, "-pre-release-") ||
			strings.HasPrefix(piece, "pre-release-") || strings.HasSuffix(piece, "-pre-release") {
			add("pre-release")
			break
		}
	}
	parts := strings.FieldsFunc(lower, func(r rune) bool {
		return r == '-' || r == '_'
	})
	for i, tok := range parts {
		if tok == "" {
			continue
		}
		if tok == "next" {
			// Match standalone "next" or trailing "-next"/"_next" suffix, not compound names like "my-next-app".
			if len(parts) == 1 || i == len(parts)-1 {
				add(tok)
			}
			continue
		}
		if prereleaseChannelTokens[tok] {
			add(tok)
		}
	}
}

func prereleaseTokensFromHost(hostname string, add func(string)) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if host == "" {
		return
	}
	labels := strings.Split(host, ".")
	// Exclude the final TLD label so domains like example.dev do not match "dev".
	if len(labels) > 1 {
		labels = labels[:len(labels)-1]
	}
	for _, label := range labels {
		prereleaseTokensFromSegment(label, add)
	}
}

func prereleaseTokensFromPath(p string, add func(string)) {
	for _, seg := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool {
		return r == '/' || r == ':'
	}) {
		prereleaseTokensFromSegment(seg, add)
	}
}

func prereleaseTokensFromURL(rawURL string) map[string]bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil
	}
	var allowed map[string]bool
	add := func(tok string) {
		if prereleaseChannelTokens[tok] {
			if allowed == nil {
				allowed = make(map[string]bool)
			}
			allowed[tok] = true
		}
	}
	prereleaseTokensFromHost(u.Hostname(), add)
	prereleaseTokensFromPath(u.Path, add)
	return allowed
}

func pathChannelTokens(p string) []string {
	var tokens []string
	for _, tok := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == ':'
	}) {
		if tok != "" {
			tokens = append(tokens, tok)
		}
	}
	return tokens
}

func candidatePrereleaseTokens(c Candidate, sys SystemInfo) []string {
	var found []string
	add := func(tok string) {
		if prereleaseChannelTokens[tok] && !slices.Contains(found, tok) {
			found = append(found, tok)
		}
	}
	if u, err := url.Parse(c.Source.URI); err == nil {
		prereleaseTokensFromHost(u.Hostname(), add)
		prereleaseTokensFromPath(u.Path, add)
	}
	if c.Source.Suite != "" && !strings.EqualFold(c.Source.Suite, sys.Codename) {
		prereleaseTokensFromPath(c.Source.Suite, add)
	}
	for _, comp := range c.Source.Components {
		prereleaseTokensFromPath(comp, add)
	}
	return found
}

func isCompatibleFlatSuite(dist string, allowed []string) bool {
	trimmed := strings.Trim(dist, "/")
	if trimmed == "" || trimmed == "." {
		return true
	}
	for _, tok := range pathChannelTokens(trimmed) {
		if isKnownReleaseCodename(tok) && !slices.Contains(allowed, tok) {
			return false
		}
	}
	return true
}

func isKnownReleaseCodename(tok string) bool {
	tok = strings.ToLower(tok)
	if IsUbuntuLTS(tok) || GetNearestPastLTS(tok) != "" {
		return true
	}
	if _, ok := debianToUbuntu[tok]; ok {
		return true
	}
	switch tok {
	case "wheezy", "jessie", "forky", "duke", "sid":
		return true
	}
	return false
}

func hasIncompatiblePathCodename(rawURI string, allowed []string) bool {
	u, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	for _, tok := range pathChannelTokens(u.Path) {
		if isKnownReleaseCodename(tok) && !slices.Contains(allowed, tok) {
			return true
		}
	}
	return false
}

// classifyCandidate validates a candidate against sys and prerelease rules,
// returning its ranking tier (native, generic, fallback) and any fallback label.
func classifyCandidate(c Candidate, sys SystemInfo, allowedPrerelease map[string]bool) (tier int, fallback string, ok bool, reason string) {
	if err := validateSourceURI(c.Source.URI); err != nil {
		return 0, "", false, "invalid source"
	}
	if err := validateSourceSuiteAndComponents(c.Source.Suite, c.Source.Components); err != nil {
		return 0, "", false, "invalid source"
	}
	archs, err := normalizeArchitectures(c.Source.Architectures)
	if err != nil {
		return 0, "", false, "invalid source"
	}

	sysArch := strings.ToLower(strings.TrimSpace(sys.Architecture))
	if len(archs) > 0 && sysArch != "" && !slices.Contains(archs, sysArch) {
		return 0, "", false, "incompatible architecture"
	}

	for _, tok := range candidatePrereleaseTokens(c, sys) {
		if !allowedPrerelease[tok] {
			return 0, "", false, "prerelease channel excluded: " + tok
		}
	}

	dist := strings.ToLower(c.Source.Suite)
	osName := strings.ToLower(sys.OSName)
	codename := strings.ToLower(sys.Codename)
	ppa := isPPASource(c.Source.URI)
	allowed := allowedSuites(sys, ppa)
	fallback = c.Fallback

	if fallback != "" {
		if !slices.Contains(allowed, dist) {
			return 0, "", false, "incompatible fallback suite"
		}
		return rankFallback, fallback, true, ""
	}

	if idx := slices.Index(allowed, dist); idx == 0 {
		if ppa && osName == "debian" {
			return rankFallback, fmt.Sprintf("mapped from %s %s to Ubuntu %s", osName, codename, dist), true, ""
		}
		return rankNative, "", true, ""
	} else if idx > 0 {
		return rankFallback, fmt.Sprintf("LTS fallback from %s to %s", allowed[0], dist), true, ""
	}

	if ppa {
		return 0, "", false, "incompatible PPA suite"
	}
	if isNativeSuffixedSuite(dist, codename) {
		return rankNative, "", true, ""
	}
	if dist == osName || dist == "stable" || dist == "any" || dist == "any-version" || isVendorHostSuite(dist, c.Source.URI) {
		if hasIncompatiblePathCodename(c.Source.URI, allowed) {
			return 0, "", false, "incompatible release suite"
		}
		return rankGeneric, "", true, ""
	}
	if dist == "/" || dist == "./" || (strings.HasSuffix(dist, "/") && isCompatibleFlatSuite(dist, allowed)) {
		if hasIncompatiblePathCodename(c.Source.URI, allowed) {
			return 0, "", false, "incompatible release suite"
		}
		return rankGeneric, "", true, ""
	}
	if isUniversalVendorListFallback(c, dist) {
		return rankFallback, fmt.Sprintf("vendor-specified suite %s (on %s %s)", dist, osName, codename), true, ""
	}
	return 0, "", false, "incompatible release suite"
}

func isUniversalVendorListFallback(c Candidate, dist string) bool {
	if strings.TrimSpace(c.ListURL) == "" || !IsUbuntuLTS(dist) {
		return false
	}
	for _, raw := range []string{c.ListURL, c.Source.URI, c.KeyURL, c.Page} {
		if urlHasDistroOrCodename(raw) {
			return false
		}
	}
	return true
}

func urlHasDistroOrCodename(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	for _, tok := range pathChannelTokens(u.Path) {
		if tok == "ubuntu" || tok == "debian" || isKnownReleaseCodename(tok) {
			return true
		}
	}
	return false
}

func isNativeSuffixedSuite(dist, native string) bool {
	if native == "" || !strings.HasPrefix(dist, native+"-") {
		return false
	}
	suffix := dist[len(native)+1:]
	if suffix == "" {
		return false
	}
	hasPrerelease := false
	prereleaseTokensFromSegment(suffix, func(string) {
		hasPrerelease = true
	})
	return !hasPrerelease
}

var genericHostLabels = map[string]bool{
	"apt":       true,
	"archive":   true,
	"cdn":       true,
	"deb":       true,
	"dl":        true,
	"download":  true,
	"downloads": true,
	"linux":     true,
	"mirror":    true,
	"mirrors":   true,
	"packages":  true,
	"pkg":       true,
	"pkgs":      true,
	"ppa":       true,
	"repo":      true,
	"repos":     true,
	"s3":        true,
	"security":  true,
	"static":    true,
	"updates":   true,
	"www":       true,
}

func isVendorHostSuite(dist, rawURI string) bool {
	if dist == "" || strings.Contains(dist, "/") || isKnownReleaseCodename(dist) || genericHostLabels[dist] {
		return false
	}
	hasPrerelease := false
	prereleaseTokensFromSegment(dist, func(string) {
		hasPrerelease = true
	})
	if hasPrerelease {
		return false
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	// Exclude the final TLD label.
	for _, label := range labels[:len(labels)-1] {
		if label == dist {
			return true
		}
	}
	return false
}

// rankCandidates filters out incompatible or disallowed prerelease candidates and
// orders survivors by native, generic, and labeled fallback, preserving encounter order for ties.
func rankCandidates(candidates []Candidate, sys SystemInfo, allowedPrerelease map[string]bool) ([]Candidate, []rejectedCandidate) {
	type rankedCandidate struct {
		cand Candidate
		tier int
	}
	var kept []rankedCandidate
	var rejected []rejectedCandidate
	for _, c := range candidates {
		tier, fallback, ok, reason := classifyCandidate(c, sys, allowedPrerelease)
		if !ok {
			rejected = append(rejected, rejectedCandidate{Candidate: c, Reason: reason})
			continue
		}
		if fallback != "" {
			c.Fallback = fallback
		}
		kept = append(kept, rankedCandidate{cand: c, tier: tier})
	}
	slices.SortStableFunc(kept, func(a, b rankedCandidate) int {
		if a.tier < b.tier {
			return -1
		}
		if a.tier > b.tier {
			return 1
		}
		return 0
	})
	out := make([]Candidate, len(kept))
	for i, k := range kept {
		out[i] = k.cand
	}
	return out, rejected
}

// CheckPrivileges returns true if running as root
func CheckPrivileges() bool {
	return os.Geteuid() == 0
}

func isPPASource(debURL string) bool {
	u, err := url.Parse(debURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "ppa.launchpad.net" || host == "ppa.launchpadcontent.net"
}
