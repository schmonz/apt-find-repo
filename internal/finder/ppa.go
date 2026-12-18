package finder

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var ppaTokenRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// ppaCandidates resolves ref (ppa:OWNER/NAME) via one Launchpad API request and
// pairs the archive's keyserver URL directly with its ppa.launchpadcontent.net
// main source for each suite permitted by allowedSuites(sys, true).
func ppaCandidates(ctx context.Context, fetch Fetch, page, ref string, sys SystemInfo) ([]Candidate, error) {
	owner, name, err := parsePPARef(ref)
	if err != nil {
		return nil, err
	}

	suites := allowedSuites(sys, true)
	if len(suites) == 0 {
		return nil, fmt.Errorf("no allowed Ubuntu suite for %s/%s", sys.OSName, sys.Codename)
	}

	if fetch == nil {
		return nil, fmt.Errorf("fetch function is nil")
	}

	apiURL := fmt.Sprintf("https://api.launchpad.net/1.0/~%s/+archive/ubuntu/%s", owner, name)
	body, err := fetch(ctx, apiURL)
	if err != nil {
		return nil, fmt.Errorf("fetch PPA %s metadata: %w", ref, err)
	}

	var archive struct {
		SigningKeyFingerprint string `json:"signing_key_fingerprint"`
	}
	if err := json.Unmarshal(body, &archive); err != nil {
		return nil, fmt.Errorf("invalid Launchpad JSON for %s: %w", ref, err)
	}

	fp := strings.ToUpper(strings.TrimSpace(archive.SigningKeyFingerprint))
	if len(fp) != 40 || !isValidFingerprint(fp) {
		return nil, fmt.Errorf("PPA %s missing valid 40-hex signing_key_fingerprint", ref)
	}

	keyURL := fmt.Sprintf("https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x%s", fp)
	repoURI := fmt.Sprintf("https://ppa.launchpadcontent.net/%s/%s/ubuntu", owner, name)

	var archs []string
	if arch := strings.ToLower(strings.TrimSpace(sys.Architecture)); arch != "" && validArchRe.MatchString(arch) {
		archs = []string{arch}
	}

	candidates := make([]Candidate, 0, len(suites))
	for i, suite := range suites {
		fallback := ""
		if i > 0 {
			fallback = fmt.Sprintf("LTS fallback from %s to %s", suites[0], suite)
		} else if strings.EqualFold(sys.OSName, "debian") {
			fallback = fmt.Sprintf("mapped from %s %s to Ubuntu %s", strings.ToLower(sys.OSName), strings.ToLower(sys.Codename), suite)
		}

		var candArchs []string
		if len(archs) > 0 {
			candArchs = append([]string(nil), archs...)
		}

		candidates = append(candidates, Candidate{
			Page:        page,
			KeyURL:      keyURL,
			Fingerprint: fp,
			Fallback:    fallback,
			Source: Source{
				URI:           repoURI,
				Suite:         suite,
				Components:    []string{"main"},
				Architectures: candArchs,
			},
		})
	}

	return candidates, nil
}

func parsePPARef(ref string) (owner, name string, err error) {
	if !strings.HasPrefix(ref, "ppa:") {
		return "", "", fmt.Errorf("invalid PPA reference %q", ref)
	}
	rest := strings.TrimPrefix(ref, "ppa:")
	owner, name, ok := strings.Cut(rest, "/")
	if !ok || strings.Contains(name, "/") {
		return "", "", fmt.Errorf("invalid PPA reference %q", ref)
	}
	if !isValidPPAToken(owner) || !isValidPPAToken(name) {
		return "", "", fmt.Errorf("invalid PPA reference %q", ref)
	}
	return owner, name, nil
}

func isValidPPAToken(tok string) bool {
	return ppaTokenRe.MatchString(tok) && !strings.Contains(tok, "..")
}
