//go:build integration

package finder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

type liveCanaryCase struct {
	Name              string     `json:"name"`
	Mode              string     `json:"mode"`
	Query             string     `json:"query"`
	URL               string     `json:"url,omitempty"`
	Target            SystemInfo `json:"target"`
	ExpectedURI       string     `json:"expected_uri,omitempty"`
	ExpectedURIPrefix string     `json:"expected_uri_prefix,omitempty"`
	ExpectedSuite     string     `json:"expected_suite,omitempty"`
	ExpectedPackage   string     `json:"expected_package,omitempty"`
}

type liveCanaryOutcome struct {
	tc     liveCanaryCase
	status string
	detail string
}

// TestLivePPACandidates performs an opt-in Launchpad archive lookup when
// APT_FIND_REPO_LIVE_PPA is set to a ppa:owner/name reference.
func TestLivePPACandidates(t *testing.T) {
	ref := os.Getenv("APT_FIND_REPO_LIVE_PPA")
	if ref == "" {
		t.Skip("set APT_FIND_REPO_LIVE_PPA=ppa:owner/name to run live Launchpad archive lookup")
	}

	sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
	if detected, err := DetectSystem(); err == nil && len(allowedSuites(*detected, true)) > 0 {
		sys = *detected
	}

	candidates, err := ppaCandidates(context.Background(), NewFetch(nil), "https://launchpad.net", ref, sys)
	if err != nil {
		t.Fatalf("ppaCandidates(%q) failed: %v", ref, err)
	}
	if len(candidates) == 0 {
		t.Fatalf("ppaCandidates(%q) returned no candidates", ref)
	}
	for _, cand := range candidates {
		if len(cand.Fingerprint) != 40 || !isValidFingerprint(cand.Fingerprint) {
			t.Fatalf("invalid fingerprint in candidate %+v", cand)
		}
		t.Logf("suite=%s uri=%s key=%s fallback=%q", cand.Source.Suite, cand.Source.URI, cand.KeyURL, cand.Fallback)
	}
}

// TestLiveCanary runs curated real-world discovery probes from
// testdata/live_canary.json when APT_FIND_REPO_LIVE_CANARY=1.
// Set APT_FIND_REPO_CANARY_SEARCH=1 to include advisory no-URL ddgr probes,
// APT_FIND_REPO_CANARY_SEARCH_STRICT=1 to fail on non-rate-limit search errors,
// and APT_FIND_REPO_CANARY_REPORT=<path> to write the Markdown summary table.
func TestLiveCanary(t *testing.T) {
	if os.Getenv("APT_FIND_REPO_LIVE_CANARY") != "1" {
		t.Skip("set APT_FIND_REPO_LIVE_CANARY=1 to run live discovery canary probes")
	}

	data, err := os.ReadFile("../../testdata/live_canary.json")
	if err != nil {
		t.Fatalf("read live canary manifest: %v", err)
	}
	var cases []liveCanaryCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("parse live canary manifest: %v", err)
	}
	if len(cases) == 0 {
		t.Fatal("live canary manifest is empty")
	}

	runSearch := os.Getenv("APT_FIND_REPO_CANARY_SEARCH") == "1"
	strictSearch := os.Getenv("APT_FIND_REPO_CANARY_SEARCH_STRICT") == "1"
	reportPath := strings.TrimSpace(os.Getenv("APT_FIND_REPO_CANARY_REPORT"))

	fetch := NewFetch(nil)
	var outcomes []liveCanaryOutcome
	var passed, urlFailures, searchFailures, rateLimited, skipped int
	searchExecuted := 0

	for _, tc := range cases {
		switch tc.Mode {
		case "url":
			if tc.URL == "" {
				t.Fatalf("case %s: mode=url requires url", tc.Name)
			}
			var logBuf bytes.Buffer
			f := Finder{
				System: tc.Target,
				Fetch:  fetch,
				Verify: NewVerifier(fetch, tc.Target),
				Log:    &logBuf,
			}
			res, err := f.Find(context.Background(), tc.Query, tc.URL)
			if err != nil {
				urlFailures++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "FAIL",
					detail: err.Error(),
				})
				continue
			}
			if mismatch := checkLiveCanaryMatch(tc, res); mismatch != "" {
				urlFailures++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "FAIL",
					detail: mismatch,
				})
				continue
			}
			passed++
			outcomes = append(outcomes, liveCanaryOutcome{
				tc:     tc,
				status: "PASS",
				detail: formatLiveCanaryResult(res),
			})

		case "launchpad":
			var logBuf bytes.Buffer
			lp := NewLaunchpadProvider(fetch)
			f := Finder{
				System: tc.Target,
				Fetch:  fetch,
				Search: lp.Search,
				Verify: NewVerifier(fetch, tc.Target),
				Log:    &logBuf,
			}
			res, err := f.Find(context.Background(), tc.Query, "")
			if err != nil {
				urlFailures++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "FAIL",
					detail: err.Error(),
				})
				continue
			}
			if mismatch := checkLiveCanaryMatch(tc, res); mismatch != "" {
				urlFailures++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "FAIL",
					detail: mismatch,
				})
				continue
			}
			passed++
			outcomes = append(outcomes, liveCanaryOutcome{
				tc:     tc,
				status: "PASS",
				detail: formatLiveCanaryResult(res),
			})

		case "search":
			if !runSearch {
				skipped++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "SKIPPED",
					detail: "set APT_FIND_REPO_CANARY_SEARCH=1 to run",
				})
				continue
			}
			if searchExecuted > 0 {
				time.Sleep(3 * time.Second)
			}
			searchExecuted++

			var logBuf bytes.Buffer
			primarySearch, fallbackSearch, cfgErr := NewConfiguredSearch("auto", nil, &logBuf)
			if cfgErr != nil {
				t.Fatalf("case %s: configure search: %v", tc.Name, cfgErr)
			}
			f := Finder{
				System:         tc.Target,
				Fetch:          fetch,
				Search:         primarySearch,
				FallbackSearch: fallbackSearch,
				Verify:         NewVerifier(fetch, tc.Target),
				Log:            &logBuf,
			}
			res, err := f.Find(context.Background(), tc.Query, "")
			if err != nil {
				if errors.Is(err, errSearchRateLimited) {
					rateLimited++
					outcomes = append(outcomes, liveCanaryOutcome{
						tc:     tc,
						status: "RATE_LIMITED",
						detail: err.Error(),
					})
					continue
				}
				searchFailures++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "FAIL",
					detail: err.Error(),
				})
				continue
			}
			if mismatch := checkLiveCanaryMatch(tc, res); mismatch != "" {
				searchFailures++
				outcomes = append(outcomes, liveCanaryOutcome{
					tc:     tc,
					status: "FAIL",
					detail: mismatch,
				})
				continue
			}
			passed++
			outcomes = append(outcomes, liveCanaryOutcome{
				tc:     tc,
				status: "PASS",
				detail: formatLiveCanaryResult(res),
			})

		default:
			t.Fatalf("case %s: unknown mode %q", tc.Name, tc.Mode)
		}
	}

	report := renderLiveCanaryReport(outcomes, passed, urlFailures, searchFailures, rateLimited, skipped, strictSearch)
	if reportPath != "" {
		if err := os.WriteFile(reportPath, []byte(report), 0o644); err != nil {
			t.Fatalf("write canary report %s: %v", reportPath, err)
		}
	}
	t.Logf("\n%s", report)

	if urlFailures > 0 || (strictSearch && searchFailures > 0) {
		t.Fatalf("live canary failed: url_failures=%d search_failures=%d search_strict=%t", urlFailures, searchFailures, strictSearch)
	}
}

func checkLiveCanaryMatch(tc liveCanaryCase, res Result) string {
	var issues []string
	if tc.ExpectedURI != "" && canonicalSourceURIKey(res.Candidate.Source.URI) != canonicalSourceURIKey(tc.ExpectedURI) {
		issues = append(issues, fmt.Sprintf("uri=%s (want %s)", res.Candidate.Source.URI, tc.ExpectedURI))
	}
	if tc.ExpectedURIPrefix != "" && !strings.HasPrefix(res.Candidate.Source.URI, tc.ExpectedURIPrefix) {
		issues = append(issues, fmt.Sprintf("uri=%s (want prefix %s)", res.Candidate.Source.URI, tc.ExpectedURIPrefix))
	}
	if tc.ExpectedSuite != "" && res.Candidate.Source.Suite != tc.ExpectedSuite {
		issues = append(issues, fmt.Sprintf("suite=%s (want %s)", res.Candidate.Source.Suite, tc.ExpectedSuite))
	}
	if tc.ExpectedPackage != "" && !slices.Contains(res.Packages, tc.ExpectedPackage) {
		issues = append(issues, fmt.Sprintf("packages=%v (want %s)", res.Packages, tc.ExpectedPackage))
	}
	return strings.Join(issues, "; ")
}

func formatLiveCanaryResult(res Result) string {
	return fmt.Sprintf("uri=%s suite=%s packages=%s page=%s",
		res.Candidate.Source.URI,
		res.Candidate.Source.Suite,
		strings.Join(res.Packages, ","),
		res.Candidate.Page,
	)
}

func renderLiveCanaryReport(outcomes []liveCanaryOutcome, passed, urlFailures, searchFailures, rateLimited, skipped int, strictSearch bool) string {
	var b strings.Builder
	b.WriteString("## Live Discovery Canary Report\n\n")
	b.WriteString(fmt.Sprintf("Run at: `%s`\n\n", time.Now().UTC().Format(time.RFC3339)))
	b.WriteString("| Name | Mode | Target | Query | Status | Verified Source / Error | Repro Command |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, out := range outcomes {
		target := fmt.Sprintf("%s/%s/%s", out.tc.Target.OSName, out.tc.Target.Codename, out.tc.Target.Architecture)
		repro := fmt.Sprintf("apt-find-repo -v --dry-run %s", shellQuote(out.tc.Query))
		if out.tc.Mode == "url" {
			repro += " " + shellQuote(out.tc.URL)
		} else if out.tc.Mode == "launchpad" {
			repro = fmt.Sprintf("apt-find-repo -v --dry-run --search launchpad %s", shellQuote(out.tc.Query))
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | `%s` | %s | %s | `%s` |\n",
			mdCell(out.tc.Name),
			mdCell(out.tc.Mode),
			mdCell(target),
			mdCell(out.tc.Query),
			mdCell(out.status),
			mdCell(out.detail),
			mdCell(repro),
		))
	}
	b.WriteString(fmt.Sprintf("\nSummary: total=%d passed=%d url_failed=%d search_failed=%d rate_limited=%d skipped=%d search_strict=%t\n",
		len(outcomes), passed, urlFailures, searchFailures, rateLimited, skipped, strictSearch))
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}
