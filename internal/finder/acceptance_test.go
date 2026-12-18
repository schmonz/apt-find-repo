package finder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type discoveryCase struct {
	Name                  string              `json:"name"`
	Synthetic             bool                `json:"synthetic,omitempty"`
	PageURL               string              `json:"page_url"`
	PageFile              string              `json:"page_file,omitempty"`
	PageHTML              string              `json:"page_html,omitempty"`
	PageSource            string              `json:"page_source,omitempty"`
	Target                SystemInfo          `json:"target"`
	OSRelease             string              `json:"os_release,omitempty"`
	Query                 string              `json:"query"`
	LinkedResponses       map[string]string   `json:"linked_responses,omitempty"`
	SyntheticLinks        map[string]string   `json:"synthetic_links,omitempty"`
	AvailablePackages     map[string][]string `json:"available_packages,omitempty"`
	PackageFiles          map[string]string   `json:"package_files,omitempty"`
	PackagesSource        string              `json:"packages_source,omitempty"`
	EvidenceNote          string              `json:"evidence_note,omitempty"`
	ExpectedURI           string              `json:"expected_uri,omitempty"`
	ExpectedSuite         string              `json:"expected_suite,omitempty"`
	ExpectedKeyURL        string              `json:"expected_key_url,omitempty"`
	ExpectedPackage       string              `json:"expected_package,omitempty"`
	ExpectedError         string              `json:"expected_error,omitempty"`
	ExpectedErrorContains []string            `json:"expected_error_contains,omitempty"`
	ExpectedLogs          []string            `json:"expected_logs,omitempty"`
}

func TestDiscoveryCorpus(t *testing.T) {
	data, err := os.ReadFile("../../testdata/discovery.json")
	if err != nil {
		t.Fatalf("read discovery corpus: %v", err)
	}

	var cases []discoveryCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("parse discovery corpus: %v", err)
	}
	if len(cases) < 12 {
		t.Fatal("incomplete corpus")
	}

	var passed, wrong, missed, unexpectedSuccess int

	for _, tc := range cases {
		if (tc.ExpectedError != "") == (tc.ExpectedURI != "") {
			t.Fatalf("case %s: must set exactly one of expected_error (%q) or expected_uri (%q)", tc.Name, tc.ExpectedError, tc.ExpectedURI)
		}
		sys := tc.Target
		if tc.OSRelease != "" {
			osName, codename, err := parseOSRelease(strings.NewReader(tc.OSRelease))
			if err != nil {
				t.Fatalf("case %s: parse os_release: %v", tc.Name, err)
			}
			if (sys.OSName != "" && sys.OSName != osName) || (sys.Codename != "" && sys.Codename != codename) {
				t.Fatalf("case %s: os_release gave %s/%s, target specifies %s/%s", tc.Name, osName, codename, sys.OSName, sys.Codename)
			}
			sys.OSName = osName
			sys.Codename = codename
		}

		var pageBody []byte
		switch {
		case tc.PageFile != "":
			pageBody = readFixture(t, tc.PageFile)
		case tc.PageHTML != "":
			pageBody = []byte(tc.PageHTML)
		default:
			t.Fatalf("case %s: missing page_file and page_html", tc.Name)
		}

		links := make(map[string][]byte, len(tc.LinkedResponses)+len(tc.SyntheticLinks))
		for rawURL, rel := range tc.LinkedResponses {
			links[rawURL] = readFixture(t, rel)
		}
		for rawURL, body := range tc.SyntheticLinks {
			if _, dup := links[rawURL]; dup {
				t.Fatalf("case %s: synthetic_links duplicates linked_responses URL %s", tc.Name, rawURL)
			}
			links[rawURL] = []byte(body)
		}

		packagesBySource := make(map[string][]string, len(tc.AvailablePackages)+len(tc.PackageFiles))
		for key, pkgs := range tc.AvailablePackages {
			packagesBySource[key] = slices.Clone(pkgs)
		}
		for key, rel := range tc.PackageFiles {
			raw := readFixture(t, rel)
			pkgs, err := parsePackages(bytes.NewReader(raw), sys.Architecture)
			if err != nil {
				t.Fatalf("case %s: parse package file %s: %v", tc.Name, rel, err)
			}
			packagesBySource[key] = append(packagesBySource[key], pkgs...)
		}

		var logBuf bytes.Buffer
		f := Finder{
			System: sys,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == tc.PageURL {
					return pageBody, nil
				}
				if body, ok := links[rawURL]; ok {
					return body, nil
				}
				return nil, fmt.Errorf("unexpected fixture fetch %s", rawURL)
			},
			Search: func(context.Context, string) ([]string, error) {
				t.Fatalf("case %s: Search must not be called for explicit page URL", tc.Name)
				return nil, nil
			},
			Verify: func(_ context.Context, cand Candidate, pattern string) (Result, error) {
				compKey := cand.Source.URI + "|" + cand.Source.Suite + "|" + strings.Join(cand.Source.Components, " ")
				pkgs, ok := packagesBySource[compKey]
				if !ok {
					pkgs = packagesBySource[cand.Source.URI+"|"+cand.Source.Suite]
				}
				matched := matchPackages(pattern, pkgs)
				if len(matched) == 0 {
					available := normalizePackageNames(pkgs)
					sample := available
					more := false
					if len(sample) > maxSamplePackages {
						sample = sample[:maxSamplePackages]
						more = true
					}
					msg := fmt.Sprintf("no packages matching %q (%d available)", pattern, len(available))
					if len(available) > 0 {
						msg = fmt.Sprintf("no packages matching %q (%d available: %s)", pattern, len(available), formatPackageSample(available, maxSamplePackages))
					}
					return Result{}, &verifyError{
						reason:        reasonNoMatch,
						available:     sample,
						availableMore: more,
						err:           errors.New(msg),
					}
				}
				return Result{
					Candidate: cand,
					Key:       Key{Extension: ".gpg", Fingerprint: cand.Fingerprint},
					Packages:  matched,
					Arch:      sys.Architecture,
				}, nil
			},
			Log: &logBuf,
		}

		got, err := f.Find(context.Background(), tc.Query, tc.PageURL)
		logText := strings.TrimSpace(logBuf.String())
		var missingLogs []string
		if tc.ExpectedError != "" && !strings.Contains(logText, "reason=") {
			missingLogs = append(missingLogs, "reason=")
		}
		for _, wantLog := range tc.ExpectedLogs {
			if !strings.Contains(logText, wantLog) {
				missingLogs = append(missingLogs, wantLog)
			}
		}

		var missingErrSubstrings []string
		if tc.ExpectedError != "" && err != nil {
			for _, wantErr := range tc.ExpectedErrorContains {
				if !strings.Contains(err.Error(), wantErr) {
					missingErrSubstrings = append(missingErrSubstrings, wantErr)
				}
			}
		}

		var status string
		switch {
		case tc.ExpectedError != "":
			if err == nil {
				unexpectedSuccess++
				status = "UNEXPECTED_SUCCESS"
			} else if !strings.Contains(err.Error(), tc.ExpectedError) || len(missingErrSubstrings) > 0 {
				wrong++
				status = "WRONG_ERROR"
			} else if len(missingLogs) > 0 {
				wrong++
				status = "MISSING_LOG_REASON"
			} else {
				passed++
				status = "PASS"
			}
		default:
			if err != nil {
				missed++
				status = "MISSED"
			} else if got.Candidate.Source.URI != tc.ExpectedURI ||
				got.Candidate.Source.Suite != tc.ExpectedSuite ||
				got.Candidate.KeyURL != tc.ExpectedKeyURL ||
				!slices.Contains(got.Packages, tc.ExpectedPackage) {
				wrong++
				status = "WRONG_SELECTION"
			} else if len(missingLogs) > 0 {
				wrong++
				status = "MISSING_LOG_REASON"
			} else {
				passed++
				status = "PASS"
			}
		}

		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		logReasons := strings.Join(extractLogReasons(logText), "; ")
		t.Logf("case=%s status=%s target=%s/%s/%s query=%q src=%q pkgs_src=%q uri=%q suite=%q key=%q pkgs=%v want_err=%q err=%q reasons=%q",
			tc.Name, status, sys.OSName, sys.Codename, sys.Architecture, tc.Query,
			tc.PageSource, tc.PackagesSource,
			got.Candidate.Source.URI, got.Candidate.Source.Suite, got.Candidate.KeyURL, got.Packages,
			tc.ExpectedError, errMsg, logReasons)
		if len(missingErrSubstrings) > 0 {
			t.Logf("case=%s missing_error_substrings=%q", tc.Name, missingErrSubstrings)
		}
		if len(missingLogs) > 0 {
			t.Logf("case=%s missing_log_substrings=%q", tc.Name, missingLogs)
		}
		if status != "PASS" && logText != "" {
			t.Logf("case=%s discovery_log:\n%s", tc.Name, logText)
		}
	}

	t.Logf("corpus summary: total=%d passed=%d wrong=%d missed=%d unexpectedSuccess=%d",
		len(cases), passed, wrong, missed, unexpectedSuccess)

	if wrong != 0 || missed != 0 || unexpectedSuccess != 0 {
		t.Fatalf("wrong=%d missed=%d unexpected=%d", wrong, missed, unexpectedSuccess)
	}
}

func extractLogReasons(logText string) []string {
	if logText == "" {
		return nil
	}
	var reasons []string
	for _, line := range strings.Split(logText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, after, ok := strings.Cut(line, "reason="); ok {
			reasons = append(reasons, after)
		} else {
			reasons = append(reasons, line)
		}
	}
	return reasons
}

type loopbackOnlyTransport struct {
	base http.RoundTripper
}

func (rt loopbackOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := strings.ToLower(req.URL.Hostname())
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("blocked non-loopback request to %s", req.URL)
		}
	}
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func TestVerifiedDiscovery(t *testing.T) {
	fixtureRoot := "../../testdata/apt"
	keyAsc, err := os.ReadFile(filepath.Join(fixtureRoot, "key.asc"))
	if err != nil {
		t.Fatal(err)
	}
	repoFS := http.FileServer(http.Dir(filepath.Join(fixtureRoot, "repo")))

	var srvURL string
	mux := http.NewServeMux()
	mux.Handle("/repo/", http.StripPrefix("/repo/", repoFS))
	mux.HandleFunc("/altered/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/altered/")
		if rel == "dists/noble/extras/binary-arm64/Packages" {
			data, err := os.ReadFile(filepath.Join(fixtureRoot, "repo", rel))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			altered := bytes.Replace(data, []byte("Version: 1.0.0"), []byte("Version: 9.9.9"), 1)
			if bytes.Equal(altered, data) {
				t.Errorf("altered fixture had no effect for %s", rel)
				http.Error(w, "fixture alteration had no effect", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(altered)
			return
		}
		http.StripPrefix("/altered/", repoFS).ServeHTTP(w, r)
	})
	mux.HandleFunc("/key.asc", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(keyAsc)
	})
	writeDocs := func(w http.ResponseWriter, repoPath string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><section><pre>
curl -fsSL %s/key.asc -o /etc/apt/keyrings/demo.asc
echo "deb [signed-by=/etc/apt/keyrings/demo.asc] %s%s noble main extras" | sudo tee /etc/apt/sources.list.d/demo.list
</pre></section></body></html>`, srvURL, srvURL, repoPath)
	}
	mux.HandleFunc("/docs", func(w http.ResponseWriter, r *http.Request) {
		writeDocs(w, "/repo")
	})
	mux.HandleFunc("/docs-altered", func(w http.ResponseWriter, r *http.Request) {
		writeDocs(w, "/altered")
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	client := &http.Client{
		Transport: loopbackOnlyTransport{base: srv.Client().Transport},
	}
	fetch := NewFetch(client)

	t.Run("arm64-succeeds", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "arm64"}
		f := Finder{
			System: sys,
			Fetch:  fetch,
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit page URL")
				return nil, nil
			},
			Verify: NewVerifier(fetch, sys),
		}

		res, err := f.Find(ctx, "demo-arm", srv.URL+"/docs")
		if err != nil {
			t.Fatalf("Find failed: %v", err)
		}
		if res.Candidate.Source.URI != srv.URL+"/repo" || res.Candidate.Source.Suite != "noble" {
			t.Fatalf("unexpected source: %+v", res.Candidate.Source)
		}
		if res.Candidate.KeyURL != srv.URL+"/key.asc" {
			t.Fatalf("unexpected key URL: %s", res.Candidate.KeyURL)
		}
		if res.Key.Fingerprint != fixtureKeyFPR || res.Key.Extension != ".asc" {
			t.Fatalf("unexpected key metadata: fpr=%s ext=%s", res.Key.Fingerprint, res.Key.Extension)
		}
		if res.Arch != "arm64" || !slices.Equal(res.Packages, []string{"demo-arm"}) {
			t.Fatalf("unexpected match: arch=%s packages=%v", res.Arch, res.Packages)
		}
	})

	t.Run("amd64-fails", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
		f := Finder{
			System: sys,
			Fetch:  fetch,
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit page URL")
				return nil, nil
			},
			Verify: NewVerifier(fetch, sys),
		}

		res, err := f.Find(ctx, "demo-arm", srv.URL+"/docs")
		if err == nil {
			t.Fatalf("expected failure for demo-arm on amd64, got %+v", res)
		}
		if !strings.Contains(err.Error(), reasonNoMatch) {
			t.Fatalf("expected %q error, got: %v", reasonNoMatch, err)
		}
	})

	t.Run("altered-index-fails", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "arm64"}
		f := Finder{
			System: sys,
			Fetch:  fetch,
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit page URL")
				return nil, nil
			},
			Verify: NewVerifier(fetch, sys),
		}

		res, err := f.Find(ctx, "demo-arm", srv.URL+"/docs-altered")
		if err == nil {
			t.Fatalf("expected failure for altered index, got %+v", res)
		}
		if !strings.Contains(err.Error(), reasonAPTFail) {
			t.Fatalf("expected %q error, got: %v", reasonAPTFail, err)
		}
	})

	t.Run("rejects-non-loopback", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := fetch(ctx, "https://example.invalid/repo"); err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("expected non-loopback rejection, got: %v", err)
		}
	})
}
