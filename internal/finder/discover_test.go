package finder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFindNext(t *testing.T) {
	ubuntuJammy := SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"}
	ubuntuNoble := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
	ubuntuQuesting := SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "amd64"}

	t.Run("synthetic-zoom-equal-rank-retries-second-source", func(t *testing.T) {
		origZoom := readFixture(t, "webpages/zoom-unofficial.html")
		// Keep testdata/webpages/zoom-unofficial.html unchanged; rewrite both suites to "any" in memory.
		syntheticZoom := bytes.ReplaceAll(origZoom, []byte("jammy main"), []byte("any main"))
		if bytes.Equal(origZoom, syntheticZoom) {
			t.Fatal("expected synthetic Zoom fixture to differ from original")
		}

		var tried []string
		var logBuf bytes.Buffer
		f := Finder{
			System: ubuntuJammy,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://mirror.test/docs" {
					return syntheticZoom, nil
				}
				return nil, fmt.Errorf("unexpected fetch %s", rawURL)
			},
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit URL")
				return nil, nil
			},
			Verify: func(_ context.Context, cand Candidate, pattern string) (Result, error) {
				if pattern != "rstudio*" {
					t.Fatalf("pattern = %q, want rstudio*", pattern)
				}
				switch cand.Source.URI {
				case "https://mirror.mwt.me/zoom/deb":
					tried = append(tried, "zoom")
					return Result{}, errPackageNotFound
				case "https://mirror.mwt.me/rstudio/deb/jammy":
					tried = append(tried, "rstudio")
					return Result{
						Candidate: cand,
						Key:       Key{Data: []byte("key"), Extension: ".asc", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567"},
						Packages:  []string{"rstudio"},
					}, nil
				default:
					t.Fatalf("unexpected candidate %+v", cand)
					return Result{}, nil
				}
			},
			Log: &logBuf,
		}

		got, err := f.Find(context.Background(), "rstudio*", "https://mirror.test/docs")
		if err != nil || !slices.Equal(tried, []string{"zoom", "rstudio"}) || !slices.Equal(got.Packages, []string{"rstudio"}) {
			t.Fatal(tried, got, err)
		}
		if got.Candidate.KeyURL != "https://mirror.mwt.me/zoom/gpgkey" {
			t.Fatal(got)
		}
		if got.Arch != "amd64" {
			t.Fatalf("got.Arch = %q, want amd64", got.Arch)
		}
		if !strings.Contains(logBuf.String(), "https://mirror.mwt.me/zoom/deb") {
			t.Fatalf("expected failure log for zoom source, got:\n%s", logBuf.String())
		}
	})

	t.Run("stale-inline-broken-script-duplicate-bad-key-empty-native-and-working-second-ppa", func(t *testing.T) {
		const fp = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		pageHTML := `<html><body>
			<section id="stale">
				<pre>curl -fsSL https://stale.test/key.gpg -o /etc/apt/keyrings/stale.gpg
echo "deb [signed-by=/etc/apt/keyrings/stale.gpg] https://stale.test/apt noble main"</pre>
			</section>
			<section id="dup">
				<pre>curl -fsSL https://stale.test/key.gpg -o /etc/apt/keyrings/stale.gpg
echo "deb [signed-by=/etc/apt/keyrings/stale.gpg] https://stale.test/apt noble main"</pre>
			</section>
			<section id="badkey">
				<pre>curl -fsSL https://badkey.test/key.gpg -o /etc/apt/keyrings/badkey.gpg
echo "deb [signed-by=/etc/apt/keyrings/badkey.gpg] https://badkey.test/apt noble main"</pre>
			</section>
			<section id="script">
				<pre>curl -fsSL https://broken.test/install.sh | sh</pre>
			</section>
			<section id="ppas">
				<pre>sudo add-apt-repository ppa:broken/one
sudo add-apt-repository ppa:working/two</pre>
			</section>
		</body></html>`

		var tried []string
		var logBuf bytes.Buffer
		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				switch rawURL {
				case "https://docs.test/app":
					return []byte(pageHTML), nil
				case "https://broken.test/install.sh":
					return nil, errors.New("HTTP 500")
				case "https://api.launchpad.net/1.0/~broken/+archive/ubuntu/one":
					return nil, errors.New("HTTP 404")
				case "https://api.launchpad.net/1.0/~working/+archive/ubuntu/two":
					return []byte(`{"signing_key_fingerprint":"` + fp + `"}`), nil
				default:
					return nil, fmt.Errorf("unexpected fetch %s", rawURL)
				}
			},
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit URL")
				return nil, nil
			},
			Verify: func(_ context.Context, cand Candidate, pattern string) (Result, error) {
				tried = append(tried, cand.Source.URI)
				switch cand.Source.URI {
				case "https://stale.test/apt":
					return Result{}, errPackageNotFound
				case "https://badkey.test/apt":
					return Result{}, errors.New("bad key: invalid armor")
				case "https://ppa.launchpadcontent.net/working/two/ubuntu":
					if cand.Fingerprint != fp {
						t.Fatalf("lost PPA fingerprint: %+v", cand)
					}
					if cand.KeyURL != "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x"+fp {
						t.Fatalf("unexpected PPA key URL: %+v", cand)
					}
					return Result{
						Candidate: cand,
						Key:       Key{Data: []byte("ppa-key"), Extension: ".asc", Fingerprint: fp},
						Packages:  []string{"app"},
					}, nil
				default:
					return Result{}, fmt.Errorf("unexpected verify %+v", cand)
				}
			},
			Log: &logBuf,
		}

		got, err := f.Find(context.Background(), "app*", "https://docs.test/app")
		if err != nil {
			t.Fatalf("Find failed: %v\nlog:\n%s", err, logBuf.String())
		}
		wantTried := []string{
			"https://stale.test/apt",
			"https://badkey.test/apt",
			"https://ppa.launchpadcontent.net/working/two/ubuntu",
		}
		if !slices.Equal(tried, wantTried) {
			t.Fatalf("tried = %v, want %v", tried, wantTried)
		}
		if got.Candidate.Fingerprint != fp || !slices.Equal(got.Packages, []string{"app"}) {
			t.Fatalf("unexpected result: %+v", got)
		}
	})

	t.Run("search-order-stops-after-success-with-no-later-requests", func(t *testing.T) {
		page1 := `<pre>curl -fsSL https://p1.test/key.gpg -o /etc/apt/keyrings/p1.gpg
echo "deb [signed-by=/etc/apt/keyrings/p1.gpg] https://p1.test/apt noble main"
curl -fsSL https://p1-second.test/key.gpg -o /etc/apt/keyrings/p1s.gpg
echo "deb [signed-by=/etc/apt/keyrings/p1s.gpg] https://p1-second.test/apt noble main"</pre>`
		var fetches []string
		var verified []string
		f := Finder{
			System: ubuntuNoble,
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://p1.test/docs", "https://p2.test/docs"}, nil
			},
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				fetches = append(fetches, rawURL)
				if rawURL == "https://p1.test/docs" {
					return []byte(page1), nil
				}
				t.Fatalf("unexpected fetch after success: %s", rawURL)
				return nil, nil
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				verified = append(verified, cand.Source.URI)
				if cand.Source.URI == "https://p1.test/apt" {
					return Result{Candidate: cand, Packages: []string{"demo"}}, nil
				}
				t.Fatalf("unexpected verify after success: %s", cand.Source.URI)
				return Result{}, nil
			},
		}

		got, err := f.Find(context.Background(), "demo*", "")
		if err != nil {
			t.Fatalf("Find failed: %v", err)
		}
		if !slices.Equal(fetches, []string{"https://p1.test/docs"}) {
			t.Fatalf("fetches = %v", fetches)
		}
		if !slices.Equal(verified, []string{"https://p1.test/apt"}) {
			t.Fatalf("verified = %v", verified)
		}
		if got.Arch != "amd64" {
			t.Fatalf("got.Arch = %q, want amd64", got.Arch)
		}
	})

	t.Run("one-script-level-and-one-list-level-only", func(t *testing.T) {
		pageHTML := `<pre><a href="https://vendor.test/install.sh">install</a></pre>`
		scriptText := strings.Join([]string{
			`#!/bin/sh`,
			`curl -fsSL https://vendor.test/key.gpg -o /etc/apt/keyrings/v.gpg`,
			`curl -fsSL https://vendor.test/repo.list -o /etc/apt/sources.list.d/v.list`,
			`curl -fsSL https://vendor.test/nested.sh | sh`,
		}, "\n")
		listText := strings.Join([]string{
			`deb [signed-by=/etc/apt/keyrings/v.gpg] https://vendor.test/apt noble main`,
			`curl -fsSL https://vendor.test/nested.list -o /etc/apt/sources.list.d/nested.list`,
		}, "\n")

		var fetched []string
		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				fetched = append(fetched, rawURL)
				switch rawURL {
				case "https://vendor.test/docs":
					return []byte(pageHTML), nil
				case "https://vendor.test/install.sh":
					return []byte(scriptText), nil
				case "https://vendor.test/repo.list":
					return []byte(listText), nil
				default:
					t.Fatalf("followed beyond 1 script / 1 list level: %s", rawURL)
					return nil, nil
				}
			},
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit URL")
				return nil, nil
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				return Result{Candidate: cand, Packages: []string{"vendor-pkg"}}, nil
			},
		}

		got, err := f.Find(context.Background(), "vendor*", "https://vendor.test/docs")
		if err != nil {
			t.Fatalf("Find failed: %v", err)
		}
		if got.Candidate.Source.URI != "https://vendor.test/apt" || got.Candidate.KeyURL != "https://vendor.test/key.gpg" {
			t.Fatalf("unexpected candidate: %+v", got.Candidate)
		}
		if slices.Contains(fetched, "https://vendor.test/nested.sh") || slices.Contains(fetched, "https://vendor.test/nested.list") {
			t.Fatalf("unexpected nested fetches: %v", fetched)
		}
	})

	t.Run("ranks-native-generic-fallback-with-encounter-tie-break", func(t *testing.T) {
		const fp = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
		pageHTML := `<html><body>
			<section><pre>curl -fsSL https://gen1.test/key.gpg -o /etc/apt/keyrings/g1.gpg
echo "deb [signed-by=/etc/apt/keyrings/g1.gpg] https://gen1.test/apt any main"</pre></section>
			<section><pre>sudo add-apt-repository ppa:demo/pkg</pre></section>
			<section><pre>curl -fsSL https://nat1.test/key.gpg -o /etc/apt/keyrings/n1.gpg
echo "deb [signed-by=/etc/apt/keyrings/n1.gpg] https://nat1.test/apt questing main"</pre></section>
			<section><pre>curl -fsSL https://gen2.test/key.gpg -o /etc/apt/keyrings/g2.gpg
echo "deb [signed-by=/etc/apt/keyrings/g2.gpg] https://gen2.test/apt stable main"</pre></section>
		</body></html>`

		var order []string
		f := Finder{
			System: ubuntuQuesting,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				switch rawURL {
				case "https://rank.test/docs":
					return []byte(pageHTML), nil
				case "https://api.launchpad.net/1.0/~demo/+archive/ubuntu/pkg":
					return []byte(`{"signing_key_fingerprint":"` + fp + `"}`), nil
				default:
					return nil, fmt.Errorf("unexpected fetch %s", rawURL)
				}
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				order = append(order, cand.Source.URI+"@"+cand.Source.Suite)
				if cand.Fallback != "" {
					return Result{Candidate: cand, Packages: []string{"demo"}}, nil
				}
				return Result{}, errPackageNotFound
			},
		}

		got, err := f.Find(context.Background(), "demo*", "https://rank.test/docs")
		if err != nil {
			t.Fatalf("Find failed: %v", err)
		}
		wantOrder := []string{
			"https://ppa.launchpadcontent.net/demo/pkg/ubuntu@questing",
			"https://nat1.test/apt@questing",
			"https://gen1.test/apt@any",
			"https://gen2.test/apt@stable",
			"https://ppa.launchpadcontent.net/demo/pkg/ubuntu@noble",
		}
		if !slices.Equal(order, wantOrder) {
			t.Fatalf("order = %v, want %v", order, wantOrder)
		}
		if !strings.Contains(got.Candidate.Fallback, "noble") {
			t.Fatalf("expected labeled fallback, got %+v", got.Candidate)
		}
	})

	t.Run("prerelease-excluded-by-default-and-allowed-only-for-matching-explicit-url-token", func(t *testing.T) {
		braveHTML := readFixture(t, "webpages/brave-official.html")
		lists := map[string][]byte{
			"https://brave-browser-apt-release.s3.brave.com/brave-browser.sources": readFixture(t, "lists/brave-release.sources"),
			"https://brave-browser-apt-beta.s3.brave.com/brave-browser.sources":    readFixture(t, "lists/brave-beta.sources"),
			"https://brave-browser-apt-nightly.s3.brave.com/brave-browser.sources": readFixture(t, "lists/brave-nightly.sources"),
		}
		fetch := func(_ context.Context, rawURL string) ([]byte, error) {
			if rawURL == "https://brave.com/linux/" || rawURL == "https://brave.com/linux/beta/" {
				return braveHTML, nil
			}
			if body, ok := lists[rawURL]; ok {
				return body, nil
			}
			return nil, fmt.Errorf("unexpected fetch %s", rawURL)
		}

		var defaultTried []string
		fDefault := Finder{
			System: ubuntuNoble,
			Fetch:  fetch,
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				defaultTried = append(defaultTried, cand.Source.URI)
				return Result{}, errPackageNotFound
			},
		}
		_, err := fDefault.Find(context.Background(), "brave*", "https://brave.com/linux/")
		if err == nil {
			t.Fatal("expected exhaustion")
		}
		if !slices.Equal(defaultTried, []string{"https://brave-browser-apt-release.s3.brave.com"}) {
			t.Fatalf("defaultTried = %v, want only release", defaultTried)
		}

		var betaTried []string
		fBeta := Finder{
			System: ubuntuNoble,
			Fetch:  fetch,
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				betaTried = append(betaTried, cand.Source.URI)
				return Result{}, errPackageNotFound
			},
		}
		_, err = fBeta.Find(context.Background(), "brave*", "https://brave.com/linux/beta/")
		if err == nil {
			t.Fatal("expected exhaustion")
		}
		wantBeta := []string{
			"https://brave-browser-apt-release.s3.brave.com",
			"https://brave-browser-apt-beta.s3.brave.com",
		}
		if !slices.Equal(betaTried, wantBeta) {
			t.Fatalf("betaTried = %v, want %v (nightly must stay excluded)", betaTried, wantBeta)
		}
	})
}

func TestFindFailure(t *testing.T) {
	ubuntuNoble := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}

	t.Run("exhaustion-reports-pattern-counts-reasons-and-verbose-hint", func(t *testing.T) {
		pageHTML := `<html><body>
			<section><pre>curl -fsSL https://a.test/key.gpg -o /etc/apt/keyrings/a.gpg
echo "deb [signed-by=/etc/apt/keyrings/a.gpg] https://a.test/apt noble main"</pre></section>
			<section><pre>curl -fsSL https://b.test/key.gpg -o /etc/apt/keyrings/b.gpg
echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://b.test/apt noble main"</pre></section>
			<section><pre>deb https://placeholder.test/apt YOUR_UBUNTU_VERSION_HERE main</pre></section>
		</body></html>`

		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://docs.test/demo" {
					return []byte(pageHTML), nil
				}
				return nil, fmt.Errorf("unexpected fetch %s", rawURL)
			},
			Search: func(context.Context, string) ([]string, error) {
				t.Fatal("Search must not be called for explicit URL")
				return nil, nil
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				if cand.Source.URI == "https://a.test/apt" {
					return Result{}, errPackageNotFound
				}
				return Result{}, &verifyError{reason: reasonBadKey, err: errors.New("corrupt key")}
			},
		}

		_, err := f.Find(context.Background(), "demo*", "https://docs.test/demo")
		if err == nil || !strings.Contains(err.Error(), "2 sources") || !strings.Contains(err.Error(), "demo*") {
			t.Fatal(err)
		}
		for _, want := range []string{"1 page", "confirmed misses: 1", "verification failures: 1", "bad key: 1", "no matching package: 1", "-v"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("caps-linked-docs-at-8-and-candidates-at-32-per-page", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("<html><body>")
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&sb, `<section><pre>curl -fsSL https://l%d.test/key.gpg -o /etc/apt/keyrings/l%d.gpg
curl -fsSL https://l%d.test/repo.list -o /etc/apt/sources.list.d/l%d.list</pre></section>`, i, i, i, i)
		}
		for i := 0; i < 35; i++ {
			fmt.Fprintf(&sb, `<section><pre>curl -fsSL https://c%d.test/key.gpg -o /etc/apt/keyrings/c%d.gpg
echo "deb [signed-by=/etc/apt/keyrings/c%d.gpg] https://c%d.test/apt noble main"</pre></section>`, i, i, i, i)
		}
		sb.WriteString("</body></html>")

		var linkedFetches int
		var verifyCalls int
		var logBuf bytes.Buffer
		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://budget.test/docs" {
					return []byte(sb.String()), nil
				}
				linkedFetches++
				return []byte("deb https://broken-list.test/apt noble main\n"), nil
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				verifyCalls++
				return Result{}, errPackageNotFound
			},
			Log: &logBuf,
		}

		_, err := f.Find(context.Background(), "missing*", "https://budget.test/docs")
		if err == nil {
			t.Fatal("expected exhaustion")
		}
		if linkedFetches != 8 {
			t.Fatalf("linkedFetches = %d, want 8", linkedFetches)
		}
		if verifyCalls != 32 {
			t.Fatalf("verifyCalls = %d, want 32", verifyCalls)
		}
		if !strings.Contains(logBuf.String(), "skipped") {
			t.Fatalf("expected skipped work log, got:\n%s", logBuf.String())
		}
		for _, want := range []string{"linked document limit reached: 2", "candidate limit reached:"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("exhaustion error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("caps-ppa-lookups-at-8-per-page", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("<html><body>")
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&sb, "<section><pre>sudo add-apt-repository ppa:owner%d/repo%d</pre></section>", i, i)
		}
		sb.WriteString("</body></html>")

		var ppaFetches int
		var logBuf bytes.Buffer
		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://ppa-budget.test/docs" {
					return []byte(sb.String()), nil
				}
				if strings.HasPrefix(rawURL, "https://api.launchpad.net/") {
					ppaFetches++
					return nil, errors.New("HTTP 404")
				}
				return nil, fmt.Errorf("unexpected fetch %s", rawURL)
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				t.Fatalf("unexpected verify: %+v", cand)
				return Result{}, nil
			},
			Log: &logBuf,
		}

		_, err := f.Find(context.Background(), "missing*", "https://ppa-budget.test/docs")
		if err == nil {
			t.Fatal("expected exhaustion")
		}
		if ppaFetches != 8 {
			t.Fatalf("ppaFetches = %d, want 8", ppaFetches)
		}
		if !strings.Contains(logBuf.String(), "skipped PPA lookup") {
			t.Fatalf("expected skipped PPA lookup log, got:\n%s", logBuf.String())
		}
		if !strings.Contains(err.Error(), "PPA lookup limit reached: 2") {
			t.Fatalf("exhaustion error %q missing %q", err.Error(), "PPA lookup limit reached: 2")
		}
	})

	t.Run("per-candidate-apt-timeout-is-non-fatal-when-outer-context-live", func(t *testing.T) {
		keyAsc, err := os.ReadFile(filepath.Join("../../testdata/apt/key.asc"))
		if err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		aptGet := filepath.Join(binDir, "apt-get")
		if err := os.WriteFile(aptGet, []byte("#!/bin/sh\nsleep 5\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+cmdPath())

		verify := newVerifier(func(_ context.Context, _ string) ([]byte, error) {
			return keyAsc, nil
		}, ubuntuNoble, 80*time.Millisecond)

		outerCtx := context.Background()
		cand := Candidate{
			Page:   "https://slow.test/docs",
			KeyURL: "https://slow.test/key.asc",
			Source: Source{URI: "https://slow.test/apt", Suite: "noble", Components: []string{"main"}},
		}
		_, verr := verify(outerCtx, cand, "app*")
		if verr == nil {
			t.Fatal("expected timeout verify error")
		}
		if classifyVerifyError(verr) != reasonAPTFail {
			t.Fatalf("reason = %q, want %q (err=%v)", classifyVerifyError(verr), reasonAPTFail, verr)
		}
		if !errors.Is(verr, context.DeadlineExceeded) {
			t.Fatalf("expected deadline exceeded wrapped, got %v", verr)
		}
		if isFatalDiscoveryError(outerCtx, verr) {
			t.Fatalf("per-candidate timeout must be non-fatal while outer context is live: %v", verr)
		}
	})

	t.Run("page-2-retries-candidate-dropped-by-page-1-cap", func(t *testing.T) {
		var p1 strings.Builder
		p1.WriteString("<html><body>")
		for i := 0; i < 33; i++ {
			fmt.Fprintf(&p1, `<section><pre>curl -fsSL https://c%d.test/key.gpg -o /etc/apt/keyrings/c%d.gpg
echo "deb [signed-by=/etc/apt/keyrings/c%d.gpg] https://c%d.test/apt noble main"</pre></section>`, i, i, i, i)
		}
		p1.WriteString("</body></html>")

		p2 := `<pre>curl -fsSL https://c32.test/key.gpg -o /etc/apt/keyrings/c32.gpg
echo "deb [signed-by=/etc/apt/keyrings/c32.gpg] https://c32.test/apt noble main"</pre>`

		var verified []string
		f := Finder{
			System: ubuntuNoble,
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://p1.test/docs", "https://p2.test/docs"}, nil
			},
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				switch rawURL {
				case "https://p1.test/docs":
					return []byte(p1.String()), nil
				case "https://p2.test/docs":
					return []byte(p2), nil
				default:
					return nil, fmt.Errorf("unexpected fetch %s", rawURL)
				}
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				verified = append(verified, cand.Source.URI)
				if cand.Source.URI == "https://c32.test/apt" {
					return Result{Candidate: cand, Packages: []string{"target"}}, nil
				}
				return Result{}, errPackageNotFound
			},
		}

		got, err := f.Find(context.Background(), "target*", "")
		if err != nil {
			t.Fatalf("expected page 2 to verify c32, got err=%v", err)
		}
		if len(verified) != 33 || got.Candidate.Source.URI != "https://c32.test/apt" {
			t.Fatalf("verified count=%d last=%s, want 33 ending at https://c32.test/apt", len(verified), got.Candidate.Source.URI)
		}
	})

	t.Run("per-request-timeout-continues-but-discovery-deadline-stops", func(t *testing.T) {
		twoCandPage := `<html><body>
			<section><pre>curl -fsSL https://slow.test/key.gpg -o /etc/apt/keyrings/slow.gpg
echo "deb [signed-by=/etc/apt/keyrings/slow.gpg] https://slow.test/apt noble main"</pre></section>
			<section><pre>curl -fsSL https://ok.test/key.gpg -o /etc/apt/keyrings/ok.gpg
echo "deb [signed-by=/etc/apt/keyrings/ok.gpg] https://ok.test/apt noble main"</pre></section>
		</body></html>`

		// Non-fatal per-request DeadlineExceeded on page 1 and on first candidate key/verify.
		fReqTimeout := Finder{
			System: ubuntuNoble,
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://timeout-page.test/docs", "https://good-page.test/docs"}, nil
			},
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				switch rawURL {
				case "https://timeout-page.test/docs":
					return nil, fmt.Errorf("fetch %s: %w", rawURL, context.DeadlineExceeded)
				case "https://good-page.test/docs":
					return []byte(twoCandPage), nil
				default:
					return nil, fmt.Errorf("unexpected fetch %s", rawURL)
				}
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				if cand.Source.URI == "https://slow.test/apt" {
					return Result{}, fmt.Errorf("fetch key: %w", context.DeadlineExceeded)
				}
				return Result{Candidate: cand, Packages: []string{"app"}}, nil
			},
		}
		got, err := fReqTimeout.Find(context.Background(), "app*", "")
		if err != nil || got.Candidate.Source.URI != "https://ok.test/apt" {
			t.Fatalf("expected discovery to continue past per-request timeouts, got %+v err=%v", got, err)
		}

		// Also verify NewVerifier treats per-request DeadlineExceeded from key fetch as non-fatal.
		verify := NewVerifier(func(_ context.Context, _ string) ([]byte, error) {
			return nil, fmt.Errorf("fetch key: %w", context.DeadlineExceeded)
		}, ubuntuNoble)
		_, verr := verify(context.Background(), Candidate{
			KeyURL: "https://slow.test/key.gpg",
			Source: Source{URI: "https://slow.test/apt", Suite: "noble", Components: []string{"main"}},
		}, "app*")
		if verr == nil || classifyVerifyError(verr) != reasonKeyFetch {
			t.Fatalf("expected non-fatal key fetch error, got %v (reason=%q)", verr, classifyVerifyError(verr))
		}

		// Fatal pre-expired discovery deadline stops before any fetch or verify.
		expiredCtx, cancelExpired := context.WithTimeout(context.Background(), 0)
		defer cancelExpired()
		var verifyCalls atomic.Int32
		fDeadline := Finder{
			System: ubuntuNoble,
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://p1.test/docs", "https://p2.test/docs"}, nil
			},
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				t.Fatalf("unexpected fetch after discovery deadline: %s", rawURL)
				return nil, nil
			},
			Verify: func(_ context.Context, _ Candidate, _ string) (Result, error) {
				verifyCalls.Add(1)
				return Result{}, nil
			},
		}
		_, err = fDeadline.Find(expiredCtx, "app*", "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if verifyCalls.Load() != 0 {
			t.Fatalf("expected 0 verify calls after expired discovery deadline, got %d", verifyCalls.Load())
		}

		// Mid-run discovery deadline wraps pages/sources checked and stops before candidate 2 or page 2.
		midCtx, cancelMid := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancelMid()
		var midVerify atomic.Int32
		fMid := Finder{
			System: ubuntuNoble,
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://p1.test/docs", "https://p2.test/docs"}, nil
			},
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://p1.test/docs" {
					return []byte(twoCandPage), nil
				}
				t.Fatalf("unexpected fetch after mid-run discovery deadline: %s", rawURL)
				return nil, nil
			},
			Verify: func(vctx context.Context, cand Candidate, _ string) (Result, error) {
				midVerify.Add(1)
				<-vctx.Done()
				return Result{}, vctx.Err()
			},
		}
		_, err = fMid.Find(midCtx, "app*", "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if !strings.Contains(err.Error(), "1 page") || !strings.Contains(err.Error(), "app*") || !strings.Contains(err.Error(), "0 sources") {
			t.Fatalf("expected timeout error to include pattern and checked counts, got %q", err.Error())
		}
		if midVerify.Load() != 1 {
			t.Fatalf("expected 1 verify call before timeout stop, got %d", midVerify.Load())
		}
	})

	t.Run("stops-immediately-on-cancellation-and-missing-executable", func(t *testing.T) {
		pageHTML := `<html><body>
			<section><pre>curl -fsSL https://a.test/key.gpg -o /etc/apt/keyrings/a.gpg
echo "deb [signed-by=/etc/apt/keyrings/a.gpg] https://a.test/apt noble main"</pre></section>
			<section><pre>curl -fsSL https://b.test/key.gpg -o /etc/apt/keyrings/b.gpg
echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://b.test/apt noble main"</pre></section>
		</body></html>`

		ctx, cancel := context.WithCancel(context.Background())
		var cancelCalls atomic.Int32
		fCancel := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://p1.test/docs" {
					return []byte(pageHTML), nil
				}
				t.Fatalf("unexpected fetch after cancel: %s", rawURL)
				return nil, nil
			},
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://p1.test/docs", "https://p2.test/docs"}, nil
			},
			Verify: func(_ context.Context, _ Candidate, _ string) (Result, error) {
				cancelCalls.Add(1)
				cancel()
				return Result{}, context.Canceled
			},
		}
		if _, err := fCancel.Find(ctx, "demo*", ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if cancelCalls.Load() != 1 {
			t.Fatalf("expected 1 verify call before stop, got %d", cancelCalls.Load())
		}

		var execCalls atomic.Int32
		fExec := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://p1.test/docs" {
					return []byte(pageHTML), nil
				}
				t.Fatalf("unexpected fetch after ErrNotFound: %s", rawURL)
				return nil, nil
			},
			Search: func(context.Context, string) ([]string, error) {
				return []string{"https://p1.test/docs", "https://p2.test/docs"}, nil
			},
			Verify: func(_ context.Context, _ Candidate, _ string) (Result, error) {
				execCalls.Add(1)
				return Result{}, &exec.Error{Name: "apt-get", Err: exec.ErrNotFound}
			},
		}
		if _, err := fExec.Find(context.Background(), "demo*", ""); !errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("expected exec.ErrNotFound, got %v", err)
		}
		if execCalls.Load() != 1 {
			t.Fatalf("expected 1 verify call before stop, got %d", execCalls.Load())
		}
	})

	t.Run("new-verifier-checks-fingerprint-and-matches-complete-names", func(t *testing.T) {
		keyAsc, err := os.ReadFile(filepath.Join("../../testdata/apt/key.asc"))
		if err != nil {
			t.Fatal(err)
		}
		k, err := inspectKey(context.Background(), keyAsc)
		if err != nil {
			t.Fatal(err)
		}

		verify := NewVerifier(func(_ context.Context, _ string) ([]byte, error) {
			return keyAsc, nil
		}, ubuntuNoble)

		cand := Candidate{
			Page:        "https://ppa.test",
			KeyURL:      "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x" + strings.Repeat("0", 40),
			Fingerprint: strings.Repeat("0", 40),
			Source:      Source{URI: "https://ppa.launchpadcontent.net/a/b/ubuntu", Suite: "noble", Components: []string{"main"}},
		}
		if cand.Fingerprint == k.Fingerprint {
			t.Fatal("test fingerprint unexpectedly matched fixture key")
		}
		_, err = verify(context.Background(), cand, "demo*")
		if err == nil || !strings.Contains(err.Error(), "fingerprint") {
			t.Fatalf("expected fingerprint mismatch error, got %v", err)
		}

		// Multi-key archive keyrings must be rejected when an exact PPA fingerprint is expected.
		wrongAsc, err := os.ReadFile(filepath.Join("../../testdata/apt/wrong-key.asc"))
		if err != nil {
			t.Fatal(err)
		}
		multiVerify := NewVerifier(func(_ context.Context, _ string) ([]byte, error) {
			return append(slices.Clone(keyAsc), wrongAsc...), nil
		}, ubuntuNoble)
		ppaCand := cand
		ppaCand.Fingerprint = k.Fingerprint
		_, err = multiVerify(context.Background(), ppaCand, "demo*")
		if err == nil || !strings.Contains(err.Error(), "expected single key") {
			t.Fatalf("expected single-key PPA rejection for multi-key keyring, got %v", err)
		}

		got := matchPackages("g++*", []string{"g++", "gxx", "g++-13", "g++", "libg++"})
		if !slices.Equal(got, []string{"g++", "g++-13"}) {
			t.Fatalf("matchPackages(g++*) = %v", got)
		}
		gotQ := matchPackages("foo.?", []string{"foo.1", "foox1", "foo.12", "foo.a", "foo."})
		if !slices.Equal(gotQ, []string{"foo.1", "foo.a"}) {
			t.Fatalf("matchPackages(foo.?) = %v", gotQ)
		}
	})

	t.Run("new-verifier-renders-source-sorts-dedups-and-distinguishes-miss", func(t *testing.T) {
		keyAsc, err := os.ReadFile(filepath.Join("../../testdata/apt/key.asc"))
		if err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		capturedSource := filepath.Join(t.TempDir(), "captured.sources")
		aptGet := filepath.Join(binDir, "apt-get")
		aptCache := filepath.Join(binDir, "apt-cache")
		aptGetScript := "#!/bin/sh\nconf=$(echo \"$APT_CONFIG\")\nsrc=$(dirname \"$conf\")/etc/sources.list.d/candidate.sources\ncp \"$src\" \"" + capturedSource + "\"\nexit 0\n"
		aptCacheScript := "#!/bin/sh\ncat <<'EOF'\nPackage: demo-z\nArchitecture: amd64\n\nPackage: demo-a\nArchitecture: all\n\nPackage: demo-a\nArchitecture: amd64\n\nPackage: other\nArchitecture: amd64\n\nPackage: demo-wrongarch\nArchitecture: arm64\nEOF\n"
		if err := os.WriteFile(aptGet, []byte(aptGetScript), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(aptCache, []byte(aptCacheScript), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+cmdPath())

		verify := NewVerifier(func(_ context.Context, _ string) ([]byte, error) {
			return keyAsc, nil
		}, ubuntuNoble)

		cand := Candidate{
			Page:   "https://vendor.test/docs",
			KeyURL: "https://vendor.test/key.asc",
			Source: Source{URI: "https://vendor.test/apt", Suite: "noble", Components: []string{"main"}},
		}
		res, err := verify(context.Background(), cand, "demo-*")
		if err != nil {
			t.Fatalf("NewVerifier failed: %v", err)
		}
		if !slices.Equal(res.Packages, []string{"demo-a", "demo-z"}) {
			t.Fatalf("res.Packages = %v, want [demo-a demo-z]", res.Packages)
		}
		if res.Arch != "amd64" || res.Key.Extension != ".asc" {
			t.Fatalf("unexpected result metadata: arch=%q ext=%q", res.Arch, res.Key.Extension)
		}
		renderedBytes, err := os.ReadFile(capturedSource)
		if err != nil {
			t.Fatalf("expected captured rendered source: %v", err)
		}
		rendered := string(renderedBytes)
		if !strings.Contains(rendered, "URIs: https://vendor.test/apt\n") || !strings.Contains(rendered, "Signed-By: ") {
			t.Fatalf("unexpected rendered source:\n%s", rendered)
		}

		_, err = verify(context.Background(), cand, "absent*")
		if err == nil || classifyVerifyError(err) != reasonNoMatch {
			t.Fatalf("expected confirmed miss (%s), got err=%v", reasonNoMatch, err)
		}
	})

	t.Run("prerelease-host-allows-token-but-query-does-not", func(t *testing.T) {
		if got := prereleaseTokensFromURL("https://beta.vendor.test/install"); !got["beta"] {
			t.Fatalf("expected beta from host, got %v", got)
		}
		if got := prereleaseTokensFromURL("https://vendor.test/install?channel=beta"); len(got) != 0 {
			t.Fatalf("expected query string ignored, got %v", got)
		}
		if got := prereleaseTokensFromURL("https://vendor.test/install#nightly"); len(got) != 0 {
			t.Fatalf("expected fragment ignored, got %v", got)
		}
	})

	t.Run("candidate-identity-normalizes-suite-case-and-trailing-slash", func(t *testing.T) {
		a := Candidate{
			KeyURL: "https://example.com/key.gpg",
			Source: Source{URI: "https://example.com/apt", Suite: "noble", Components: []string{"main"}},
		}
		b := Candidate{
			KeyURL: "https://example.com/key.gpg",
			Source: Source{URI: "https://example.com/apt/", Suite: "Noble", Components: []string{"main"}},
		}
		if candidateIdentity(a) != candidateIdentity(b) {
			t.Fatalf("expected equal identities: %q vs %q", candidateIdentity(a), candidateIdentity(b))
		}
		flatRoot := Candidate{
			KeyURL: "https://example.com/key.gpg",
			Source: Source{URI: "https://example.com/", Suite: "/"},
		}
		flatDot := Candidate{
			KeyURL: "https://example.com/key.gpg",
			Source: Source{URI: "https://example.com/", Suite: "./"},
		}
		if candidateIdentity(flatRoot) == candidateIdentity(flatDot) {
			t.Fatalf("expected distinct identities for / and ./ flat suites")
		}
		rootURI := Candidate{
			KeyURL: "https://example.com/key.gpg",
			Source: Source{URI: "https://example.com/", Suite: "noble", Components: []string{"main"}},
		}
		otherURI := Candidate{
			KeyURL: "https://example.com/other/",
			Source: Source{URI: "https://example.com/other/", Suite: "noble", Components: []string{"main"}},
		}
		if candidateIdentity(rootURI) == candidateIdentity(otherURI) {
			t.Fatalf("expected distinct identities for root vs /other/")
		}
	})

	t.Run("expand-lists-pairs-each-list-independently", func(t *testing.T) {
		pageHTML := `<html><body><section><pre>
curl -fsSL https://example.com/a.gpg -o /etc/apt/keyrings/a.gpg
curl -fsSL https://example.com/b.gpg -o /etc/apt/keyrings/b.gpg
curl -fsSL https://example.com/a.list -o /etc/apt/sources.list.d/a.list
curl -fsSL https://example.com/b.list -o /etc/apt/sources.list.d/b.list
</pre></section></body></html>`
		var order []string
		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				switch rawURL {
				case "https://example.com/docs":
					return []byte(pageHTML), nil
				case "https://example.com/a.list":
					return []byte("deb [signed-by=/etc/apt/keyrings/a.gpg] https://example.com/apt noble main\n"), nil
				case "https://example.com/b.list":
					return []byte("deb [signed-by=/etc/apt/keyrings/b.gpg] https://example.com/apt noble main\n"), nil
				default:
					return nil, fmt.Errorf("unexpected fetch %s", rawURL)
				}
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				order = append(order, cand.KeyURL)
				return Result{}, errPackageNotFound
			},
		}
		_, err := f.Find(context.Background(), "demo*", "https://example.com/docs")
		if err == nil {
			t.Fatal("expected exhaustion")
		}
		want := []string{"https://example.com/a.gpg", "https://example.com/b.gpg"}
		if !slices.Equal(order, want) {
			t.Fatalf("order = %v, want %v (lists must not cross-contaminate)", order, want)
		}
	})

	t.Run("new-verifier-nil-fetch-fails-fast", func(t *testing.T) {
		verify := NewVerifier(nil, ubuntuNoble)
		cand := Candidate{
			KeyURL: "https://example.com/key.gpg",
			Source: Source{URI: "https://example.com/apt", Suite: "noble", Components: []string{"main"}},
		}
		_, err := verify(context.Background(), cand, "demo*")
		if !errors.Is(err, errNilFetch) {
			t.Fatalf("expected errNilFetch, got %v", err)
		}
		if !isFatalDiscoveryError(context.Background(), err) {
			t.Fatalf("expected nil fetch error to be fatal")
		}

		// Also verify Find stops immediately instead of retrying additional candidates.
		pageHTML := `<html><body>
			<section><pre>curl -fsSL https://a.test/key.gpg -o /etc/apt/keyrings/a.gpg
echo "deb [signed-by=/etc/apt/keyrings/a.gpg] https://a.test/apt noble main"</pre></section>
			<section><pre>curl -fsSL https://b.test/key.gpg -o /etc/apt/keyrings/b.gpg
echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://b.test/apt noble main"</pre></section>
		</body></html>`
		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				return []byte(pageHTML), nil
			},
			Verify: verify,
		}
		_, err = f.Find(context.Background(), "demo*", "https://docs.test")
		if !errors.Is(err, errNilFetch) {
			t.Fatalf("expected Find to fail fast with errNilFetch, got %v", err)
		}
	})

	t.Run("skipped-linked-doc-urls-deduplicated", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("<html><body>")
		for i := 0; i < 8; i++ {
			fmt.Fprintf(&sb, `<section><pre>curl -fsSL https://l%d.test/key.gpg -o /etc/apt/keyrings/l%d.gpg
curl -fsSL https://l%d.test/repo.list -o /etc/apt/sources.list.d/l%d.list</pre></section>`, i, i, i, i)
		}
		// Repeat the same skipped URL twice.
		for i := 0; i < 2; i++ {
			sb.WriteString(`<section><pre>curl -fsSL https://dup.test/key.gpg -o /etc/apt/keyrings/dup.gpg
curl -fsSL https://dup.test/repo.list -o /etc/apt/sources.list.d/dup.list</pre></section>`)
		}
		sb.WriteString("</body></html>")

		f := Finder{
			System: ubuntuNoble,
			Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
				if rawURL == "https://dup-limit.test/docs" {
					return []byte(sb.String()), nil
				}
				return []byte("deb https://none.test/apt noble main\n"), nil
			},
			Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
				return Result{}, errPackageNotFound
			},
		}
		_, err := f.Find(context.Background(), "missing*", "https://dup-limit.test/docs")
		if err == nil {
			t.Fatal("expected exhaustion")
		}
		if !strings.Contains(err.Error(), "linked document limit reached: 1") {
			t.Fatalf("expected duplicate skipped URL counted once, got: %v", err)
		}
	})

	t.Run("confirmed-miss-surfaces-single-and-truncated-available-packages", func(t *testing.T) {
		keyAsc, err := os.ReadFile(filepath.Join("../../testdata/apt/key.asc"))
		if err != nil {
			t.Fatal(err)
		}
		setupFakeAPT := func(t *testing.T, pkgs []string) {
			t.Helper()
			binDir := t.TempDir()
			aptGet := filepath.Join(binDir, "apt-get")
			aptCache := filepath.Join(binDir, "apt-cache")
			if err := os.WriteFile(aptGet, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
				t.Fatal(err)
			}
			var sb strings.Builder
			sb.WriteString("#!/bin/sh\ncat <<'EOF'\n")
			for _, p := range pkgs {
				fmt.Fprintf(&sb, "Package: %s\nArchitecture: amd64\n\n", p)
			}
			sb.WriteString("EOF\n")
			if err := os.WriteFile(aptCache, []byte(sb.String()), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+cmdPath())
		}

		cand := Candidate{
			Page:   "https://pkg.helium.computer/deb",
			KeyURL: "https://pkg.helium.computer/key.asc",
			Source: Source{URI: "https://pkg.helium.computer/deb", Suite: "noble", Components: []string{"main"}},
		}

		t.Run("single-package-miss", func(t *testing.T) {
			setupFakeAPT(t, []string{"helium-bin", "helium-bin"})
			verify := NewVerifier(func(_ context.Context, _ string) ([]byte, error) {
				return keyAsc, nil
			}, ubuntuNoble)
			_, err := verify(context.Background(), cand, "helium-browser*")
			if err == nil {
				t.Fatal("expected miss error")
			}
			want := `no packages matching "helium-browser*" (1 available: helium-bin)`
			if err.Error() != want {
				t.Fatalf("err = %q, want %q", err.Error(), want)
			}

			pageHTML := `<pre>curl -fsSL https://pkg.helium.computer/key.asc -o /etc/apt/keyrings/helium.asc
echo "deb [signed-by=/etc/apt/keyrings/helium.asc] https://pkg.helium.computer/deb noble main"</pre>`
			f := Finder{
				System: ubuntuNoble,
				Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
					return []byte(pageHTML), nil
				},
				Verify: verify,
			}
			_, ferr := f.Find(context.Background(), "helium-browser*", "https://pkg.helium.computer/docs")
			if ferr == nil {
				t.Fatal("expected exhaustion error")
			}
			for _, sub := range []string{
				`no repository verified package "helium-browser*"`,
				"confirmed misses: 1",
				"; available packages in verified sources include: helium-bin; rerun with -v for details",
			} {
				if !strings.Contains(ferr.Error(), sub) {
					t.Errorf("exhaustion error %q missing %q", ferr.Error(), sub)
				}
			}
		})

		t.Run("large-repo-truncates-at-8", func(t *testing.T) {
			var pkgs []string
			for i := 17; i >= 1; i-- {
				pkgs = append(pkgs, fmt.Sprintf("pkg%02d", i))
			}
			setupFakeAPT(t, pkgs)
			verify := NewVerifier(func(_ context.Context, _ string) ([]byte, error) {
				return keyAsc, nil
			}, ubuntuNoble)
			_, err := verify(context.Background(), cand, "helium-browser*")
			if err == nil {
				t.Fatal("expected miss error")
			}
			want := `no packages matching "helium-browser*" (17 available: pkg01, pkg02, pkg03, pkg04, pkg05, pkg06, pkg07, pkg08, ..., +9 more)`
			if err.Error() != want {
				t.Fatalf("err = %q, want %q", err.Error(), want)
			}

			pageHTML := `<pre>curl -fsSL https://pkg.helium.computer/key.asc -o /etc/apt/keyrings/helium.asc
echo "deb [signed-by=/etc/apt/keyrings/helium.asc] https://pkg.helium.computer/deb noble main"</pre>`
			f := Finder{
				System: ubuntuNoble,
				Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
					return []byte(pageHTML), nil
				},
				Verify: verify,
			}
			_, ferr := f.Find(context.Background(), "helium-browser*", "https://pkg.helium.computer/docs")
			if ferr == nil {
				t.Fatal("expected exhaustion error")
			}
			wantHint := "; available packages in verified sources include: pkg01, pkg02, pkg03, pkg04, pkg05, pkg06, pkg07, pkg08, ...; rerun with -v for details"
			if !strings.Contains(ferr.Error(), wantHint) {
				t.Fatalf("exhaustion error %q missing %q", ferr.Error(), wantHint)
			}
		})
	})

	t.Run("fallback-search-behavior", func(t *testing.T) {
		p1HTML := `<pre>curl -fsSL https://p1.test/key.gpg -o /etc/apt/keyrings/p1.gpg
echo "deb [signed-by=/etc/apt/keyrings/p1.gpg] https://p1.test/apt noble main"</pre>`
		p2HTML := `<pre>curl -fsSL https://p2.test/key.gpg -o /etc/apt/keyrings/p2.gpg
echo "deb [signed-by=/etc/apt/keyrings/p2.gpg] https://p2.test/apt noble main"</pre>`

		t.Run("primary-success-skips-fallback", func(t *testing.T) {
			f := Finder{
				System: ubuntuNoble,
				Search: func(context.Context, string) ([]string, error) {
					return []string{"https://p1.test/docs"}, nil
				},
				FallbackSearch: func(context.Context, string) ([]string, error) {
					t.Fatal("FallbackSearch must not be called when primary search succeeds")
					return nil, nil
				},
				Fetch: func(_ context.Context, _ string) ([]byte, error) {
					return []byte(p1HTML), nil
				},
				Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
					return Result{Candidate: cand, Packages: []string{"demo"}}, nil
				},
			}
			if _, err := f.Find(context.Background(), "demo*", ""); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})

		t.Run("explicit-url-skips-fallback", func(t *testing.T) {
			f := Finder{
				System: ubuntuNoble,
				FallbackSearch: func(context.Context, string) ([]string, error) {
					t.Fatal("FallbackSearch must not be called for explicit URL")
					return nil, nil
				},
				Fetch: func(_ context.Context, _ string) ([]byte, error) {
					return []byte(p1HTML), nil
				},
				Verify: func(_ context.Context, _ Candidate, _ string) (Result, error) {
					return Result{}, errPackageNotFound
				},
			}
			if _, err := f.Find(context.Background(), "demo*", "https://p1.test/docs"); err == nil {
				t.Fatal("expected exhaustion error")
			}
		})

		t.Run("primary-miss-runs-fallback-skips-visited-and-finds-new-page", func(t *testing.T) {
			var fetched []string
			var fallbackCalls int
			f := Finder{
				System: ubuntuNoble,
				Search: func(context.Context, string) ([]string, error) {
					return []string{"https://p1.test/docs"}, nil
				},
				FallbackSearch: func(context.Context, string) ([]string, error) {
					fallbackCalls++
					return []string{"https://p1.test/docs#dup", "https://p2.test/docs"}, nil
				},
				Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
					fetched = append(fetched, rawURL)
					if rawURL == "https://p1.test/docs" {
						return []byte(p1HTML), nil
					}
					if rawURL == "https://p2.test/docs" {
						return []byte(p2HTML), nil
					}
					return nil, fmt.Errorf("unexpected fetch %s", rawURL)
				},
				Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
					if cand.Source.URI == "https://p2.test/apt" {
						return Result{Candidate: cand, Packages: []string{"demo"}}, nil
					}
					return Result{}, errPackageNotFound
				},
			}
			got, err := f.Find(context.Background(), "demo*", "")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if fallbackCalls != 1 {
				t.Fatalf("fallbackCalls = %d, want 1", fallbackCalls)
			}
			if !slices.Equal(fetched, []string{"https://p1.test/docs", "https://p2.test/docs"}) {
				t.Fatalf("fetched = %v, want p1 then p2 without refetching p1", fetched)
			}
			if got.Candidate.Source.URI != "https://p2.test/apt" {
				t.Fatalf("got URI = %q, want https://p2.test/apt", got.Candidate.Source.URI)
			}
		})

		t.Run("primary-miss-and-non-fatal-fallback-error-returns-exhaustion", func(t *testing.T) {
			var logBuf bytes.Buffer
			f := Finder{
				System: ubuntuNoble,
				Search: func(context.Context, string) ([]string, error) {
					return []string{"https://p1.test/docs"}, nil
				},
				FallbackSearch: func(context.Context, string) ([]string, error) {
					return nil, errors.New("ddgr rate limit")
				},
				Fetch: func(_ context.Context, _ string) ([]byte, error) {
					return []byte(p1HTML), nil
				},
				Verify: func(_ context.Context, _ Candidate, _ string) (Result, error) {
					return Result{}, errPackageNotFound
				},
				Log: &logBuf,
			}
			_, err := f.Find(context.Background(), "demo*", "")
			if err == nil {
				t.Fatal("expected exhaustion error")
			}
			for _, sub := range []string{`no repository verified package "demo*"`, "1 page", "1 source", "confirmed misses: 1", "rerun with -v for details"} {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("exhaustion error %q missing %q", err.Error(), sub)
				}
			}
			if !strings.Contains(logBuf.String(), "ddgr rate limit") {
				t.Fatalf("expected fallback error logged, got:\n%s", logBuf.String())
			}
		})
	})
}

func TestFindDirectPPASearchResult(t *testing.T) {
	const fp = "0123456789ABCDEF0123456789ABCDEF01234567"
	launchpadAPI := "https://api.launchpad.net/1.0/~jlbarriere68/+archive/ubuntu/noson-app"
	var apiCalls int

	f := Finder{
		System: SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"},
		Search: func(_ context.Context, _ string) ([]string, error) {
			return nil, fmt.Errorf("ddgr (%w): HTTP Error 202", errSearchRateLimited)
		},
		FallbackSearch: func(_ context.Context, _ string) ([]string, error) {
			return []string{"ppa:jlbarriere68/noson-app"}, nil
		},
		Fetch: func(_ context.Context, rawURL string) ([]byte, error) {
			if rawURL == launchpadAPI {
				apiCalls++
				return []byte(`{"signing_key_fingerprint":"` + fp + `"}`), nil
			}
			t.Fatalf("unexpected Fetch URL %q (ppa: ref must not be fetched as HTTP page)", rawURL)
			return nil, nil
		},
		Verify: func(_ context.Context, cand Candidate, pattern string) (Result, error) {
			if cand.Source.URI != "https://ppa.launchpadcontent.net/jlbarriere68/noson-app/ubuntu" || cand.Fingerprint != fp {
				t.Fatalf("unexpected candidate: %+v", cand)
			}
			return Result{
				Candidate: cand,
				Key:       Key{Data: []byte("key"), Extension: ".asc", Fingerprint: fp},
				Packages:  []string{"noson-app"},
			}, nil
		},
	}

	got, err := f.Find(context.Background(), "noson*", "")
	if err != nil {
		t.Fatalf("Find failed: %v", err)
	}
	if apiCalls != 1 {
		t.Fatalf("expected 1 Launchpad API call, got %d", apiCalls)
	}
	if !slices.Equal(got.Packages, []string{"noson-app"}) {
		t.Fatalf("unexpected packages: %v", got.Packages)
	}
}

func TestFindFallbackMissingDDGRPreservesExhaustionError(t *testing.T) {
	f := Finder{
		System: SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"},
		Search: func(_ context.Context, _ string) ([]string, error) {
			return []string{"https://example.test/docs"}, nil
		},
		FallbackSearch: func(_ context.Context, _ string) ([]string, error) {
			return nil, fmt.Errorf("ddgr not found: %w", exec.ErrNotFound)
		},
		Fetch: func(_ context.Context, _ string) ([]byte, error) {
			return []byte("<html><body>no apt repo here</body></html>"), nil
		},
		Verify: func(_ context.Context, cand Candidate, _ string) (Result, error) {
			t.Fatalf("unexpected Verify call for %+v", cand)
			return Result{}, nil
		},
	}

	_, err := f.Find(context.Background(), "demo*", "")
	if err == nil {
		t.Fatal("expected exhaustion error")
	}
	if errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("fallback missing ddgr masked exhaustion error: %v", err)
	}
	if !strings.Contains(err.Error(), "after checking 1 page") {
		t.Fatalf("expected exhaustion summary, got %v", err)
	}
}
