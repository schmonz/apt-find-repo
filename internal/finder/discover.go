package finder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	discoveryTimeout       = 90 * time.Second
	candidateVerifyTimeout = 30 * time.Second
	maxLinkedDocsPerPage   = 8
	maxCandidatesPerPage   = 32
	maxSamplePackages      = 8

	reasonNoMatch     = "no matching package"
	reasonBadKey      = "bad key"
	reasonKeyFetch    = "key fetch failed"
	reasonFingerprint = "fingerprint mismatch"
	reasonAPTFail     = "apt verification failed"
	reasonVerifyFail  = "verification failed"
	reasonPageFetch   = "page fetch failed"
	reasonDocFetch    = "linked document fetch failed"
	reasonPPALookup   = "PPA lookup failed"
	reasonPairAmbig   = "ambiguous key/source pair"
	reasonNoCands     = "no compatible candidates"
	reasonDocLimit    = "linked document limit reached"
	reasonPPALimit    = "PPA lookup limit reached"
	reasonCandLimit   = "candidate limit reached"
)

var (
	errPackageNotFound = errors.New(reasonNoMatch)
	errNilFetch        = errors.New("fetch function is nil")
)

type verifyError struct {
	reason        string
	available     []string
	availableMore bool
	err           error
}

func (e *verifyError) Error() string {
	return e.err.Error()
}

func (e *verifyError) Unwrap() error {
	return e.err
}

// Result holds a verified repository candidate, its validated signing key,
// the sorted matched package names, and the target architecture verified for it.
type Result struct {
	Candidate Candidate
	Key       Key
	Packages  []string
	Arch      string
}

// Verify checks one candidate repository for packages matching pattern.
type Verify func(context.Context, Candidate, string) (Result, error)

// Finder orchestrates repository discovery across search results or an explicit page.
type Finder struct {
	System         SystemInfo
	Fetch          Fetch
	Search         func(context.Context, string) ([]string, error)
	FallbackSearch func(context.Context, string) ([]string, error)
	Verify         Verify
	Log            io.Writer
}

type discoveryStats struct {
	pagesTried     int
	sourcesTried   int
	confirmedMiss  int
	verifyFailures int
	reasons        map[string]int
	availablePkgs  []string
	availableMore  bool
}

func newDiscoveryStats() *discoveryStats {
	return &discoveryStats{reasons: make(map[string]int)}
}

func (s *discoveryStats) addReason(reason string) {
	if reason == "" {
		return
	}
	s.reasons[reason]++
}

func (s *discoveryStats) addAvailablePackages(names []string, more bool) {
	if more {
		s.availableMore = true
	}
	if len(names) == 0 {
		return
	}
	combined := append(slices.Clone(s.availablePkgs), names...)
	normalized := normalizePackageNames(combined)
	if len(normalized) > maxSamplePackages {
		s.availablePkgs = normalized[:maxSamplePackages]
		s.availableMore = true
		return
	}
	s.availablePkgs = normalized
}

func (f Finder) logf(format string, args ...any) {
	if f.Log != nil {
		fmt.Fprintf(f.Log, format+"\n", args...)
	}
}

func isFatalDiscoveryError(ctx context.Context, err error) bool {
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	if err == nil {
		return false
	}
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, exec.ErrNotFound) ||
		errors.Is(err, errNilFetch)
}

func fatalError(ctx context.Context, err error) error {
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, context.Canceled) || errors.Is(err, errNilFetch) {
			return err
		}
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func stopError(ctx context.Context, pattern string, stats *discoveryStats, err error) error {
	ferr := fatalError(ctx, err)
	if errors.Is(ferr, context.DeadlineExceeded) {
		pageWord := "pages"
		if stats.pagesTried == 1 {
			pageWord = "page"
		}
		sourceWord := "sources"
		if stats.sourcesTried == 1 {
			sourceWord = "source"
		}
		return fmt.Errorf(
			"discovery timed out for package %q after checking %d %s and %d %s (confirmed misses: %d, verification failures: %d; reasons: %s); rerun with -v for details: %w",
			pattern, stats.pagesTried, pageWord, stats.sourcesTried, sourceWord, stats.confirmedMiss, stats.verifyFailures, formatReasonCounts(stats.reasons), ferr,
		)
	}
	return ferr
}

// NewVerifier returns a Verify function that downloads and inspects the candidate's
// signing key, verifies exact PPA fingerprints, checks the rendered source inside an
// isolated APT environment, and matches complete package names against pattern.
func NewVerifier(fetch Fetch, sys SystemInfo) Verify {
	return newVerifier(fetch, sys, candidateVerifyTimeout)
}

func newVerifier(fetch Fetch, sys SystemInfo, aptTimeout time.Duration) Verify {
	return func(ctx context.Context, cand Candidate, pattern string) (Result, error) {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if fetch == nil {
			return Result{}, errNilFetch
		}
		if strings.TrimSpace(cand.KeyURL) == "" {
			return Result{}, &verifyError{reason: reasonBadKey, err: fmt.Errorf("candidate missing key URL")}
		}
		if _, err := compilePackageGlob(pattern); err != nil {
			return Result{}, &verifyError{reason: reasonVerifyFail, err: err}
		}

		keyData, err := fetch(ctx, cand.KeyURL)
		if err != nil {
			if isFatalDiscoveryError(ctx, err) {
				return Result{}, fmt.Errorf("fetch key %s: %w", cand.KeyURL, fatalError(ctx, err))
			}
			return Result{}, &verifyError{reason: reasonKeyFetch, err: fmt.Errorf("fetch key %s: %w", cand.KeyURL, err)}
		}
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}

		key, err := inspectKey(ctx, keyData)
		if err != nil {
			if isFatalDiscoveryError(ctx, err) {
				return Result{}, fatalError(ctx, err)
			}
			return Result{}, &verifyError{reason: reasonBadKey, err: err}
		}

		if expected := strings.ToUpper(strings.TrimSpace(cand.Fingerprint)); expected != "" {
			if len(key.Fingerprints) > 1 {
				return Result{}, &verifyError{
					reason: reasonFingerprint,
					err:    fmt.Errorf("key contains %d primary keys, expected single key matching %s", len(key.Fingerprints), expected),
				}
			}
			actual := key.Fingerprint
			if len(key.Fingerprints) == 1 {
				actual = key.Fingerprints[0]
			}
			if !strings.EqualFold(actual, expected) {
				return Result{}, &verifyError{
					reason: reasonFingerprint,
					err:    fmt.Errorf("key fingerprint %s does not match expected %s", actual, expected),
				}
			}
		}

		aptCtx, cancelAPT := context.WithTimeout(ctx, aptTimeout)
		defer cancelAPT()
		packages, err := checkAPT(aptCtx, cand.Source.Render, key, sys.Architecture)
		if err != nil {
			if isFatalDiscoveryError(ctx, err) {
				return Result{}, fatalError(ctx, err)
			}
			return Result{}, &verifyError{reason: reasonAPTFail, err: err}
		}

		matched := matchPackages(pattern, packages)
		if len(matched) == 0 {
			available := normalizePackageNames(packages)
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
			Key:       key,
			Packages:  matched,
			Arch:      sys.Architecture,
		}, nil
	}
}

// Find discovers and verifies a compatible repository supplying pattern.
// When page is non-empty, only that explicit URL is inspected and Search is not called.
func (f Finder) Find(ctx context.Context, pattern, page string) (Result, error) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return Result{}, fmt.Errorf("empty package pattern")
	}
	if f.Fetch == nil {
		return Result{}, fmt.Errorf("fetch function is nil")
	}
	if f.Verify == nil {
		return Result{}, fmt.Errorf("verify function is nil")
	}

	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()

	page = strings.TrimSpace(page)
	var pages []string
	var allowedPrerelease map[string]bool
	var primarySearchErr error

	if page != "" {
		pages = []string{page}
		allowedPrerelease = prereleaseTokensFromURL(page)
	} else {
		if f.Search == nil {
			return Result{}, fmt.Errorf("search function is nil")
		}
		found, err := f.Search(ctx, pattern)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return Result{}, stopError(ctx, pattern, newDiscoveryStats(), err)
			}
			if f.FallbackSearch == nil {
				return Result{}, fmt.Errorf("search repositories for %q: %w", pattern, fatalError(ctx, err))
			}
			primarySearchErr = err
			f.logf("primary search failed for %q: %v", pattern, err)
		} else {
			pages = dedupURLs(found)
		}
	}

	stats := newDiscoveryStats()
	seenPages := make(map[string]bool)
	seenCandidates := make(map[string]bool)

	if len(pages) > 0 {
		res, found, err := f.searchPages(ctx, pattern, pages, allowedPrerelease, seenPages, seenCandidates, stats)
		if err != nil {
			return Result{}, err
		}
		if found {
			return res, nil
		}
	}

	if page == "" && f.FallbackSearch != nil && ctx.Err() == nil {
		fallbackPages, fbErr := f.FallbackSearch(ctx, pattern)
		if fbErr != nil {
			if errors.Is(fbErr, context.Canceled) || ctx.Err() != nil {
				return Result{}, stopError(ctx, pattern, stats, fbErr)
			}
			f.logf("fallback search failed for %q: %v", pattern, fbErr)
		} else {
			res, found, err := f.searchPages(ctx, pattern, dedupURLs(fallbackPages), allowedPrerelease, seenPages, seenCandidates, stats)
			if err != nil {
				return Result{}, err
			}
			if found {
				return res, nil
			}
		}
	}

	if stats.pagesTried == 0 {
		if primarySearchErr != nil {
			return Result{}, fmt.Errorf("search repositories for %q: %w", pattern, fatalError(ctx, primarySearchErr))
		}
		stats.addReason("no search results")
	}
	return Result{}, exhaustionError(pattern, stats)
}

func (f Finder) searchPages(
	ctx context.Context,
	pattern string,
	pages []string,
	allowedPrerelease map[string]bool,
	seenPages map[string]bool,
	seenCandidates map[string]bool,
	stats *discoveryStats,
) (Result, bool, error) {
	for _, pageURL := range pages {
		pageKey := canonicalURLKey(pageURL)
		if seenPages[pageKey] {
			continue
		}
		seenPages[pageKey] = true

		if err := ctx.Err(); err != nil {
			return Result{}, false, stopError(ctx, pattern, stats, err)
		}

		stats.pagesTried++
		var rawCandidates []Candidate
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(pageURL)), "ppa:") {
			cands, ppaErr := ppaCandidates(ctx, f.Fetch, pageURL, strings.TrimSpace(pageURL), f.System)
			if ppaErr != nil {
				if isFatalDiscoveryError(ctx, ppaErr) {
					if errors.Is(fatalError(ctx, ppaErr), context.DeadlineExceeded) {
						return Result{}, false, stopError(ctx, pattern, stats, ppaErr)
					}
					return Result{}, false, fmt.Errorf("resolve %s: %w", pageURL, fatalError(ctx, ppaErr))
				}
				stats.addReason(reasonPPALookup)
				f.logf("page=%s reason=%s err=%v", pageURL, reasonPPALookup, ppaErr)
				continue
			}
			rawCandidates = cands
		} else {
			body, err := f.Fetch(ctx, pageURL)
			if err != nil {
				if isFatalDiscoveryError(ctx, err) {
					if errors.Is(fatalError(ctx, err), context.DeadlineExceeded) {
						return Result{}, false, stopError(ctx, pattern, stats, err)
					}
					return Result{}, false, fmt.Errorf("fetch %s: %w", pageURL, fatalError(ctx, err))
				}
				stats.addReason(reasonPageFetch)
				f.logf("page=%s reason=%s err=%v", pageURL, reasonPageFetch, err)
				continue
			}
			if err := ctx.Err(); err != nil {
				return Result{}, false, stopError(ctx, pattern, stats, err)
			}

			rawCandidates, err = f.collectPageCandidates(ctx, pageURL, body, stats)
			if err != nil {
				return Result{}, false, stopError(ctx, pattern, stats, err)
			}
		}

		ranked, rejected := rankCandidates(rawCandidates, f.System, allowedPrerelease)
		for _, rej := range rejected {
			f.logf("page=%s source=%s suite=%s reason=%s (skipped)", pageURL, rej.Candidate.Source.URI, rej.Candidate.Source.Suite, rej.Reason)
			if len(ranked) == 0 {
				stats.addReason(rej.Reason)
			}
		}

		pageSeen := make(map[string]bool)
		var pageCandidates []Candidate
		for _, cand := range ranked {
			id := candidateIdentity(cand)
			if seenCandidates[id] || pageSeen[id] {
				f.logf("page=%s source=%s suite=%s reason=duplicate candidate (skipped)", pageURL, cand.Source.URI, cand.Source.Suite)
				continue
			}
			pageSeen[id] = true
			pageCandidates = append(pageCandidates, cand)
		}

		if len(pageCandidates) == 0 {
			if len(rejected) == 0 {
				stats.addReason(reasonNoCands)
			}
			f.logf("page=%s reason=%s", pageURL, reasonNoCands)
			continue
		}

		if len(pageCandidates) > maxCandidatesPerPage {
			skipped := len(pageCandidates) - maxCandidatesPerPage
			stats.reasons[reasonCandLimit] += skipped
			f.logf("page=%s reason=skipped %d candidate(s): per-page limit of %d reached", pageURL, skipped, maxCandidatesPerPage)
			pageCandidates = pageCandidates[:maxCandidatesPerPage]
		}

		for _, cand := range pageCandidates {
			if err := ctx.Err(); err != nil {
				return Result{}, false, stopError(ctx, pattern, stats, err)
			}
			seenCandidates[candidateIdentity(cand)] = true

			res, err := f.Verify(ctx, cand, pattern)
			if err != nil {
				if isFatalDiscoveryError(ctx, err) {
					return Result{}, false, stopError(ctx, pattern, stats, err)
				}
				reason := classifyVerifyError(err)
				stats.sourcesTried++
				if reason == reasonNoMatch {
					stats.confirmedMiss++
					var ve *verifyError
					if errors.As(err, &ve) {
						stats.addAvailablePackages(ve.available, ve.availableMore)
					}
				} else {
					stats.verifyFailures++
				}
				stats.addReason(reason)
				f.logf("page=%s source=%s suite=%s reason=%s err=%v", pageURL, cand.Source.URI, cand.Source.Suite, reason, err)
				continue
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Result{}, false, stopError(ctx, pattern, stats, ctxErr)
			}
			if len(res.Packages) == 0 {
				stats.sourcesTried++
				stats.confirmedMiss++
				stats.addReason(reasonNoMatch)
				f.logf("page=%s source=%s suite=%s reason=%s", pageURL, cand.Source.URI, cand.Source.Suite, reasonNoMatch)
				continue
			}
			if res.Arch == "" {
				res.Arch = f.System.Architecture
			}
			return res, true, nil
		}
	}

	return Result{}, false, nil
}

func (f Finder) collectPageCandidates(ctx context.Context, pageURL string, body []byte, stats *discoveryStats) ([]Candidate, error) {
	groups := extract(body, f.System)
	if len(groups) == 0 {
		return nil, nil
	}

	fetchedDocs := make(map[string][]byte)
	attemptedDocs := make(map[string]bool)
	skippedDocs := make(map[string]bool)
	linkedFetched := 0
	seenPPAs := make(map[string]bool)

	fetchDoc := func(docURL string) ([]byte, bool, error) {
		key := canonicalURLKey(docURL)
		if attemptedDocs[key] {
			data, ok := fetchedDocs[key]
			return data, ok, nil
		}
		if linkedFetched >= maxLinkedDocsPerPage {
			if !skippedDocs[key] {
				skippedDocs[key] = true
				stats.addReason(reasonDocLimit)
				f.logf("page=%s source=%s reason=skipped linked document: per-page limit of %d reached", pageURL, docURL, maxLinkedDocsPerPage)
			}
			return nil, false, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		attemptedDocs[key] = true
		linkedFetched++
		data, err := f.Fetch(ctx, docURL)
		if err != nil {
			if isFatalDiscoveryError(ctx, err) {
				return nil, false, fmt.Errorf("fetch %s: %w", docURL, fatalError(ctx, err))
			}
			stats.addReason(reasonDocFetch)
			f.logf("page=%s source=%s reason=%s err=%v", pageURL, docURL, reasonDocFetch, err)
			return nil, false, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		fetchedDocs[key] = data
		return data, true, nil
	}

	var candidates []Candidate
	appendPaired := func(ev Evidence, listURL string) {
		if len(ev.Keys) == 0 || len(ev.Sources) == 0 {
			return
		}
		paired, err := pair(pageURL, ev)
		if err != nil {
			stats.addReason(reasonPairAmbig)
			f.logf("page=%s reason=%s err=%v", pageURL, reasonPairAmbig, err)
			return
		}
		if listURL != "" {
			for i := range paired {
				paired[i].ListURL = listURL
			}
		}
		candidates = append(candidates, paired...)
	}

	expandLists := func(base, fallbackKeys Evidence, links []string) ([]string, error) {
		var ppas []string
		ppas = append(ppas, base.PPAs...)
		for _, listURL := range links {
			listBody, ok, err := fetchDoc(listURL)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			listEv := keysOnlyEvidence(base)
			for _, child := range extract(listBody, f.System) {
				// Enforce one list level: keep direct evidence only and do not follow child links or scripts.
				child.Lists = nil
				child.Scripts = nil
				listEv = mergeEvidence(listEv, child)
			}
			if len(listEv.Keys) == 0 && len(fallbackKeys.Keys) > 0 {
				listEv = mergeEvidence(fallbackKeys, listEv)
			}
			appendPaired(listEv, listURL)
			ppas = append(ppas, listEv.PPAs...)
		}
		return ppas, nil
	}

	appendPPAs := func(ppas []string) error {
		for _, ref := range ppas {
			key := strings.ToLower(strings.TrimSpace(ref))
			if key == "" || seenPPAs[key] {
				continue
			}
			seenPPAs[key] = true
			if linkedFetched >= maxLinkedDocsPerPage {
				stats.addReason(reasonPPALimit)
				f.logf("page=%s source=%s reason=skipped PPA lookup: per-page limit of %d reached", pageURL, ref, maxLinkedDocsPerPage)
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			linkedFetched++
			ppaCands, err := ppaCandidates(ctx, f.Fetch, pageURL, ref, f.System)
			if err != nil {
				if isFatalDiscoveryError(ctx, err) {
					return fatalError(ctx, err)
				}
				stats.addReason(reasonPPALookup)
				f.logf("page=%s source=%s reason=%s err=%v", pageURL, ref, reasonPPALookup, err)
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			candidates = append(candidates, ppaCands...)
		}
		return nil
	}

	for _, g := range groups {
		appendPaired(g, "")
		ppas, err := expandLists(g, Evidence{}, g.Lists)
		if err != nil {
			return nil, err
		}

		var gFallback Evidence
		if len(g.Sources) == 0 && len(g.Keys) > 0 {
			gFallback = keysOnlyEvidence(g)
		}
		for _, scriptURL := range g.Scripts {
			scriptBody, ok, err := fetchDoc(scriptURL)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			for _, sg := range extract(scriptBody, f.System) {
				// Enforce one script level and one list level from that script.
				sg.Scripts = nil
				sgForPair := sg
				if len(sgForPair.Keys) == 0 && len(gFallback.Keys) > 0 {
					sgForPair = mergeEvidence(gFallback, sgForPair)
				}
				appendPaired(sgForPair, "")
				sgPPAs, err := expandLists(sg, gFallback, sg.Lists)
				if err != nil {
					return nil, err
				}
				if err := appendPPAs(sgPPAs); err != nil {
					return nil, err
				}
			}
		}

		if err := appendPPAs(ppas); err != nil {
			return nil, err
		}
	}

	return candidates, nil
}

func keysOnlyEvidence(base Evidence) Evidence {
	out := Evidence{Keys: slices.Clone(base.Keys)}
	if len(base.keyPaths) > 0 {
		out.keyPaths = make(map[string][]string, len(base.keyPaths))
		for k, paths := range base.keyPaths {
			out.keyPaths[k] = slices.Clone(paths)
		}
	}
	return out
}

func classifyVerifyError(err error) string {
	var ve *verifyError
	if errors.As(err, &ve) && ve.reason != "" {
		return ve.reason
	}
	if errors.Is(err, errPackageNotFound) {
		return reasonNoMatch
	}
	return reasonVerifyFail
}

func normalizePackageNames(names []string) []string {
	var out []string
	seen := make(map[string]bool, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func formatPackageSample(names []string, limit int) string {
	if len(names) == 0 {
		return ""
	}
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, ..., +%d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

func exhaustionError(pattern string, stats *discoveryStats) error {
	pageWord := "pages"
	if stats.pagesTried == 1 {
		pageWord = "page"
	}
	sourceWord := "sources"
	if stats.sourcesTried == 1 {
		sourceWord = "source"
	}
	reasonSummary := formatReasonCounts(stats.reasons)
	hint := ""
	if stats.confirmedMiss > 0 && len(stats.availablePkgs) > 0 {
		sample := strings.Join(stats.availablePkgs, ", ")
		if stats.availableMore {
			sample += ", ..."
		}
		hint = "; available packages in verified sources include: " + sample
	}
	return fmt.Errorf(
		"no repository verified package %q after checking %d %s and %d %s (confirmed misses: %d, verification failures: %d; reasons: %s)%s; rerun with -v for details",
		pattern, stats.pagesTried, pageWord, stats.sourcesTried, sourceWord, stats.confirmedMiss, stats.verifyFailures, reasonSummary, hint,
	)
}

func formatReasonCounts(reasons map[string]int) string {
	if len(reasons) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s: %d", k, reasons[k])
	}
	return strings.Join(parts, ", ")
}

func dedupURLs(urls []string) []string {
	seen := make(map[string]bool, len(urls))
	var out []string
	for _, raw := range urls {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key := canonicalURLKey(trimmed)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	return out
}

func canonicalURLKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return trimmed
	}
	u.Fragment = ""
	u.RawFragment = ""
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.RequestURI()
}

func canonicalSourceURIKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return trimmed
	}
	u.Fragment = ""
	u.RawFragment = ""
	if u.Path != "/" {
		u.Path = strings.TrimRight(u.Path, "/")
	}
	if u.RawPath != "" && u.RawPath != "/" {
		u.RawPath = strings.TrimRight(u.RawPath, "/")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.RequestURI()
}

func candidateIdentity(c Candidate) string {
	return canonicalURLKey(c.KeyURL) + "\x00" +
		strings.ToUpper(strings.TrimSpace(c.Fingerprint)) + "\x00" +
		canonicalSourceURIKey(c.Source.URI) + "\x00" +
		strings.ToLower(c.Source.Suite) + "\x00" +
		strings.Join(c.Source.Components, " ") + "\x00" +
		strings.Join(c.Source.Architectures, " ")
}
