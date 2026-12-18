package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"apt-find-repo/internal/finder"
)

var verbose bool

func main() {
	flag.BoolVar(&verbose, "v", false, "verbose output")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintf(os.Stderr, "Usage: apt-find-repo [-v] <package-glob> [url]\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "Finds a signed repository and validates that it provides packages matching\n")
		fmt.Fprintf(os.Stderr, "the glob pattern, then configures apt to use it.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "If URL is omitted, searches the web for the package and tries candidate\n")
		fmt.Fprintf(os.Stderr, "repositories automatically.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "Examples:\n")
		fmt.Fprintf(os.Stderr, "  sudo apt-find-repo tailscale\n")
		fmt.Fprintf(os.Stderr, "  sudo apt-find-repo tailscale https://tailscale.com/kb/1039/install-ubuntu-2004\n")
		fmt.Fprintf(os.Stderr, "  sudo apt-find-repo 'tailscale*' https://tailscale.com/kb/...\n")
		os.Exit(1)
	}

	packageGlob := args[0]

	// Automatically append wildcard suffix if not already present
	// This allows "noson" to match "noson-app", etc.
	if !strings.Contains(packageGlob, "*") && !strings.Contains(packageGlob, "?") {
		packageGlob = packageGlob + "*"
	}
	var url string
	var candidateURLs []string

	if len(args) == 2 {
		// Explicit URL provided
		url = args[1]
		candidateURLs = []string{url}
	} else {
		// Auto-discover: search the web
		if verbose {
			fmt.Fprintf(os.Stderr, "Searching for %s repositories...\n", packageGlob)
		}
		candidateURLs = searchForRepo(packageGlob)
		if len(candidateURLs) == 0 {
			fmt.Fprintf(os.Stderr, "Error: no candidate repositories found\n")
			os.Exit(1)
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "Found %d candidate URLs to try\n", len(candidateURLs))
		}
	}

	// Try each candidate URL until we find one that works
	type candidateResult struct {
		url             string
		gpgURL          string
		debLine         string
		matchedPackages []string
	}

	var result *candidateResult
	userProvidedURL := len(args) == 2
	fetch := finder.NewFetch(nil)

	for i, candidateURL := range candidateURLs {
		if verbose {
			fmt.Fprintf(os.Stderr, "Trying [%d/%d]: %s\n", i+1, len(candidateURLs), candidateURL)
		}

		body, err := fetch(context.Background(), candidateURL)
		if err != nil {
			if verbose {
				fmt.Fprintf(os.Stderr, "  Failed to fetch: %v\n", err)
			}
			if userProvidedURL {
				fmt.Fprintf(os.Stderr, "Error: failed to fetch URL: %v\n", err)
				os.Exit(1)
			}
			continue
		}

		htmlContent := string(body)
		gpgURLs, debLines := finder.ParseRepoPage(htmlContent)
		if len(debLines) == 0 {
			links := finder.ListLinks(htmlContent)
			if len(links) > 0 {
				debLines = finder.FollowLists(links, func(listURL string) ([]byte, error) {
					if verbose {
						fmt.Fprintf(os.Stderr, "  Following .list file: %s\n", listURL)
					}
					return fetch(context.Background(), listURL)
				})
			}
		}

		if len(gpgURLs) > 0 && len(debLines) > 0 {
			if verbose {
				fmt.Fprintf(os.Stderr, "  Found GPG keys and deb sources!\n")
			}
		} else {
			// If no keys/sources found, look for install scripts
			if verbose {
				fmt.Fprintf(os.Stderr, "  No keys/sources on page, checking for install scripts...\n")
			}

			scriptURLs := findInstallScripts(htmlContent)
			for _, scriptURL := range scriptURLs {
				if verbose {
					fmt.Fprintf(os.Stderr, "  Fetching script: %s\n", scriptURL)
				}

				scriptBody, err := fetch(context.Background(), scriptURL)
				if err != nil {
					continue
				}

				scriptGPGs, scriptDebs := parseInstallScript(string(scriptBody), fetch)
				gpgURLs = append(gpgURLs, scriptGPGs...)
				debLines = append(debLines, scriptDebs...)
				if len(gpgURLs) > 0 && len(debLines) > 0 {
					if verbose {
						fmt.Fprintf(os.Stderr, "  Found GPG keys and deb sources in script!\n")
					}
					break
				}
			}

			// If still no keys/sources, check for PPAs
			if len(gpgURLs) == 0 || len(debLines) == 0 {
				ppas := finder.FindPPAs(htmlContent)
				if len(ppas) > 0 {
					if verbose {
						fmt.Fprintf(os.Stderr, "  Found PPA references, checking Launchpad...\n")
					}

					// Detect system for PPA codename mapping
					sysInfo, err := finder.DetectSystem()
					if err != nil {
						if verbose {
							fmt.Fprintf(os.Stderr, "  Could not detect system for PPA: %v\n", err)
						}
					} else {
						for _, ppa := range ppas {
							if verbose {
								fmt.Fprintf(os.Stderr, "  Fetching PPA info: %s\n", ppa)
							}

							results, err := fetchPPAResults(context.Background(), fetch, ppa, sysInfo)
							if err != nil {
								if verbose {
									fmt.Fprintf(os.Stderr, "  Failed to fetch PPA info: %v\n", err)
								}
								continue
							}

							// Add all results (primary + LTS fallback if applicable)
							for _, result := range results {
								gpgURLs = append(gpgURLs, result.GPGURL)
								debLines = append(debLines, result.DebLine)
							}

							if verbose {
								if len(results) > 1 {
									fmt.Fprintf(os.Stderr, "  Found PPA key and source (with LTS fallback)!\n")
								} else {
									fmt.Fprintf(os.Stderr, "  Found PPA key and source!\n")
								}
							}
							break // Use first successful PPA
						}
					}
				}
			}
		}

		// If we didn't find both keys and sources, try next candidate
		if len(gpgURLs) == 0 || len(debLines) == 0 {
			if verbose {
				fmt.Fprintf(os.Stderr, "  No keys/sources found\n")
			}
			if userProvidedURL {
				if len(gpgURLs) == 0 {
					fmt.Fprintf(os.Stderr, "Error: no GPG keys found\n")
				} else {
					fmt.Fprintf(os.Stderr, "Error: no deb sources found\n")
				}
				os.Exit(1)
			}
			continue
		}

		// Detect system for source filtering
		sysInfo, err := finder.DetectSystem()
		if err != nil && verbose {
			fmt.Fprintf(os.Stderr, "  Warning: could not detect system: %v\n", err)
		}

		// Try to match keys to sources (with system-aware filtering)
		var matches []finder.Match
		if sysInfo != nil {
			matches, err = finder.MatchKeysToSourcesWithSystem(gpgURLs, debLines, sysInfo)
		} else {
			matches, err = finder.MatchKeysToSources(gpgURLs, debLines)
		}
		if err != nil {
			if verbose {
				fmt.Fprintf(os.Stderr, "  %v\n", err)
			}
			if userProvidedURL {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				os.Exit(1)
			}
			continue
		}

		// Use first match
		match := matches[0]

		if verbose {
			fmt.Fprintf(os.Stderr, "  Matched key: %s\n", match.GPGURL)
			fmt.Fprintf(os.Stderr, "  Matched source: %s\n", match.DebLine)
		}

		// Fetch package list
		if verbose {
			fmt.Fprintf(os.Stderr, "  Fetching package list...\n")
		}

		packages, err := finder.FetchPackageList(match.DebLine)
		if err != nil {
			if verbose {
				fmt.Fprintf(os.Stderr, "  Error fetching packages: %v\n", err)
			}
			if userProvidedURL {
				fmt.Fprintf(os.Stderr, "Error fetching packages: %v\n", err)
				os.Exit(1)
			}
			continue
		}

		if verbose {
			fmt.Fprintf(os.Stderr, "  Found %d packages in repository\n", len(packages))
		}

		// Validate package glob matches at least one package
		matched, matchedPackages := validatePackageGlob(packageGlob, packages)
		if !matched {
			if verbose {
				fmt.Fprintf(os.Stderr, "  No packages matching '%s' found\n", packageGlob)
			}
			if userProvidedURL {
				fmt.Fprintf(os.Stderr, "Error: no packages matching '%s' found in repository\n", packageGlob)
				fmt.Fprintf(os.Stderr, "Available packages: %s\n", strings.Join(packages, ", "))
				os.Exit(1)
			}
			continue
		}

		// Success! We found a working repository
		result = &candidateResult{
			url:             candidateURL,
			gpgURL:          match.GPGURL,
			debLine:         match.DebLine,
			matchedPackages: matchedPackages,
		}
		break
	}

	// Check if we found a working candidate
	if result == nil {
		fmt.Fprintf(os.Stderr, "Error: no working repository found\n")
		os.Exit(1)
	}

	url = result.url
	if verbose {
		fmt.Fprintf(os.Stderr, "Found GPG key: %s\n", result.gpgURL)
		fmt.Fprintf(os.Stderr, "Found source: %s\n", result.debLine)
		fmt.Fprintf(os.Stderr, "Matched packages: %s\n", strings.Join(result.matchedPackages, ", "))
	}

	// Generate paths based on the package name the user searched for
	keyPath, _ := finder.GenerateKeyPath(result.gpgURL, packageGlob)
	sourcesEntry, sourcesFilename := finder.GenerateSourcesEntry(result.debLine, keyPath)

	// Check conflicts
	keyExists, sourceExists := finder.CheckConflicts(keyPath, sourcesFilename)
	if keyExists {
		fmt.Fprintf(os.Stderr, "Error: key already exists at %s\n", keyPath)
		os.Exit(1)
	}
	if sourceExists {
		sourcesPath := filepath.Join("/etc/apt/sources.list.d", sourcesFilename)
		fmt.Fprintf(os.Stderr, "Error: source already exists at %s\n", sourcesPath)
		os.Exit(1)
	}

	// Fetch key
	if verbose {
		fmt.Fprintf(os.Stderr, "Fetching key from %s\n", result.gpgURL)
	}
	keyData, err := fetch(context.Background(), result.gpgURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error fetching key: %v\n", err)
		os.Exit(1)
	}

	// Normalize key
	normalizedKey, err := finder.NormalizeKey(keyData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error processing key: %v\n", err)
		os.Exit(1)
	}

	// Commit with etckeeper before making changes
	etckeeperCommit("before", packageGlob, verbose)

	// Write key
	if verbose {
		fmt.Fprintf(os.Stderr, "Writing %s\n", keyPath)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Error creating keyrings directory: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(keyPath, normalizedKey, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing key: %v\n", err)
		os.Exit(1)
	}

	// Write sources file
	sourcesPath := filepath.Join("/etc/apt/sources.list.d", sourcesFilename)
	if verbose {
		fmt.Fprintf(os.Stderr, "Writing %s\n", sourcesPath)
	}
	if err := os.WriteFile(sourcesPath, []byte(sourcesEntry+"\n"), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing sources file: %v\n", err)
		os.Exit(1)
	}

	// Commit with etckeeper after making changes
	etckeeperCommit("after", packageGlob, verbose)

	if verbose {
		fmt.Fprintf(os.Stderr, "Configured repository for: %s\n", strings.Join(result.matchedPackages, ", "))
	}
}

// validatePackageGlob checks if the glob matches any packages
// Returns true and list of matched packages if there's a match
func validatePackageGlob(glob string, packages []string) (bool, []string) {
	var matched []string

	// Convert glob to regex pattern
	// Support simple wildcards: * matches anything, ? matches single char
	pattern := regexp.QuoteMeta(glob)
	pattern = strings.ReplaceAll(pattern, `\*`, ".*")
	pattern = strings.ReplaceAll(pattern, `\?`, ".")
	pattern = "^" + pattern + "$"

	re, err := regexp.Compile(pattern)
	if err != nil {
		// If regex fails, try exact match
		for _, pkg := range packages {
			if pkg == glob {
				return true, []string{pkg}
			}
		}
		return false, nil
	}

	for _, pkg := range packages {
		if re.MatchString(pkg) {
			matched = append(matched, pkg)
		}
	}

	return len(matched) > 0, matched
}

// searchForRepo searches for repository URLs using ddgr via finder.Search.
func searchForRepo(packageName string) []string {
	urls, err := finder.Search(context.Background(), packageName)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "Search failed: %v\n", err)
		}
		return nil
	}
	return urls
}

type legacyPPAResult struct {
	GPGURL  string
	DebLine string
}

var legacyPPATokenRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// fetchPPAResults is a temporary CLI adapter until Task 7 switches main to Finder.Find.
func fetchPPAResults(ctx context.Context, fetch finder.Fetch, ppa string, sysInfo *finder.SystemInfo) ([]legacyPPAResult, error) {
	if !strings.HasPrefix(ppa, "ppa:") {
		return nil, fmt.Errorf("invalid PPA format: %s", ppa)
	}
	owner, name, ok := strings.Cut(strings.TrimPrefix(ppa, "ppa:"), "/")
	if !ok || strings.Contains(name, "/") ||
		!legacyPPATokenRe.MatchString(owner) || !legacyPPATokenRe.MatchString(name) ||
		strings.Contains(owner, "..") || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid PPA format: %s", ppa)
	}

	ubuntuCodename, err := sysInfo.GetUbuntuCodename()
	if err != nil {
		return nil, err
	}

	apiURL := fmt.Sprintf("https://api.launchpad.net/1.0/~%s/+archive/ubuntu/%s", owner, name)
	body, err := fetch(ctx, apiURL)
	if err != nil {
		return nil, err
	}

	var archive struct {
		SigningKeyFingerprint string `json:"signing_key_fingerprint"`
	}
	if err := json.Unmarshal(body, &archive); err != nil {
		return nil, err
	}

	fp := strings.ToUpper(strings.TrimSpace(archive.SigningKeyFingerprint))
	if len(fp) != 40 {
		return nil, fmt.Errorf("missing valid 40-hex signing_key_fingerprint")
	}
	for i := 0; i < len(fp); i++ {
		c := fp[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return nil, fmt.Errorf("missing valid 40-hex signing_key_fingerprint")
		}
	}

	gpgURL := fmt.Sprintf("https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x%s", fp)
	results := []legacyPPAResult{
		{
			GPGURL:  gpgURL,
			DebLine: fmt.Sprintf("deb [arch=%s] https://ppa.launchpadcontent.net/%s/%s/ubuntu %s main", sysInfo.Architecture, owner, name, ubuntuCodename),
		},
	}
	if strings.EqualFold(sysInfo.OSName, "ubuntu") {
		if lts := finder.GetNearestPastLTS(sysInfo.Codename); lts != "" && lts != ubuntuCodename {
			results = append(results, legacyPPAResult{
				GPGURL:  gpgURL,
				DebLine: fmt.Sprintf("deb [arch=%s] https://ppa.launchpadcontent.net/%s/%s/ubuntu %s main", sysInfo.Architecture, owner, name, lts),
			})
		}
	}
	return results, nil
}

// findInstallScripts extracts URLs to shell scripts from HTML
// Limit to 2 scripts max to avoid fetching too many false positives
func findInstallScripts(html string) []string {
	var scripts []string

	// Look for curl/wget commands with shell script URLs
	// Be strict: only match .sh files or /install.sh specifically
	patterns := []string{
		// curl/wget with .sh files
		`(?:curl|wget)[^\n]*?(https?://[^\s'"]+\.sh)`,
		// Direct links to .sh files
		`href=["'](https?://[^\s'"]+\.sh)["']`,
		// Specific /install.sh or /install (no other path components after)
		`(?:curl|wget)[^\n]*?(https?://[^\s'"]+/install\.sh)`,
		`(?:curl|wget)[^\n]*?(https?://[^\s'"]+/install)(?:\s|$|["'])`,
		`href=["'](https?://[^\s'"]+/install\.sh)["']`,
		`href=["'](https?://[^\s'"]+/install)["']`,
	}

	seen := make(map[string]bool)
	for _, pattern := range patterns {
		re := regexp.MustCompile(pattern)
		matches := re.FindAllStringSubmatch(html, -1)
		for _, match := range matches {
			if len(match) > 1 && !seen[match[1]] {
				// Additional validation: URL should not contain common non-script paths
				url := match[1]
				if strings.Contains(url, "/installer") ||
					strings.Contains(url, "/installation") ||
					strings.Contains(url, "/installing") {
					continue // Skip false positives like /installation-guide
				}
				scripts = append(scripts, url)
				seen[url] = true

				// Limit to 2 scripts max
				if len(scripts) >= 2 {
					return scripts
				}
			}
		}
	}

	return scripts
}

// parseInstallScript extracts GPG keys and deb sources from shell scripts
func parseInstallScript(script string, fetch finder.Fetch) ([]string, []string) {
	var gpgURLs []string
	var debLines []string

	// Look for GPG key URLs (without variables)
	keyPatterns := []string{
		`https?://[^\s'"$]+\.(?:gpg|asc|key)`,
		`https?://[^\s'"$]+/gpg[^a-zA-Z]`,
		`https?://[^\s'"$]+\.noarmor\.gpg`,
	}

	seenKeys := make(map[string]bool)
	for _, pattern := range keyPatterns {
		re := regexp.MustCompile(pattern)
		matches := re.FindAllString(script, -1)
		for _, match := range matches {
			if !seenKeys[match] {
				gpgURLs = append(gpgURLs, match)
				seenKeys[match] = true
			}
		}
	}

	// Look for URL patterns with shell variables and try to resolve them
	// Common patterns like: "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION.noarmor.gpg"
	keyVarPatterns := []string{
		`https?://[^"'\s]*\$[A-Z_]+[^"'\s]*\.gpg`,
		`https?://[^"'\s]*\$[A-Z_]+[^"'\s]*\.asc`,
		`https?://[^"'\s]*\$[A-Z_]+[^"'\s]*\.key`,
	}

	// Common substitutions for Debian/Ubuntu systems
	substitutions := []map[string]string{
		{"TRACK": "stable", "OS": "ubuntu", "VERSION": "jammy"},
		{"TRACK": "stable", "OS": "ubuntu", "VERSION": "focal"},
		{"TRACK": "stable", "OS": "debian", "VERSION": "bookworm"},
		{"TRACK": "stable", "OS": "debian", "VERSION": "bullseye"},
	}

	for _, pattern := range keyVarPatterns {
		re := regexp.MustCompile(pattern)
		matches := re.FindAllString(script, -1)
		for _, match := range matches {
			// Try each substitution
			for _, subst := range substitutions {
				resolved := match
				for varName, value := range subst {
					resolved = strings.ReplaceAll(resolved, "$"+varName, value)
				}
				if !seenKeys[resolved] {
					gpgURLs = append(gpgURLs, resolved)
					seenKeys[resolved] = true
				}
			}
		}
	}

	// Look for .list file URLs with variables that contain deb sources
	listPattern := regexp.MustCompile(`https?://[^"'\s]*\$[A-Z_]+[^"'\s]*\.list`)
	listMatches := listPattern.FindAllString(script, -1)

	seenListURLs := make(map[string]bool)
	seenDebs := make(map[string]bool)

	for _, match := range listMatches {
		// Try each substitution
		for _, subst := range substitutions {
			resolved := match
			for varName, value := range subst {
				resolved = strings.ReplaceAll(resolved, "$"+varName, value)
			}

			if seenListURLs[resolved] {
				continue
			}
			seenListURLs[resolved] = true

			// Fetch the .list file and extract deb lines
			listBody, err := fetch(context.Background(), resolved)
			if err != nil {
				continue
			}

			// Parse deb lines from the .list file
			listDebPattern := regexp.MustCompile(`deb\s+(?:\[[^\]]+\]\s+)?https?://[^\s]+(?:\s+[a-zA-Z0-9][a-zA-Z0-9._-]*)+`)
			listDebMatches := listDebPattern.FindAllString(string(listBody), -1)
			for _, debMatch := range listDebMatches {
				line := strings.TrimRight(debMatch, `"';|`)
				line = regexp.MustCompile(`\s+`).ReplaceAllString(strings.TrimSpace(line), " ")
				if !seenDebs[line] {
					debLines = append(debLines, line)
					seenDebs[line] = true
				}
			}
		}
	}

	// Look for deb source lines directly in the script
	debPattern := regexp.MustCompile(`deb\s+(?:\[[^\]]+\]\s+)?https?://[^\s$]+(?:\s+[a-zA-Z0-9][a-zA-Z0-9._-]*)+`)
	matches := debPattern.FindAllString(script, -1)

	for _, match := range matches {
		// Clean up the line
		line := strings.TrimRight(match, `"';|`)
		line = regexp.MustCompile(`\s+`).ReplaceAllString(strings.TrimSpace(line), " ")
		if !seenDebs[line] {
			debLines = append(debLines, line)
			seenDebs[line] = true
		}
	}

	return gpgURLs, debLines
}

// extractRepoName tries to get a reasonable name from the URL
func extractRepoName(url string) string {
	// Try to extract from GitHub-style URLs
	re := regexp.MustCompile(`github\.com/[^/]+/([^/]+)`)
	if matches := re.FindStringSubmatch(url); len(matches) > 1 {
		return strings.TrimSuffix(matches[1], ".git")
	}

	// Fall back to domain
	re = regexp.MustCompile(`https?://([^/]+)`)
	if matches := re.FindStringSubmatch(url); len(matches) > 1 {
		return strings.Split(matches[1], ".")[0]
	}

	return "repo"
}

// etckeeperCommit creates a git commit via etckeeper if it's in use
func etckeeperCommit(when string, packageName string, verbose bool) {
	// Check if etckeeper is installed and initialized
	if !isEtckeeperInUse() {
		return
	}

	var message string
	if when == "before" {
		message = fmt.Sprintf("apt-find-repo: before adding repository for %s", packageName)
	} else {
		message = fmt.Sprintf("apt-find-repo: after adding repository for %s", packageName)
	}

	cmd := exec.Command("etckeeper", "commit", message)
	cmd.Dir = "/etc"

	if verbose {
		fmt.Fprintf(os.Stderr, "Running etckeeper commit...\n")
	}

	// Run etckeeper commit, ignore errors (e.g., "nothing to commit")
	output, err := cmd.CombinedOutput()
	if err != nil && verbose {
		// Only show if it's not a "nothing to commit" message
		if !strings.Contains(string(output), "nothing to commit") {
			fmt.Fprintf(os.Stderr, "etckeeper commit: %v\n", err)
		}
	}
}

// isEtckeeperInUse checks if etckeeper is installed and initialized
func isEtckeeperInUse() bool {
	// Check if etckeeper command exists
	if _, err := exec.LookPath("etckeeper"); err != nil {
		return false
	}

	// Check if /etc/.git exists (etckeeper initialized)
	if _, err := os.Stat("/etc/.git"); err != nil {
		return false
	}

	return true
}
