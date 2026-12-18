package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

	var page string
	if len(args) == 2 {
		page = args[1]
	}

	sysInfo, err := finder.DetectSystem()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fetch := finder.NewFetch(nil)
	var logOut io.Writer
	if verbose {
		logOut = os.Stderr
	}

	f := finder.Finder{
		System: *sysInfo,
		Fetch:  fetch,
		Search: finder.Search,
		Verify: finder.NewVerifier(fetch, *sysInfo),
		Log:    logOut,
	}

	result, err := f.Find(context.Background(), packageGlob, page)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if verbose {
		fmt.Fprintf(os.Stderr, "Selected page: %s\n", result.Candidate.Page)
		fmt.Fprintf(os.Stderr, "Found GPG key: %s (%s)\n", result.Candidate.KeyURL, result.Key.Fingerprint)
		fmt.Fprintf(os.Stderr, "Found source: %s %s %s\n", result.Candidate.Source.URI, result.Candidate.Source.Suite, strings.Join(result.Candidate.Source.Components, " "))
		if result.Candidate.Fallback != "" {
			fmt.Fprintf(os.Stderr, "Fallback: %s\n", result.Candidate.Fallback)
		}
		fmt.Fprintf(os.Stderr, "Matched packages: %s\n", strings.Join(result.Packages, ", "))
	}

	// Generate paths based on the package name the user searched for,
	// using the validated key extension returned by discovery.
	baseKeyPath, _ := finder.GenerateKeyPath(result.Candidate.KeyURL, packageGlob)
	keyPath := strings.TrimSuffix(baseKeyPath, filepath.Ext(baseKeyPath)) + result.Key.Extension
	if keyPath == "/etc/apt/keyrings/"+result.Key.Extension {
		fmt.Fprintf(os.Stderr, "Error: could not derive key filename from %q\n", packageGlob)
		os.Exit(1)
	}

	sourcesEntry := result.Candidate.Source.Render(keyPath)
	if sourcesEntry == "" {
		fmt.Fprintf(os.Stderr, "Error: failed to render source for %s\n", result.Candidate.Source.URI)
		os.Exit(1)
	}
	base := filepath.Base(keyPath)
	sourcesFilename := strings.TrimSuffix(base, filepath.Ext(base)) + ".sources"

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
	if err := os.WriteFile(keyPath, result.Key.Data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing key: %v\n", err)
		os.Exit(1)
	}

	// Write sources file
	sourcesPath := filepath.Join("/etc/apt/sources.list.d", sourcesFilename)
	if verbose {
		fmt.Fprintf(os.Stderr, "Writing %s\n", sourcesPath)
	}
	if err := os.WriteFile(sourcesPath, []byte(sourcesEntry), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing sources file: %v\n", err)
		os.Exit(1)
	}

	// Commit with etckeeper after making changes
	etckeeperCommit("after", packageGlob, verbose)

	if verbose {
		fmt.Fprintf(os.Stderr, "Configured repository for: %s\n", strings.Join(result.Packages, ", "))
	}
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
