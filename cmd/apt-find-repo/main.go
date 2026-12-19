package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"apt-find-repo/internal/finder"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts, _ := parseCLIArgs(os.Args[1:], io.Discard)
	verbose := opts.verbose
	searchMode := opts.search
	find := func(ctx context.Context, pattern, page string) (finder.Result, error) {
		sysInfo, err := finder.DetectSystem()
		if err != nil {
			return finder.Result{}, err
		}
		fetch := finder.NewFetch(nil)
		var logOut io.Writer
		if verbose {
			logOut = os.Stderr
		}
		var primarySearch, fallbackSearch func(context.Context, string) ([]string, error)
		if strings.TrimSpace(page) == "" {
			primarySearch, fallbackSearch, err = finder.NewConfiguredSearch(searchMode, nil, logOut)
			if err != nil {
				return finder.Result{}, err
			}
		}
		f := finder.Finder{
			System:         *sysInfo,
			Fetch:          fetch,
			Search:         primarySearch,
			FallbackSearch: fallbackSearch,
			Verify:         finder.NewVerifier(fetch, *sysInfo),
			Log:            logOut,
		}
		return f.Find(ctx, pattern, page)
	}
	apply := func(name string, result finder.Result) error {
		if !finder.CheckPrivileges() {
			return fmt.Errorf("root privileges are required to install repository files; rerun with sudo or use --dry-run")
		}
		return install(aptRoot, name, result, func(when string) {
			etckeeperCommit(when, name, verbose, os.Stderr)
		})
	}

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, find, apply); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

type cliOptions struct {
	verbose bool
	dryRun  bool
	exact   bool
	search  string
	posArgs []string
}

func isValidSearchMode(mode string) bool {
	switch mode {
	case "auto", "kagi", "brave", "searxng", "ddgr", "github", "launchpad":
		return true
	default:
		return false
	}
}

func parseCLIArgs(args []string, stderr io.Writer) (cliOptions, error) {
	fs := flag.NewFlagSet("apt-find-repo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts cliOptions
	fs.BoolVar(&opts.verbose, "v", false, "verbose output")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "preview repository configuration without writing files")
	fs.BoolVar(&opts.exact, "exact", false, "match exact package name instead of prefix")
	fs.StringVar(&opts.search, "search", "auto", "search backend: auto, kagi, brave, searxng, ddgr, github, launchpad")
	fs.Usage = func() { printUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	opts.search = strings.ToLower(strings.TrimSpace(opts.search))
	if opts.search == "" {
		opts.search = "auto"
	}
	if !isValidSearchMode(opts.search) {
		return cliOptions{}, fmt.Errorf("unsupported --search backend %q (supported: auto, kagi, brave, searxng, ddgr, github, launchpad)", opts.search)
	}
	opts.posArgs = fs.Args()
	return opts, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "Usage: apt-find-repo [-v] [--dry-run] [--exact] [--search <backend>] <package-glob> [url]\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "Finds a signed repository and validates that it provides packages matching\n")
	fmt.Fprintf(w, "the glob pattern, then configures apt to use it.\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "If URL is omitted, searches the web for the package and tries candidate\n")
	fmt.Fprintf(w, "repositories automatically.\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "Examples:\n")
	fmt.Fprintf(w, "  apt-find-repo --dry-run tailscale\n")
	fmt.Fprintf(w, "  sudo apt-find-repo tailscale\n")
	fmt.Fprintf(w, "  sudo apt-find-repo --exact tailscale https://tailscale.com/kb/1039/install-ubuntu-2004\n")
	fmt.Fprintf(w, "  sudo apt-find-repo 'tailscale*' https://tailscale.com/kb/...\n")
}

func run(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	find func(context.Context, string, string) (finder.Result, error),
	apply func(string, finder.Result) error,
) error {
	opts, err := parseCLIArgs(args, stderr)
	if err != nil {
		return err
	}
	verbose, dryRun, exact, posArgs := opts.verbose, opts.dryRun, opts.exact, opts.posArgs
	if len(posArgs) < 1 || len(posArgs) > 2 {
		printUsage(stderr)
		return fmt.Errorf("expected 1 or 2 arguments, got %d", len(posArgs))
	}

	rawName := posArgs[0]
	trimmed := strings.TrimSpace(rawName)
	if exact && strings.ContainsAny(trimmed, "*?") {
		return fmt.Errorf("wildcards are not allowed with --exact: %q", trimmed)
	}
	baseName, err := sanitizeBaseName(rawName)
	if err != nil {
		return err
	}

	pattern := trimmed
	if !exact && !strings.ContainsAny(pattern, "*?") {
		pattern += "*"
	}

	var page string
	if len(posArgs) == 2 {
		page = posArgs[1]
	}

	if !dryRun && apply == nil {
		return fmt.Errorf("apply function is nil")
	}
	if find == nil {
		return fmt.Errorf("find function is nil")
	}
	result, err := find(ctx, pattern, page)
	if err != nil {
		return err
	}

	plan, err := planInstall(aptRoot, baseName, result)
	if err != nil {
		return err
	}

	if err := writeSummary(stdout, result); err != nil {
		return err
	}

	if dryRun {
		if _, err := fmt.Fprintf(stdout, "Key path: %s\nSource path: %s\n\n%s", plan.keyPath, plan.sourcePath, plan.sourceContent); err != nil {
			return err
		}
		return nil
	}

	if verbose {
		fmt.Fprintf(stderr, "Writing %s and %s\n", plan.keyPath, plan.sourcePath)
	}
	return apply(baseName, result)
}

func writeSummary(w io.Writer, result finder.Result) error {
	arch := result.Arch
	if arch == "" {
		arch = strings.Join(result.Candidate.Source.Architectures, " ")
	}
	if _, err := fmt.Fprintf(w, "Page: %s\n", result.Candidate.Page); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "URI: %s\n", result.Candidate.Source.URI); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Suite: %s\n", result.Candidate.Source.Suite); err != nil {
		return err
	}
	if len(result.Candidate.Source.Components) > 0 {
		if _, err := fmt.Fprintf(w, "Components: %s\n", strings.Join(result.Candidate.Source.Components, " ")); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Architecture: %s\n", arch); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Packages: %s\n", strings.Join(result.Packages, ", ")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Key URL: %s\n", result.Candidate.KeyURL); err != nil {
		return err
	}
	fingerprint := result.Key.Fingerprint
	if len(result.Key.Fingerprints) > 0 {
		fingerprint = strings.Join(result.Key.Fingerprints, ", ")
	}
	if _, err := fmt.Fprintf(w, "Fingerprint: %s\n", fingerprint); err != nil {
		return err
	}
	if result.Candidate.Fallback != "" {
		if _, err := fmt.Fprintf(w, "Fallback: %s\n", result.Candidate.Fallback); err != nil {
			return err
		}
	}
	return nil
}

// etckeeperCommit creates a git commit via etckeeper if it's in use
func etckeeperCommit(when, packageName string, verbose bool, stderr io.Writer) {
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
		fmt.Fprintf(stderr, "Running etckeeper commit...\n")
	}

	// Run etckeeper commit, ignore errors (e.g., "nothing to commit")
	output, err := cmd.CombinedOutput()
	if err != nil && verbose {
		if !strings.Contains(string(output), "nothing to commit") {
			fmt.Fprintf(stderr, "etckeeper commit: %v\n", err)
		}
	}
}

// isEtckeeperInUse checks if etckeeper is installed and initialized
func isEtckeeperInUse() bool {
	if _, err := exec.LookPath("etckeeper"); err != nil {
		return false
	}
	if _, err := os.Stat("/etc/.git"); err != nil {
		return false
	}
	return true
}
