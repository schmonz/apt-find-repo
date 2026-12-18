package finder

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// compilePackageGlob compiles a package glob where only '*' and '?' are wildcards
// and all other characters (including punctuation and backslashes) match literally
// against the entire package name.
func compilePackageGlob(glob string) (*regexp.Regexp, error) {
	if glob == "" {
		return nil, fmt.Errorf("empty package pattern")
	}
	var sb strings.Builder
	sb.WriteByte('^')
	for _, r := range glob {
		switch r {
		case '*':
			sb.WriteString(".*")
		case '?':
			sb.WriteByte('.')
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	sb.WriteByte('$')
	return regexp.Compile(sb.String())
}

// matchPackages returns sorted, deduplicated package names matching the entire
// glob pattern. Only '*' and '?' act as wildcards; all other characters match literally.
func matchPackages(pattern string, packages []string) []string {
	re, err := compilePackageGlob(pattern)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var matched []string
	for _, pkg := range packages {
		if !seen[pkg] && re.MatchString(pkg) {
			seen[pkg] = true
			matched = append(matched, pkg)
		}
	}
	slices.Sort(matched)
	return matched
}

const maxPackagesLineBytes = 4 * 1024 * 1024

// parsePackages streams Debian Packages or apt-cache dumpavail records from r.
// When arch is non-empty, only records with Architecture equal to arch or "all" are returned.
func parsePackages(r io.Reader, arch string) ([]string, error) {
	var packages []string
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxPackagesLineBytes)

	var pkgName, stanzaArch string
	flush := func() {
		if pkgName != "" && (arch == "" || stanzaArch == arch || stanzaArch == "all") {
			if !seen[pkgName] {
				seen[pkgName] = true
				packages = append(packages, pkgName)
			}
		}
		pkgName = ""
		stanzaArch = ""
	}

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "Package:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				pkgName = strings.TrimSpace(parts[1])
			}
		} else if strings.HasPrefix(line, "Architecture:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				stanzaArch = strings.TrimSpace(parts[1])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	flush()

	return packages, nil
}
