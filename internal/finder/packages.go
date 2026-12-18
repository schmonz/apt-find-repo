package finder

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// parseDebLine extracts URL, distribution, and component from a deb source line
func parseDebLine(debLine string) (url, dist, component string, err error) {
	// Remove leading "deb" or "deb-src"
	line := strings.TrimPrefix(debLine, "deb-src")
	line = strings.TrimPrefix(line, "deb")
	line = strings.TrimSpace(line)

	// Strip options like [arch=amd64 signed-by=...]
	re := regexp.MustCompile(`^\[([^\]]+)\]\s+`)
	line = re.ReplaceAllString(line, "")

	// Parse: URL DIST COMPONENT [COMPONENT...]
	parts := strings.Fields(line)
	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("invalid deb line format")
	}

	url = parts[0]
	dist = parts[1]
	component = parts[2] // take first component

	return url, dist, component, nil
}

// FetchPackageList retrieves the list of packages from a deb repository
func FetchPackageList(debLine string) ([]string, error) {
	url, dist, comp, err := parseDebLine(debLine)
	if err != nil {
		return nil, err
	}

	// Remove trailing slash from URL to avoid double slashes
	url = strings.TrimSuffix(url, "/")

	// Try common architectures
	arches := []string{"amd64", "all"}

	var lastErr error
	for _, arch := range arches {
		// Try Packages.gz first (smaller), then uncompressed
		urls := []string{
			fmt.Sprintf("%s/dists/%s/%s/binary-%s/Packages.gz", url, dist, comp, arch),
			fmt.Sprintf("%s/dists/%s/%s/binary-%s/Packages", url, dist, comp, arch),
		}

		for _, pkgURL := range urls {
			packages, err := fetchAndParsePackages(pkgURL)
			if err != nil {
				lastErr = err
				continue
			}
			if len(packages) > 0 {
				return packages, nil
			}
		}
	}

	// If all attempts failed, return the last error instead of empty list
	if lastErr != nil {
		return nil, fmt.Errorf("failed to fetch package list: %w", lastErr)
	}

	return []string{}, nil
}

// fetchAndParsePackages downloads and parses a Packages file
func fetchAndParsePackages(url string) ([]string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, fmt.Errorf("GET failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}

	var reader io.Reader = resp.Body

	// Decompress if gzipped
	if strings.HasSuffix(url, ".gz") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		reader = gz
	}

	return parsePackages(reader, "")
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

// parsePackagesFile extracts package names from Debian Packages file format
func parsePackagesFile(data []byte) []string {
	packages, _ := parsePackages(bytes.NewReader(data), "")
	return packages
}
