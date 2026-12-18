package finder

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// SystemInfo contains information about the running system
type SystemInfo struct {
	OSName       string // "ubuntu" or "debian"
	Codename     string // "jammy", "focal", "bookworm", etc.
	Architecture string // "amd64", "arm64", etc.
}

// DetectSystem detects the running Debian/Ubuntu system
func DetectSystem() (*SystemInfo, error) {
	info := &SystemInfo{}

	// Detect architecture
	arch, err := detectArchitecture()
	if err != nil {
		return nil, fmt.Errorf("failed to detect architecture: %w", err)
	}
	info.Architecture = arch

	// Detect OS name and codename from /etc/os-release
	osName, codename, err := detectOSRelease()
	if err != nil {
		return nil, fmt.Errorf("failed to detect OS: %w", err)
	}
	info.OSName = osName
	info.Codename = codename

	return info, nil
}

// detectArchitecture uses dpkg to detect system architecture
func detectArchitecture() (string, error) {
	cmd := exec.Command("dpkg", "--print-architecture")
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

// detectOSRelease parses /etc/os-release to get OS name and codename
func detectOSRelease() (osName, codename string, err error) {
	file, err := os.Open("/etc/os-release")
	if err != nil {
		return "", "", err
	}
	defer file.Close()

	return parseOSRelease(file)
}

// parseOSRelease collects os-release fields and selects the base OS and codename.
// A nonempty UBUNTU_CODENAME takes precedence over VERSION_CODENAME regardless of order.
func parseOSRelease(r io.Reader) (osName, codename string, err error) {
	fields := make(map[string]string)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		fields[key] = val
	}

	if err := scanner.Err(); err != nil {
		return "", "", err
	}

	id := strings.ToLower(strings.TrimSpace(fields["ID"]))
	if id == "" {
		return "", "", fmt.Errorf("could not detect OS name or codename")
	}

	ubuntuCodename := strings.ToLower(strings.TrimSpace(fields["UBUNTU_CODENAME"]))
	versionCodename := strings.ToLower(strings.TrimSpace(fields["VERSION_CODENAME"]))

	if ubuntuCodename != "" {
		return "ubuntu", ubuntuCodename, nil
	}
	if versionCodename == "" {
		return "", "", fmt.Errorf("could not detect OS name or codename")
	}

	// Normalize OS names
	osName = id
	switch osName {
	case "ubuntu", "pop", "neon", "zorin", "tuxedo":
		osName = "ubuntu"
	case "debian", "raspbian":
		osName = "debian"
	}

	return osName, versionCodename, nil
}

// debianToUbuntu maps supported Debian codenames to Ubuntu equivalents for PPA compatibility.
var debianToUbuntu = map[string]string{
	"trixie":   "noble",  // Debian 13 (testing) ≈ Ubuntu 24.04
	"bookworm": "jammy",  // Debian 12 ≈ Ubuntu 22.04
	"bullseye": "focal",  // Debian 11 ≈ Ubuntu 20.04
	"buster":   "bionic", // Debian 10 ≈ Ubuntu 18.04
	"stretch":  "xenial", // Debian 9 ≈ Ubuntu 16.04
}

// GetUbuntuCodename returns the Ubuntu codename for the system.
// For Ubuntu-based systems, returns the actual codename.
// For supported Debian systems, maps to the known equivalent Ubuntu version.
// Returns an error for unsupported OS or Debian codename mappings.
func (s *SystemInfo) GetUbuntuCodename() (string, error) {
	osName := strings.ToLower(s.OSName)
	codename := strings.ToLower(s.Codename)

	switch osName {
	case "ubuntu":
		if codename == "" {
			return "", fmt.Errorf("empty Ubuntu codename")
		}
		return codename, nil
	case "debian":
		if ubuntuCodename, ok := debianToUbuntu[codename]; ok {
			return ubuntuCodename, nil
		}
		return "", fmt.Errorf("unsupported Debian codename %q for Ubuntu PPA mapping", s.Codename)
	default:
		return "", fmt.Errorf("unsupported OS %q (%q) for Ubuntu PPA mapping", s.OSName, s.Codename)
	}
}

// allowedSuites returns the permitted release suites for sys.
// Ordinary sources allow only the native codename.
// PPAs allow only known Ubuntu/Debian mappings and known non-LTS-to-LTS fallbacks.
func allowedSuites(sys SystemInfo, ppa bool) []string {
	osName := strings.ToLower(sys.OSName)
	codename := strings.ToLower(sys.Codename)
	if osName == "" || codename == "" {
		return nil
	}
	if !ppa {
		return []string{codename}
	}

	ubuntuCodename, err := (&SystemInfo{
		OSName:       osName,
		Codename:     codename,
		Architecture: sys.Architecture,
	}).GetUbuntuCodename()
	if err != nil {
		return nil
	}

	suites := []string{ubuntuCodename}
	if lts := GetNearestPastLTS(ubuntuCodename); lts != "" && lts != ubuntuCodename {
		suites = append(suites, lts)
	}
	return suites
}

// IsUbuntuLTS returns true if the Ubuntu codename is an LTS release
func IsUbuntuLTS(codename string) bool {
	codename = strings.ToLower(codename)
	ltsReleases := map[string]bool{
		"noble":  true, // 24.04 LTS
		"jammy":  true, // 22.04 LTS
		"focal":  true, // 20.04 LTS
		"bionic": true, // 18.04 LTS
		"xenial": true, // 16.04 LTS
		"trusty": true, // 14.04 LTS
	}
	return ltsReleases[codename]
}

// GetNearestPastLTS returns the nearest past LTS release for non-LTS Ubuntu releases
// Returns empty string if already on LTS or unknown codename
func GetNearestPastLTS(codename string) string {
	codename = strings.ToLower(codename)

	// If already LTS, no fallback needed
	if IsUbuntuLTS(codename) {
		return ""
	}

	// Map non-LTS releases to their nearest past LTS
	// Ordered from newest to oldest
	nonLTSToLTS := map[string]string{
		"questing": "noble",  // 25.10 → 24.04 LTS
		"plucky":   "noble",  // 25.04 → 24.04 LTS
		"oracular": "noble",  // 24.10 → 24.04 LTS
		"mantic":   "jammy",  // 23.10 → 22.04 LTS
		"lunar":    "jammy",  // 23.04 → 22.04 LTS
		"kinetic":  "jammy",  // 22.10 → 22.04 LTS
		"impish":   "focal",  // 21.10 → 20.04 LTS
		"hirsute":  "focal",  // 21.04 → 20.04 LTS
		"groovy":   "focal",  // 20.10 → 20.04 LTS
		"eoan":     "bionic", // 19.10 → 18.04 LTS
		"disco":    "bionic", // 19.04 → 18.04 LTS
		"cosmic":   "bionic", // 18.10 → 18.04 LTS
	}

	if lts, ok := nonLTSToLTS[codename]; ok {
		return lts
	}

	return ""
}

// debianRelease represents a Debian release from endoflife.date API
type debianRelease struct {
	Cycle       string `json:"cycle"`       // "13", "12", "11", etc.
	Codename    string `json:"codename"`    // "trixie", "bookworm", etc.
	ReleaseDate string `json:"releaseDate"` // "2023-06-10"
}

// ubuntuSeries represents an Ubuntu series from Launchpad API
type ubuntuSeries struct {
	Name         string `json:"name"`         // "noble", "jammy", etc.
	Version      string `json:"version"`      // "24.04", "22.04", etc.
	DateReleased string `json:"datereleased"` // "2024-04-25"
	Supported    bool   `json:"supported"`
}

type launchpadResponse struct {
	Entries []ubuntuSeries `json:"entries"`
}

// GetUbuntuCodenameFromAPI fetches release data from APIs and maps Debian to Ubuntu
// based on release dates. Returns the nearest Ubuntu LTS released before the Debian version.
func GetUbuntuCodenameFromAPI(debianCodename string) (string, error) {
	// Fetch Debian releases
	debianResp, err := http.Get("https://endoflife.date/api/debian.json")
	if err != nil {
		return "", fmt.Errorf("failed to fetch Debian releases: %w", err)
	}
	defer debianResp.Body.Close()

	debianBody, err := io.ReadAll(debianResp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read Debian releases: %w", err)
	}

	var debianReleases []debianRelease
	if err := json.Unmarshal(debianBody, &debianReleases); err != nil {
		return "", fmt.Errorf("failed to parse Debian releases: %w", err)
	}

	// Find the Debian release with matching codename
	var debianDate time.Time
	found := false
	for _, rel := range debianReleases {
		if strings.EqualFold(rel.Codename, debianCodename) {
			debianDate, err = time.Parse("2006-01-02", rel.ReleaseDate)
			if err != nil {
				return "", fmt.Errorf("failed to parse Debian release date: %w", err)
			}
			found = true
			break
		}
	}

	if !found {
		return "", fmt.Errorf("Debian codename '%s' not found in API", debianCodename)
	}

	// Fetch Ubuntu releases
	ubuntuResp, err := http.Get("https://api.launchpad.net/1.0/ubuntu/series")
	if err != nil {
		return "", fmt.Errorf("failed to fetch Ubuntu releases: %w", err)
	}
	defer ubuntuResp.Body.Close()

	ubuntuBody, err := io.ReadAll(ubuntuResp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read Ubuntu releases: %w", err)
	}

	var ubuntuData launchpadResponse
	if err := json.Unmarshal(ubuntuBody, &ubuntuData); err != nil {
		return "", fmt.Errorf("failed to parse Ubuntu releases: %w", err)
	}

	// Find nearest Ubuntu LTS released before the Debian release
	var bestMatch string
	minDiff := time.Duration(1<<63 - 1) // max duration

	for _, series := range ubuntuData.Entries {
		// Only consider LTS releases
		if !IsUbuntuLTS(series.Name) {
			continue
		}

		// Parse Ubuntu release date (RFC3339 format with timestamp)
		ubuntuDate, err := time.Parse(time.RFC3339, series.DateReleased)
		if err != nil {
			continue
		}

		// Find LTS released closest to (but ideally before) the Debian release
		diff := debianDate.Sub(ubuntuDate)

		// Prefer LTS released before Debian, but allow after if no better match
		absDiff := diff
		if absDiff < 0 {
			absDiff = -absDiff
			absDiff += 180 * 24 * time.Hour // Penalize future releases
		}

		if absDiff < minDiff {
			minDiff = absDiff
			bestMatch = series.Name
		}
	}

	if bestMatch == "" {
		return "", fmt.Errorf("no suitable Ubuntu LTS found for Debian %s", debianCodename)
	}

	return bestMatch, nil
}
