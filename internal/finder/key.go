package finder

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Key holds validated OpenPGP public key material and derived metadata.
type Key struct {
	Data        []byte
	Extension   string
	Fingerprint string
}

const maxGPGLineBytes = 1024 * 1024

var (
	pgpBeginPublic  = []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")
	pgpEndPublic    = []byte("-----END PGP PUBLIC KEY BLOCK-----")
	pgpBeginPrivate = []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----")
	pgpEndPrivate   = []byte("-----END PGP PRIVATE KEY BLOCK-----")
	pgpBeginAny     = []byte("-----BEGIN PGP ")
	pgpEndAny       = []byte("-----END PGP ")
)

func cmdPath() string {
	if p := os.Getenv("PATH"); p != "" {
		return p
	}
	return "/usr/sbin:/usr/bin:/sbin:/bin"
}

func isValidFingerprint(s string) bool {
	if len(s) < 40 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasSinglePublicArmorBlock(data []byte) bool {
	if bytes.Contains(data, pgpBeginPrivate) || bytes.Contains(data, pgpEndPrivate) {
		return false
	}
	return bytes.Count(data, pgpBeginPublic) == 1 &&
		bytes.Count(data, pgpEndPublic) == 1 &&
		bytes.Count(data, pgpBeginAny) == 1 &&
		bytes.Count(data, pgpEndAny) == 1
}

// inspectKey validates OpenPGP public key bytes with GnuPG in an isolated temporary home.
// It requires exactly one primary public key fingerprint, rejects secret or ambiguous
// material, derives ".asc" or ".gpg" from the validated bytes, and preserves subkeys.
func inspectKey(ctx context.Context, data []byte) (Key, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Key{}, fmt.Errorf("empty key data")
	}

	if bytes.Contains(data, pgpBeginPrivate) || bytes.Contains(data, pgpEndPrivate) {
		return Key{}, fmt.Errorf("secret key material is not permitted")
	}

	ext := ".gpg"
	if bytes.HasPrefix(trimmed, pgpBeginPublic) {
		if !bytes.HasSuffix(trimmed, pgpEndPublic) {
			return Key{}, fmt.Errorf("armored key has trailing data or missing end marker")
		}
		if !hasSinglePublicArmorBlock(trimmed) {
			return Key{}, fmt.Errorf("ambiguous armored key material")
		}
		ext = ".asc"
	} else if bytes.Contains(trimmed, pgpBeginAny) || bytes.Contains(trimmed, pgpEndAny) {
		return Key{}, fmt.Errorf("unexpected text surrounding PGP armor block")
	}

	home, err := os.MkdirTemp("", "apt-find-repo-gpg-*")
	if err != nil {
		return Key{}, fmt.Errorf("create temp gpg home: %w", err)
	}
	defer os.RemoveAll(home)
	if err := os.Chmod(home, 0700); err != nil {
		return Key{}, fmt.Errorf("chmod temp gpg home: %w", err)
	}

	keyFile := filepath.Join(home, "key.input")
	if err := os.WriteFile(keyFile, data, 0600); err != nil {
		return Key{}, fmt.Errorf("write temp key input: %w", err)
	}

	cmd := exec.CommandContext(
		ctx,
		"gpg",
		"--batch",
		"--no-options",
		"--homedir", home,
		"--with-colons",
		"--with-fingerprint",
		"--with-subkey-fingerprint",
		"--show-keys",
		keyFile,
	)
	cmd.Env = []string{
		"GNUPGHOME=" + home,
		"HOME=" + home,
		"LC_ALL=C",
		"PATH=" + cmdPath(),
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return Key{}, fmt.Errorf("inspect key: %w", ctx.Err())
		}
		return Key{}, fmt.Errorf("gpg rejected key: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	primaryFPR, err := parseGPGColons(&stdout)
	if err != nil {
		return Key{}, err
	}

	return Key{
		Data:        slices.Clone(data),
		Extension:   ext,
		Fingerprint: primaryFPR,
	}, nil
}

func parseGPGColons(r io.Reader) (string, error) {
	var (
		pubCount        int
		primaryFPRCount int
		primaryFPR      string
		inPrimary       bool
	)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxGPGLineBytes)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "pub":
			pubCount++
			inPrimary = true
		case "sub":
			inPrimary = false
		case "sec", "ssb":
			return "", fmt.Errorf("secret key material is not permitted")
		case "fpr":
			if inPrimary {
				if len(fields) <= 9 || !isValidFingerprint(fields[9]) {
					return "", fmt.Errorf("invalid primary key fingerprint")
				}
				primaryFPRCount++
				primaryFPR = strings.ToUpper(fields[9])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan gpg output: %w", err)
	}

	if pubCount != 1 {
		return "", fmt.Errorf("expected 1 primary public key, got %d", pubCount)
	}
	if primaryFPRCount != 1 || primaryFPR == "" {
		return "", fmt.Errorf("expected 1 primary key fingerprint, got %d", primaryFPRCount)
	}
	return primaryFPR, nil
}

// detectKeyFormat identifies the format of validated PGP key data.
func detectKeyFormat(data []byte) (string, error) {
	k, err := inspectKey(context.Background(), data)
	if err != nil {
		return "", err
	}
	if k.Extension == ".asc" {
		return "armored", nil
	}
	return "binary", nil
}

// NormalizeKey validates key material with GnuPG and returns bytes apt can use.
func NormalizeKey(data []byte) ([]byte, error) {
	k, err := inspectKey(context.Background(), data)
	if err == nil {
		return k.Data, nil
	}
	if hasSinglePublicArmorBlock(data) {
		if extracted := extractArmoredKey(data); extracted != nil {
			k, extErr := inspectKey(context.Background(), extracted)
			if extErr != nil {
				return nil, extErr
			}
			return k.Data, nil
		}
	}
	return nil, err
}

// extractArmoredKey pulls out the PGP key block from surrounding text
func extractArmoredKey(data []byte) []byte {
	re := regexp.MustCompile(`(?s)-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----`)
	match := re.Find(data)
	if match == nil {
		return nil
	}
	return match
}

// FetchKey downloads a key from a URL
func FetchKey(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read failed: %w", err)
	}

	return data, nil
}
