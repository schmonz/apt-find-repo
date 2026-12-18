package finder

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// Key holds validated OpenPGP public key material and derived metadata.
// Fingerprint holds the first primary key fingerprint; Fingerprints holds all
// primary public key fingerprints present in the keyring (e.g. rotated vendor archive keyrings).
type Key struct {
	Data         []byte
	Extension    string
	Fingerprint  string
	Fingerprints []string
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

func hasOnlyPublicArmorBlocks(data []byte) bool {
	if bytes.Contains(data, pgpBeginPrivate) || bytes.Contains(data, pgpEndPrivate) {
		return false
	}
	beginCount := bytes.Count(data, pgpBeginPublic)
	if beginCount == 0 ||
		bytes.Count(data, pgpEndPublic) != beginCount ||
		bytes.Count(data, pgpBeginAny) != beginCount ||
		bytes.Count(data, pgpEndAny) != beginCount {
		return false
	}
	rest := bytes.TrimSpace(data)
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, pgpBeginPublic) {
			return false
		}
		endIdx := bytes.Index(rest, pgpEndPublic)
		if endIdx < 0 {
			return false
		}
		rest = bytes.TrimSpace(rest[endIdx+len(pgpEndPublic):])
	}
	return true
}

// inspectKey validates OpenPGP public key bytes with GnuPG in an isolated temporary home.
// It accepts one or more primary public keys (as used in rotated vendor archive keyrings),
// rejects secret or malformed material, derives ".asc" or ".gpg" from the validated bytes,
// and preserves subkeys.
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
		if !hasOnlyPublicArmorBlocks(trimmed) {
			return Key{}, fmt.Errorf("invalid armored key material")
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

	fprs, err := parseGPGColons(&stdout)
	if err != nil {
		return Key{}, err
	}

	return Key{
		Data:         slices.Clone(data),
		Extension:    ext,
		Fingerprint:  fprs[0],
		Fingerprints: fprs,
	}, nil
}

func parseGPGColons(r io.Reader) ([]string, error) {
	var (
		pubCount      int
		fprs          []string
		inPrimary     bool
		sawPrimaryFPR bool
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
			if inPrimary && !sawPrimaryFPR {
				return nil, fmt.Errorf("primary public key missing fingerprint")
			}
			pubCount++
			inPrimary = true
			sawPrimaryFPR = false
		case "sub":
			if inPrimary && !sawPrimaryFPR {
				return nil, fmt.Errorf("primary public key missing fingerprint")
			}
			inPrimary = false
		case "sec", "ssb":
			return nil, fmt.Errorf("secret key material is not permitted")
		case "fpr":
			if inPrimary {
				if sawPrimaryFPR {
					return nil, fmt.Errorf("duplicate primary key fingerprint")
				}
				if len(fields) <= 9 || !isValidFingerprint(fields[9]) {
					return nil, fmt.Errorf("invalid primary key fingerprint")
				}
				sawPrimaryFPR = true
				fprs = append(fprs, strings.ToUpper(fields[9]))
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan gpg output: %w", err)
	}

	if pubCount == 0 {
		return nil, fmt.Errorf("expected at least 1 primary public key, got 0")
	}
	if inPrimary && !sawPrimaryFPR {
		return nil, fmt.Errorf("primary public key missing fingerprint")
	}
	if len(fprs) != pubCount {
		return nil, fmt.Errorf("expected %d primary key fingerprints, got %d", pubCount, len(fprs))
	}
	return fprs, nil
}
