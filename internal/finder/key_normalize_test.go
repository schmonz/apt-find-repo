package finder

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

type KeyTestCase struct {
	name       string
	inputFile  string
	wantFormat string // "armored", "binary", "dearmored"
	wantError  bool
}

var keyTestCases = []KeyTestCase{
	{
		name:       "armored-with-headers",
		inputFile:  "../../testdata/keys/armored-full.asc",
		wantFormat: "armored",
	},
	{
		name:      "armored-no-headers",
		inputFile: "../../testdata/keys/armored-stripped.asc",
		wantError: true, // missing blank line after armor header; rejected by GnuPG
	},
	{
		name:       "binary-gpg",
		inputFile:  "../../testdata/keys/binary.gpg",
		wantFormat: "binary",
	},
	{
		name:       "dearmored-output",
		inputFile:  "../../testdata/keys/dearmored.gpg",
		wantFormat: "binary", // dearmored and binary are the same
	},
	{
		name:      "html-wrapped",
		inputFile: "../../testdata/keys/html-wrapped.txt",
		wantError: true, // contains fake key payload; rejected by GnuPG
	},
	{
		name:      "not-a-key",
		inputFile: "../../testdata/keys/garbage.txt",
		wantError: true,
	},
	{
		name:      "truncated-armored",
		inputFile: "../../testdata/keys/truncated.asc",
		wantError: true,
	},
	{
		name:      "zero-byte",
		inputFile: "../../testdata/keys/empty.gpg",
		wantError: true,
	},
	{
		name:      "malformed-armored",
		inputFile: "../../testdata/keys/malformed.asc",
		wantError: true,
	},
}

func TestDetectKeyFormat(t *testing.T) {
	for _, tc := range keyTestCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(tc.inputFile)
			if err != nil {
				t.Fatalf("Test file not found: %s: %v", tc.inputFile, err)
			}

			format, err := detectKeyFormat(data)
			if tc.wantError {
				if err == nil {
					t.Error("Expected error, got none")
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
			}

			if format != tc.wantFormat {
				t.Errorf("Format mismatch. Got %s, want %s", format, tc.wantFormat)
			}
		})
	}
}

func TestNormalizeKey(t *testing.T) {
	tests := []struct {
		name      string
		inputFile string
		wantType  string // what apt expects: "armored" or "binary"
	}{
		{
			name:      "armored-stays-armored",
			inputFile: "../../testdata/keys/armored-full.asc",
			wantType:  "armored",
		},
		{
			name:      "binary-stays-binary",
			inputFile: "../../testdata/keys/binary.gpg",
			wantType:  "binary",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input, err := os.ReadFile(tc.inputFile)
			if err != nil {
				t.Fatalf("Test file not found: %s: %v", tc.inputFile, err)
			}

			result, err := NormalizeKey(input)
			if err != nil {
				t.Fatalf("NormalizeKey failed: %v", err)
			}

			format, err := detectKeyFormat(result)
			if err != nil {
				t.Fatalf("detectKeyFormat failed: %v", err)
			}
			if format != tc.wantType {
				t.Errorf("Wrong output format. Got %s, want %s", format, tc.wantType)
			}
		})
	}
}

func TestExtractArmoredKey(t *testing.T) {
	// Key buried in HTML/text
	htmlWithKey := `
	<html><body>
	Some text here
	-----BEGIN PGP PUBLIC KEY BLOCK-----
	
	mQINBFzZ...
	-----END PGP PUBLIC KEY BLOCK-----
	More text
	</body></html>
	`

	key := extractArmoredKey([]byte(htmlWithKey))
	if key == nil {
		t.Fatal("Failed to extract key from HTML")
	}

	if !bytes.Contains(key, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Error("Extracted data doesn't look like a key")
	}
}

func TestNormalizeKeyEdgeCases(t *testing.T) {
	tests := []struct {
		name      string
		inputFile string
		wantError bool
	}{
		{
			name:      "truncated-armored-key",
			inputFile: "../../testdata/keys/truncated.asc",
			wantError: true,
		},
		{
			name:      "malformed-armored-key",
			inputFile: "../../testdata/keys/malformed.asc",
			wantError: true,
		},
		{
			name:      "zero-byte-file",
			inputFile: "../../testdata/keys/empty.gpg",
			wantError: true,
		},
		{
			name:      "garbage-text",
			inputFile: "../../testdata/keys/garbage.txt",
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(tc.inputFile)
			if err != nil {
				t.Fatalf("Test file not found: %s: %v", tc.inputFile, err)
			}

			_, err = NormalizeKey(data)
			if tc.wantError {
				if err == nil {
					t.Errorf("Expected NormalizeKey to fail, but it succeeded")
				}
			} else {
				if err != nil {
					t.Errorf("Expected NormalizeKey to succeed, but got error: %v", err)
				}
			}
		})
	}
}

func TestNormalizeKeyRejectsSecretAndAmbiguous(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	keyAsc, err := os.ReadFile("../../testdata/apt/key.asc")
	if err != nil {
		t.Fatal(err)
	}
	wrongAsc, err := os.ReadFile("../../testdata/apt/wrong-key.asc")
	if err != nil {
		t.Fatal(err)
	}

	secHome := t.TempDir()
	if err := os.Chmod(secHome, 0700); err != nil {
		t.Fatal(err)
	}
	env := []string{"GNUPGHOME=" + secHome, "HOME=" + secHome, "LC_ALL=C", "PATH=" + cmdPath()}
	gen := exec.CommandContext(ctx, "gpg", "--batch", "--no-options", "--homedir", secHome,
		"--passphrase", "", "--quick-generate-key", "Secret Test <secret@example.invalid>", "ed25519", "default", "never")
	gen.Env = env
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("generate disposable secret key: %v: %s", err, out)
	}
	exp := exec.CommandContext(ctx, "gpg", "--batch", "--no-options", "--homedir", secHome, "--armor", "--export-secret-keys")
	exp.Env = env
	secAsc, err := exp.Output()
	if err != nil {
		t.Fatalf("export disposable secret key: %v", err)
	}

	t.Run("public-plus-secret", func(t *testing.T) {
		combined := append(slices.Clone(keyAsc), secAsc...)
		if _, err := NormalizeKey(combined); err == nil {
			t.Fatal("expected NormalizeKey to reject public+secret material")
		}
	})

	t.Run("two-public-keys", func(t *testing.T) {
		combined := append(slices.Clone(keyAsc), wrongAsc...)
		if _, err := NormalizeKey(combined); err == nil {
			t.Fatal("expected NormalizeKey to reject ambiguous multi-key material")
		}
	})

	t.Run("html-wrapped-valid-public-key", func(t *testing.T) {
		wrapped := append([]byte("<html><body><pre>\n"), keyAsc...)
		wrapped = append(wrapped, []byte("\n</pre></body></html>\n")...)
		got, err := NormalizeKey(wrapped)
		if err != nil {
			t.Fatalf("expected NormalizeKey to accept single valid HTML-wrapped public key: %v", err)
		}
		if !bytes.Equal(got, bytes.TrimSpace(keyAsc)) {
			t.Fatal("extracted key bytes did not match original public key")
		}
	})
}
