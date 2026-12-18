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
	name          string
	inputFile     string
	wantExtension string // ".asc" or ".gpg"
	wantError     bool
}

var keyTestCases = []KeyTestCase{
	{
		name:          "armored-with-headers",
		inputFile:     "../../testdata/keys/armored-full.asc",
		wantExtension: ".asc",
	},
	{
		name:      "armored-no-headers",
		inputFile: "../../testdata/keys/armored-stripped.asc",
		wantError: true, // missing blank line after armor header; rejected by GnuPG
	},
	{
		name:          "binary-gpg",
		inputFile:     "../../testdata/keys/binary.gpg",
		wantExtension: ".gpg",
	},
	{
		name:          "dearmored-output",
		inputFile:     "../../testdata/keys/dearmored.gpg",
		wantExtension: ".gpg", // dearmored and binary are the same
	},
	{
		name:      "html-wrapped",
		inputFile: "../../testdata/keys/html-wrapped.txt",
		wantError: true, // surrounding text / fake key payload; rejected by inspectKey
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

func TestInspectKeyFormats(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, tc := range keyTestCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(tc.inputFile)
			if err != nil {
				t.Fatalf("Test file not found: %s: %v", tc.inputFile, err)
			}

			got, err := inspectKey(ctx, data)
			if tc.wantError {
				if err == nil {
					t.Error("Expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if got.Extension != tc.wantExtension {
				t.Errorf("Extension mismatch. Got %s, want %s", got.Extension, tc.wantExtension)
			}
			if !bytes.Equal(got.Data, data) {
				t.Errorf("Key data was modified")
			}
			if len(got.Fingerprint) != 40 || !isValidFingerprint(got.Fingerprint) {
				t.Errorf("Invalid fingerprint: %q", got.Fingerprint)
			}
		})
	}
}

func TestInspectKeyRejectsSecretAndAmbiguous(t *testing.T) {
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
		if _, err := inspectKey(ctx, combined); err == nil {
			t.Fatal("expected inspectKey to reject public+secret material")
		}
	})

	t.Run("two-public-keys-archive-keyring", func(t *testing.T) {
		combined := append(slices.Clone(keyAsc), wrongAsc...)
		got, err := inspectKey(ctx, combined)
		if err != nil {
			t.Fatalf("expected inspectKey to accept multi-key public archive keyring: %v", err)
		}
		if len(got.Fingerprints) != 2 {
			t.Fatalf("expected 2 primary fingerprints, got %v", got.Fingerprints)
		}
	})

	t.Run("html-wrapped-public-key-rejected", func(t *testing.T) {
		wrapped := append([]byte("<html><body><pre>\n"), keyAsc...)
		wrapped = append(wrapped, []byte("\n</pre></body></html>\n")...)
		if _, err := inspectKey(ctx, wrapped); err == nil {
			t.Fatal("expected inspectKey to reject HTML-wrapped key material")
		}
	})
}
