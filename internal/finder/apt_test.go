package finder

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

const (
	fixtureKeyFPR    = "9E1A2AD9C544FB23C93CAD9CA2A3F1245FDD3366"
	fixtureSubkeyFPR = "424E73394B10897C45195066766A068E8F245615"
	wrongKeyFPR      = "47C52E3A35B795C0E79878CBB8AB432EEE48C6E9"
)

func TestInspectKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	keyAsc, err := os.ReadFile("../../testdata/apt/key.asc")
	if err != nil {
		t.Fatal(err)
	}
	keyGpg, err := os.ReadFile("../../testdata/apt/key.gpg")
	if err != nil {
		t.Fatal(err)
	}
	wrongAsc, err := os.ReadFile("../../testdata/apt/wrong-key.asc")
	if err != nil {
		t.Fatal(err)
	}
	wrongGpg, err := os.ReadFile("../../testdata/apt/wrong-key.gpg")
	if err != nil {
		t.Fatal(err)
	}
	malformedAsc, err := os.ReadFile("../../testdata/keys/malformed.asc")
	if err != nil {
		t.Fatal(err)
	}
	truncatedAsc, err := os.ReadFile("../../testdata/keys/truncated.asc")
	if err != nil {
		t.Fatal(err)
	}
	garbageTxt, err := os.ReadFile("../../testdata/keys/garbage.txt")
	if err != nil {
		t.Fatal(err)
	}

	// Generate disposable secret key in temp homedir; never commit private material.
	secHome := t.TempDir()
	if err := os.Chmod(secHome, 0700); err != nil {
		t.Fatal(err)
	}
	gen := exec.CommandContext(ctx, "gpg", "--batch", "--no-options", "--homedir", secHome,
		"--passphrase", "", "--quick-generate-key", "Secret Test <secret@example.invalid>", "ed25519", "default", "never")
	gen.Env = []string{"GNUPGHOME=" + secHome, "HOME=" + secHome, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("generate disposable secret key: %v: %s", err, out)
	}
	exportSec := func(armor bool) []byte {
		t.Helper()
		args := []string{"--batch", "--no-options", "--homedir", secHome}
		if armor {
			args = append(args, "--armor")
		}
		args = append(args, "--export-secret-keys")
		cmd := exec.CommandContext(ctx, "gpg", args...)
		cmd.Env = []string{"GNUPGHOME=" + secHome, "HOME=" + secHome, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("export disposable secret key: %v", err)
		}
		return out
	}
	secAsc := exportSec(true)
	secGpg := exportSec(false)

	t.Run("valid-armored", func(t *testing.T) {
		k, err := inspectKey(ctx, keyAsc)
		if err != nil {
			t.Fatalf("inspectKey failed: %v", err)
		}
		if k.Extension != ".asc" {
			t.Fatalf("extension = %q, want .asc", k.Extension)
		}
		if k.Fingerprint != fixtureKeyFPR {
			t.Fatalf("fingerprint = %q, want %s", k.Fingerprint, fixtureKeyFPR)
		}
		if !bytes.Equal(k.Data, keyAsc) {
			t.Fatal("armored key bytes were modified")
		}
		assertHasSubkey(t, ctx, k.Data, fixtureSubkeyFPR)
	})

	t.Run("valid-binary", func(t *testing.T) {
		k, err := inspectKey(ctx, keyGpg)
		if err != nil {
			t.Fatalf("inspectKey failed: %v", err)
		}
		if k.Extension != ".gpg" {
			t.Fatalf("extension = %q, want .gpg", k.Extension)
		}
		if k.Fingerprint != fixtureKeyFPR {
			t.Fatalf("fingerprint = %q, want %s", k.Fingerprint, fixtureKeyFPR)
		}
		if !bytes.Equal(k.Data, keyGpg) {
			t.Fatal("binary key bytes were modified")
		}
		assertHasSubkey(t, ctx, k.Data, fixtureSubkeyFPR)
	})

	t.Run("valid-wrong-key", func(t *testing.T) {
		k, err := inspectKey(ctx, wrongGpg)
		if err != nil {
			t.Fatalf("inspectKey failed: %v", err)
		}
		if k.Fingerprint != wrongKeyFPR {
			t.Fatalf("fingerprint = %q, want %s", k.Fingerprint, wrongKeyFPR)
		}
	})

	t.Run("multi-key-binary-archive-keyring", func(t *testing.T) {
		multiGpg := append(slices.Clone(keyGpg), wrongGpg...)
		k, err := inspectKey(ctx, multiGpg)
		if err != nil {
			t.Fatalf("inspectKey multi-key binary: %v", err)
		}
		if k.Extension != ".gpg" || k.Fingerprint != fixtureKeyFPR {
			t.Fatalf("got ext=%q fpr=%q", k.Extension, k.Fingerprint)
		}
		if !slices.Equal(k.Fingerprints, []string{fixtureKeyFPR, wrongKeyFPR}) {
			t.Fatalf("fingerprints = %v, want [%s %s]", k.Fingerprints, fixtureKeyFPR, wrongKeyFPR)
		}
	})

	t.Run("multi-key-armored-archive-keyring", func(t *testing.T) {
		multiAsc := append(slices.Clone(keyAsc), wrongAsc...)
		k, err := inspectKey(ctx, multiAsc)
		if err != nil {
			t.Fatalf("inspectKey multi-key armored: %v", err)
		}
		if k.Extension != ".asc" || k.Fingerprint != fixtureKeyFPR {
			t.Fatalf("got ext=%q fpr=%q", k.Extension, k.Fingerprint)
		}
		if !slices.Equal(k.Fingerprints, []string{fixtureKeyFPR, wrongKeyFPR}) {
			t.Fatalf("fingerprints = %v, want [%s %s]", k.Fingerprints, fixtureKeyFPR, wrongKeyFPR)
		}
	})

	// High-entropy non-PGP bytes that would fool the old heuristic.
	randomBinary := make([]byte, 128)
	for i := range randomBinary {
		randomBinary[i] = byte((i*73 + 0x99) & 0xff)
	}

	negatives := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "malformed-armor", data: malformedAsc},
		{name: "truncated-armor", data: truncatedAsc},
		{name: "garbage-text", data: garbageTxt},
		{name: "random-binary", data: randomBinary},
		{name: "secret-armored", data: secAsc},
		{name: "secret-binary", data: secGpg},
		{name: "public-plus-secret", data: append(slices.Clone(keyAsc), secAsc...)},
		{name: "public-plus-secret-binary", data: append(slices.Clone(keyGpg), secGpg...)},
		{name: "prose-between-armor-blocks", data: append(append(slices.Clone(keyAsc), []byte("\nintervening prose\n")...), wrongAsc...)},
		{name: "leading-prose-armored", data: append([]byte("leading prose\n"), keyAsc...)},
		{name: "trailing-garbage-armored", data: append(slices.Clone(keyAsc), []byte("\ntrailing garbage\n")...)},
		{name: "trailing-garbage-binary", data: append(slices.Clone(keyGpg), []byte("junk")...)},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			k, err := inspectKey(ctx, tc.data)
			if err == nil {
				t.Fatalf("expected error for %s, got key %+v", tc.name, k)
			}
		})
	}
}

func assertHasSubkey(t *testing.T, ctx context.Context, data []byte, wantSubkeyFPR string) {
	t.Helper()
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "key.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "gpg", "--batch", "--no-options", "--homedir", home,
		"--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", "--show-keys", path)
	cmd.Env = []string{"GNUPGHOME=" + home, "HOME=" + home, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg show-keys failed: %v", err)
	}
	if !strings.Contains(string(out), wantSubkeyFPR) {
		t.Fatalf("subkey fingerprint %s missing from output:\n%s", wantSubkeyFPR, out)
	}
}

func TestIsolatedAPT(t *testing.T) {
	keyAsc, err := os.ReadFile("../../testdata/apt/key.asc")
	if err != nil {
		t.Fatal(err)
	}
	keyGpg, err := os.ReadFile("../../testdata/apt/key.gpg")
	if err != nil {
		t.Fatal(err)
	}
	wrongGpg, err := os.ReadFile("../../testdata/apt/wrong-key.gpg")
	if err != nil {
		t.Fatal(err)
	}

	goodKeyAsc := Key{Data: keyAsc, Extension: ".asc", Fingerprint: fixtureKeyFPR}
	goodKeyGpg := Key{Data: keyGpg, Extension: ".gpg", Fingerprint: fixtureKeyFPR}
	wrongKey := Key{Data: wrongGpg, Extension: ".gpg", Fingerprint: wrongKeyFPR}

	var reqCount atomic.Int64
	var unrelatedHit atomic.Bool

	fixtureRoot := "../../testdata/apt"
	repoFS := http.FileServer(http.Dir(filepath.Join(fixtureRoot, "repo")))
	flatFS := http.FileServer(http.Dir(filepath.Join(fixtureRoot, "flat")))
	expiredFS := http.FileServer(http.Dir(filepath.Join(fixtureRoot, "expired")))

	mux := http.NewServeMux()
	mux.Handle("/repo/", http.StripPrefix("/repo/", repoFS))
	mux.Handle("/flat/", http.StripPrefix("/flat/", flatFS))
	mux.Handle("/expired/", http.StripPrefix("/expired/", expiredFS))
	mux.HandleFunc("/altered/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/altered/")
		if rel == "dists/noble/extras/binary-arm64/Packages" {
			data, err := os.ReadFile(filepath.Join(fixtureRoot, "repo", rel))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			// Alter a byte so the signed Release SHA256 check fails.
			altered := bytes.Replace(data, []byte("Version: 1.0.0"), []byte("Version: 9.9.9"), 1)
			if bytes.Equal(altered, data) {
				t.Errorf("altered fixture had no effect for %s", rel)
				http.Error(w, "fixture alteration had no effect", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(altered)
			return
		}
		http.StripPrefix("/altered/", repoFS).ServeHTTP(w, r)
	})
	mux.HandleFunc("/unsigned/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/unsigned/")
		if rel == "dists/noble/InRelease" || rel == "dists/noble/Release.gpg" {
			http.NotFound(w, r)
			return
		}
		http.StripPrefix("/unsigned/", repoFS).ServeHTTP(w, r)
	})
	mux.HandleFunc("/slow/", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	mux.HandleFunc("/unrelated/", func(w http.ResponseWriter, r *http.Request) {
		unrelatedHit.Store(true)
		http.NotFound(w, r)
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	// Seed a fake host APT environment with status containing host-only,
	// an unrelated source, and hooks writing a sentinel file.
	fakeHost := t.TempDir()
	sentinel := filepath.Join(fakeHost, "hook-ran")
	partsDir := filepath.Join(fakeHost, "apt.conf.d")
	if err := os.MkdirAll(partsDir, 0755); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(fakeHost, "status")
	statusContent := "Package: host-only\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.0.0\n\n"
	if err := os.WriteFile(statusPath, []byte(statusContent), 0644); err != nil {
		t.Fatal(err)
	}
	sourcesPath := filepath.Join(fakeHost, "sources.list")
	if err := os.WriteFile(sourcesPath, []byte(fmt.Sprintf("deb [trusted=yes] %s/unrelated noble main\n", srv.URL)), 0644); err != nil {
		t.Fatal(err)
	}
	hookConf := fmt.Sprintf(
		"APT::Update::Pre-Invoke {\"touch %s\";};\nAPT::Update::Post-Invoke {\"touch %s\";};\nAPT::Update::Post-Invoke-Success {\"touch %s\";};\n",
		sentinel, sentinel, sentinel,
	)
	if err := os.WriteFile(filepath.Join(partsDir, "99hook"), []byte(hookConf), 0644); err != nil {
		t.Fatal(err)
	}
	hostConfPath := filepath.Join(fakeHost, "apt.conf")
	hostConf := fmt.Sprintf(
		"Dir::State::status %q;\nDir::Etc::sourcelist %q;\nDir::Etc::parts %q;\n",
		statusPath, sourcesPath, partsDir,
	)
	if err := os.WriteFile(hostConfPath, []byte(hostConf), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APT_CONFIG", hostConfPath)

	assertIsolated := func(t *testing.T) {
		t.Helper()
		if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("host hook ran")
		}
		if unrelatedHit.Load() {
			t.Fatal("unrelated host source was queried")
		}
	}

	t.Run("noble-arm64-armored", func(t *testing.T) {
		before := reqCount.Load()
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		names, err := checkAPT(ctx, func(keyPath string) string {
			return fmt.Sprintf("deb [signed-by=%s] %s/repo noble main extras\n", keyPath, srv.URL)
		}, goodKeyAsc, "arm64")
		elapsed := time.Since(start)
		t.Logf("noble-arm64-armored: elapsed=%v requests=%d names=%v", elapsed, reqCount.Load()-before, names)
		if err != nil || !slices.Contains(names, "demo-arm") || !slices.Contains(names, "demo-all") {
			t.Fatal(names, err)
		}
		if slices.Contains(names, "demo-amd") || slices.Contains(names, "host-only") {
			t.Fatal(names)
		}
		assertIsolated(t)
	})

	t.Run("noble-arm64-binary-deb822", func(t *testing.T) {
		before := reqCount.Load()
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		names, err := checkAPT(ctx, func(keyPath string) string {
			return fmt.Sprintf("Types: deb\nURIs: %s/repo\nSuites: noble\nComponents: main extras\nSigned-By: %s\n", srv.URL, keyPath)
		}, goodKeyGpg, "arm64")
		elapsed := time.Since(start)
		t.Logf("noble-arm64-binary-deb822: elapsed=%v requests=%d names=%v", elapsed, reqCount.Load()-before, names)
		if err != nil || !slices.Contains(names, "demo-arm") || !slices.Contains(names, "demo-all") {
			t.Fatal(names, err)
		}
		if slices.Contains(names, "demo-amd") || slices.Contains(names, "host-only") {
			t.Fatal(names)
		}
		assertIsolated(t)
	})

	t.Run("noble-arm64-deb822-unordered-lowercase", func(t *testing.T) {
		before := reqCount.Load()
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		names, err := checkAPT(ctx, func(keyPath string) string {
			return fmt.Sprintf("# leading comment\nEnabled: yes\ntypes: deb\nURIs: %s/repo\nSuites: noble\nComponents: main extras\nSigned-By: %s\n", srv.URL, keyPath)
		}, goodKeyGpg, "arm64")
		elapsed := time.Since(start)
		t.Logf("noble-arm64-deb822-unordered-lowercase: elapsed=%v requests=%d names=%v", elapsed, reqCount.Load()-before, names)
		if err != nil || !slices.Contains(names, "demo-arm") || !slices.Contains(names, "demo-all") {
			t.Fatal(names, err)
		}
		if slices.Contains(names, "demo-amd") || slices.Contains(names, "host-only") {
			t.Fatal(names)
		}
		assertIsolated(t)
	})

	t.Run("flat-arm64", func(t *testing.T) {
		before := reqCount.Load()
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		names, err := checkAPT(ctx, func(keyPath string) string {
			return fmt.Sprintf("deb [signed-by=%s] %s/flat/ /\n", keyPath, srv.URL)
		}, goodKeyGpg, "arm64")
		elapsed := time.Since(start)
		t.Logf("flat-arm64: elapsed=%v requests=%d names=%v", elapsed, reqCount.Load()-before, names)
		if err != nil || !slices.Contains(names, "demo-arm") || !slices.Contains(names, "demo-all") {
			t.Fatal(names, err)
		}
		if slices.Contains(names, "demo-amd") || slices.Contains(names, "host-only") {
			t.Fatal(names)
		}
		assertIsolated(t)
	})

	negatives := []struct {
		name string
		path string
		key  Key
	}{
		{name: "wrong-key", path: "/repo", key: wrongKey},
		{name: "altered-index", path: "/altered", key: goodKeyGpg},
		{name: "missing-signature", path: "/unsigned", key: goodKeyGpg},
		{name: "expired-metadata", path: "/expired", key: goodKeyGpg},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			names, err := checkAPT(ctx, func(keyPath string) string {
				return fmt.Sprintf("deb [signed-by=%s] %s%s noble main extras\n", keyPath, srv.URL, tc.path)
			}, tc.key, "arm64")
			if err == nil || len(names) != 0 {
				t.Fatal("unverified result", names)
			}
			assertIsolated(t)
		})
	}

	t.Run("timeout-cleanup", func(t *testing.T) {
		tmpRoot := t.TempDir()
		if os.Geteuid() == 0 {
			// Allow _apt inside root test runs to traverse this test's own temp root.
			if err := os.Chmod(tmpRoot, 0755); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("TMPDIR", tmpRoot)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		names, err := checkAPT(ctx, func(keyPath string) string {
			return fmt.Sprintf("deb [signed-by=%s] %s/slow noble main extras\n", keyPath, srv.URL)
		}, goodKeyGpg, "arm64")
		if err == nil || len(names) != 0 {
			t.Fatal("unverified result", names)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected deadline exceeded, got: %v", err)
		}
		entries, err := os.ReadDir(tmpRoot)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("temp directory not cleaned up: %v", entries)
		}
		assertIsolated(t)
	})
}

func TestParsePackagesScannerError(t *testing.T) {
	readErr := errors.New("boom")
	if names, err := parsePackages(iotest.ErrReader(readErr), "arm64"); !errors.Is(err, readErr) || len(names) != 0 {
		t.Fatalf("got (%v, %v), want error wrapping %v", names, err, readErr)
	}
}

func TestIsDeb822Source(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{name: "standard-deb822", content: "Types: deb\nURIs: http://example.invalid\n", want: true},
		{name: "unordered-enabled-first", content: "Enabled: yes\nTypes: deb\nURIs: http://example.invalid\n", want: true},
		{name: "comment-and-lowercase-types", content: "# comment\nEnabled: yes\ntypes: deb\nURIs: http://example.invalid\n", want: true},
		{name: "uppercase-types", content: "TYPES: deb\nURIs: http://example.invalid\n", want: true},
		{name: "one-line-deb", content: "deb [signed-by=/k] http://example.invalid noble main\n", want: false},
		{name: "one-line-deb-src", content: "deb-src http://example.invalid noble main\n", want: false},
		{name: "one-line-with-types-comment", content: "deb http://example.invalid noble main\n# types: deb\n", want: false},
		{name: "empty", content: "", want: false},
		{name: "comment-only", content: "# types: deb\n", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDeb822Source(tc.content); got != tc.want {
				t.Fatalf("isDeb822Source(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}
}

func TestStreamPackagesCommandParseError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Emit a line larger than maxPackagesLineBytes (4 MiB), then sleep so cancelCmd kills the child.
	script := `head -c 5242880 /dev/zero | tr '\0' a; sleep 10`
	names, err := streamPackagesCommand(ctx, "sh", []string{"PATH=" + cmdPath(), "LC_ALL=C"}, "arm64", "-c", script)
	if !errors.Is(err, bufio.ErrTooLong) || len(names) != 0 {
		t.Fatalf("got (%v, %v), want error wrapping bufio.ErrTooLong", names, err)
	}
}

func TestParseGPGColonsLongUID(t *testing.T) {
	input := strings.Join([]string{
		"pub:-:255:22:A2A3F1245FDD3366:1700000000:::-:::scSC::::::23::0:",
		"fpr:::::::::" + fixtureKeyFPR + ":",
		"uid:::::::::" + strings.Repeat("u", 100*1024) + ":",
		"sub:-:255:22:766A068E8F245615:1700000000::::::s::::::23:",
		"fpr:::::::::" + fixtureSubkeyFPR + ":",
	}, "\n") + "\n"

	fprs, err := parseGPGColons(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parseGPGColons failed on >64 KiB UID line: %v", err)
	}
	if !slices.Equal(fprs, []string{fixtureKeyFPR}) {
		t.Fatalf("fprs = %v, want [%s]", fprs, fixtureKeyFPR)
	}
}

func TestAPTConfigTimeouts(t *testing.T) {
	aptConfigBin, err := exec.LookPath("apt-config")
	if err != nil {
		t.Fatalf("apt-config not found: %v", err)
	}
	keyGpg, err := os.ReadFile("../../testdata/apt/key.gpg")
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	dumpFile := filepath.Join(t.TempDir(), "apt-config-dump.txt")
	fakeAPTGet := filepath.Join(binDir, "apt-get")
	script := fmt.Sprintf("#!/bin/sh\n%q dump > %q 2>&1\nexit 1\n", aptConfigBin, dumpFile)
	if err := os.WriteFile(fakeAPTGet, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+cmdPath())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = checkAPT(ctx, func(keyPath string) string {
		return fmt.Sprintf("deb [signed-by=%s] https://example.invalid/repo noble main\n", keyPath)
	}, Key{Data: keyGpg, Extension: ".gpg", Fingerprint: fixtureKeyFPR}, "amd64")

	dumpBytes, err := os.ReadFile(dumpFile)
	if err != nil {
		t.Fatalf("read apt-config dump: %v", err)
	}
	dump := string(dumpBytes)
	for _, want := range []string{
		`Acquire::Retries "0";`,
		`Acquire::http::Timeout "15";`,
		`Acquire::https::Timeout "15";`,
	} {
		if !strings.Contains(dump, want) {
			t.Errorf("apt-config dump missing %s:\n%s", want, dump)
		}
	}
}
