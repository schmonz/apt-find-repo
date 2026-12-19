package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"apt-find-repo/internal/finder"
)

func sampleResult() finder.Result {
	return finder.Result{
		Candidate: finder.Candidate{
			Page:     "https://example.com/install",
			KeyURL:   "https://example.com/gpgkey",
			Fallback: "LTS fallback from oracular to noble",
			Source: finder.Source{
				URI:           "https://example.com/apt",
				Suite:         "noble",
				Components:    []string{"main"},
				Architectures: []string{"amd64"},
			},
		},
		Key: finder.Key{
			Data:        []byte("fake-key-bytes"),
			Extension:   ".asc",
			Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		},
		Packages: []string{"noson-app"},
		Arch:     "amd64",
	}
}

func TestPreview(t *testing.T) {
	ctx := context.Background()
	res := sampleResult()

	var (
		out     bytes.Buffer
		log     bytes.Buffer
		pattern string
		page    string
		writes  int
	)
	find := func(_ context.Context, p, u string) (finder.Result, error) {
		pattern = p
		page = u
		return res, nil
	}
	apply := func(_ string, _ finder.Result) error {
		writes++
		return nil
	}

	err := run(ctx, []string{"--dry-run", "noson"}, &out, &log, find, apply)
	if err != nil || pattern != "noson*" || writes != 0 || !strings.Contains(out.String(), "noson-app") {
		t.Fatal(out.String(), err)
	}
	if page != "" {
		t.Fatalf("expected empty page, got %q", page)
	}

	got := out.String()
	wantKeyPath := filepath.Join(aptRoot, "keyrings", "noson.asc")
	wantSourcePath := filepath.Join(aptRoot, "sources.list.d", "noson.sources")
	wantDeb822 := res.Candidate.Source.Render(wantKeyPath)
	for _, want := range []string{
		res.Candidate.Page,
		res.Candidate.Source.URI,
		res.Candidate.Source.Suite,
		res.Arch,
		"noson-app",
		res.Candidate.KeyURL,
		res.Key.Fingerprint,
		res.Candidate.Fallback,
		wantKeyPath,
		wantSourcePath,
		wantDeb822,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("preview output missing %q:\n%s", want, got)
		}
	}

	t.Run("displays-all-keyring-fingerprints", func(t *testing.T) {
		multi := sampleResult()
		multi.Key.Fingerprints = []string{
			"0123456789ABCDEF0123456789ABCDEF01234567",
			"89ABCDEF0123456789ABCDEF0123456789ABCDEF",
		}
		var out bytes.Buffer
		if err := writeSummary(&out, multi); err != nil {
			t.Fatalf("writeSummary: %v", err)
		}
		want := "Fingerprint: 0123456789ABCDEF0123456789ABCDEF01234567, 89ABCDEF0123456789ABCDEF0123456789ABCDEF\n"
		if !strings.Contains(out.String(), want) {
			t.Fatalf("summary missing multi-key fingerprints %q:\n%s", want, out.String())
		}
	})

	t.Run("matches-installed-source-byte-for-byte", func(t *testing.T) {
		root := t.TempDir()
		origRoot := aptRoot
		aptRoot = root
		t.Cleanup(func() { aptRoot = origRoot })

		var previewOut, previewLog bytes.Buffer
		if err := run(ctx, []string{"--dry-run", "noson", "https://example.com/install"}, &previewOut, &previewLog, find, apply); err != nil {
			t.Fatalf("preview failed: %v", err)
		}
		if page != "https://example.com/install" {
			t.Fatalf("expected explicit page, got %q", page)
		}
		if writes != 0 {
			t.Fatalf("preview must not write, got %d writes", writes)
		}

		if err := install(root, "noson", res, nil); err != nil {
			t.Fatalf("install failed: %v", err)
		}
		installedBytes, err := os.ReadFile(filepath.Join(root, "sources.list.d", "noson.sources"))
		if err != nil {
			t.Fatalf("read installed source: %v", err)
		}
		_, previewDeb822, ok := strings.Cut(previewOut.String(), "\n\n")
		if !ok {
			t.Fatalf("preview output missing deb822 section:\n%s", previewOut.String())
		}
		if previewDeb822 != string(installedBytes) {
			t.Fatalf("preview deb822 != installed source:\npreview:\n%q\ninstalled:\n%q", previewDeb822, string(installedBytes))
		}
	})

	t.Run("discovery-failure-has-no-effects", func(t *testing.T) {
		wantErr := errors.New("no repository found")
		var failOut, failLog bytes.Buffer
		failWrites := 0
		err := run(ctx, []string{"noson"}, &failOut, &failLog, func(context.Context, string, string) (finder.Result, error) {
			return finder.Result{}, wantErr
		}, func(string, finder.Result) error {
			failWrites++
			return nil
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected %v, got %v", wantErr, err)
		}
		if failWrites != 0 {
			t.Fatalf("expected 0 writes on discovery failure, got %d", failWrites)
		}
		if failOut.Len() != 0 {
			t.Fatalf("expected empty stdout on discovery failure, got %q", failOut.String())
		}
	})
}

func TestExact(t *testing.T) {
	ctx := context.Background()

	t.Run("excludes-prefix-match", func(t *testing.T) {
		var (
			out     bytes.Buffer
			log     bytes.Buffer
			pattern string
			writes  int
		)
		find := func(_ context.Context, p, _ string) (finder.Result, error) {
			pattern = p
			if p == "noson" {
				return finder.Result{}, errors.New("no matching package")
			}
			return sampleResult(), nil
		}
		apply := func(_ string, _ finder.Result) error {
			writes++
			return nil
		}

		err := run(ctx, []string{"--exact", "noson"}, &out, &log, find, apply)
		if err == nil {
			t.Fatal("expected error when only noson-app exists in exact mode")
		}
		if pattern != "noson" {
			t.Fatalf("expected exact pattern %q, got %q", "noson", pattern)
		}
		if writes != 0 {
			t.Fatalf("expected 0 writes, got %d", writes)
		}
	})

	t.Run("matches-exact-package", func(t *testing.T) {
		var (
			out     bytes.Buffer
			log     bytes.Buffer
			pattern string
			gotName string
			writes  int
		)
		find := func(_ context.Context, p, _ string) (finder.Result, error) {
			pattern = p
			res := sampleResult()
			res.Packages = []string{"noson"}
			return res, nil
		}
		apply := func(name string, _ finder.Result) error {
			gotName = name
			writes++
			return nil
		}

		err := run(ctx, []string{"-v", "--exact", "noson"}, &out, &log, find, apply)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if pattern != "noson" {
			t.Fatalf("expected pattern %q, got %q", "noson", pattern)
		}
		if gotName != "noson" || writes != 1 {
			t.Fatalf("expected apply(noson) once, got name=%q writes=%d", gotName, writes)
		}
		if !strings.Contains(out.String(), "Packages: noson") {
			t.Fatalf("expected matched package in stdout:\n%s", out.String())
		}
	})

	t.Run("rejects-wildcards", func(t *testing.T) {
		for _, arg := range []string{"noson*", "noson?", "*"} {
			var out, log bytes.Buffer
			called := false
			err := run(ctx, []string{"--exact", arg}, &out, &log, func(context.Context, string, string) (finder.Result, error) {
				called = true
				return sampleResult(), nil
			}, func(string, finder.Result) error {
				called = true
				return nil
			})
			if err == nil {
				t.Errorf("expected error for --exact %q", arg)
			} else if !strings.Contains(err.Error(), "wildcards are not allowed with --exact") {
				t.Errorf("expected wildcard error for --exact %q, got %v", arg, err)
			}
			if called {
				t.Errorf("find/apply must not be called for --exact %q", arg)
			}
		}
	})

	t.Run("rejects-empty-and-unsafe-names", func(t *testing.T) {
		badArgs := [][]string{
			{""},
			{"   "},
			{"***"},
			{"---"},
			{"."},
			{".."},
			{"../noson"},
			{"noson/app"},
			{`noson\app`},
			{"noson..app"},
			{"noson\napp"},
			{"--exact", ""},
			{"--exact", "../noson"},
			{"--exact", "a/b"},
		}
		for _, args := range badArgs {
			var out, log bytes.Buffer
			called := false
			err := run(ctx, args, &out, &log, func(context.Context, string, string) (finder.Result, error) {
				called = true
				return sampleResult(), nil
			}, func(string, finder.Result) error {
				called = true
				return nil
			})
			if err == nil {
				t.Errorf("expected error for args %q", args)
			}
			if called {
				t.Errorf("find/apply must not be called for args %q", args)
			}
		}
	})

	t.Run("keeps-existing-wildcard-in-glob-mode", func(t *testing.T) {
		var (
			out     bytes.Buffer
			log     bytes.Buffer
			pattern string
			gotName string
		)
		err := run(ctx, []string{"--dry-run", "noson*"}, &out, &log, func(_ context.Context, p, _ string) (finder.Result, error) {
			pattern = p
			return sampleResult(), nil
		}, func(name string, _ finder.Result) error {
			gotName = name
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if pattern != "noson*" {
			t.Fatalf("expected pattern %q, got %q", "noson*", pattern)
		}
		if gotName != "" {
			t.Fatalf("expected apply not called, got %q", gotName)
		}
		if !strings.Contains(out.String(), "noson.asc") {
			t.Fatalf("expected sanitized basename in output:\n%s", out.String())
		}
	})
}

func TestRunNilApply(t *testing.T) {
	var out, log bytes.Buffer
	findCalled := false
	err := run(context.Background(), []string{"noson"}, &out, &log, func(context.Context, string, string) (finder.Result, error) {
		findCalled = true
		return sampleResult(), nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "apply function is nil") {
		t.Fatalf("expected nil apply error, got %v", err)
	}
	if findCalled {
		t.Fatal("find must not be called when !dryRun && apply == nil")
	}
}

func TestParseCLIArgsSearchFlag(t *testing.T) {
	opts, err := parseCLIArgs([]string{"noson"}, io.Discard)
	if err != nil || opts.search != "auto" {
		t.Fatalf("default search = %q err=%v, want auto", opts.search, err)
	}
	for _, mode := range []string{"auto", "kagi", "brave", "searxng", "ddgr", "github", "launchpad"} {
		opts, err := parseCLIArgs([]string{"--search", mode, "noson"}, io.Discard)
		if err != nil || opts.search != mode {
			t.Fatalf("mode %q: got %q err=%v", mode, opts.search, err)
		}
	}
	if _, err := parseCLIArgs([]string{"--search", "frogfind", "noson"}, io.Discard); err == nil {
		t.Fatal("expected error for unknown --search frogfind")
	}
}

func TestRunSearchFlag(t *testing.T) {
	var findCalls, applyCalls int
	find := func(_ context.Context, _, _ string) (finder.Result, error) {
		findCalls++
		return sampleResult(), nil
	}
	apply := func(_ string, _ finder.Result) error {
		applyCalls++
		return nil
	}

	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"--search", "frogfind", "noson"}, &out, &errBuf, find, apply); err == nil {
		t.Fatal("expected error for invalid --search mode")
	}
	if findCalls != 0 || applyCalls != 0 {
		t.Fatalf("expected 0 find/apply calls on invalid --search, got %d/%d", findCalls, applyCalls)
	}

	out.Reset()
	errBuf.Reset()
	if err := run(context.Background(), []string{"--dry-run", "--search", "launchpad", "noson", "https://example.test/docs"}, &out, &errBuf, find, apply); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if findCalls != 1 || applyCalls != 0 {
		t.Fatalf("expected 1 find and 0 apply calls, got %d/%d", findCalls, applyCalls)
	}
}
