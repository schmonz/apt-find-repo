package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"apt-find-repo/internal/finder"
)

func assertNoTempFiles(t *testing.T, root string) {
	t.Helper()
	for _, sub := range []string{"keyrings", "sources.list.d"} {
		dir := filepath.Join(root, sub)
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("read dir %s: %v", dir, err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".") {
				t.Errorf("leftover temp file in %s: %s", dir, entry.Name())
			}
		}
	}
}

func TestInstallSuccess(t *testing.T) {
	root := t.TempDir()
	res := sampleResult()
	var commits []string

	err := install(root, "noson", res, func(when string) {
		commits = append(commits, when)
		// Ensure published files do not exist during "before" and exist during "after".
		keyPath := filepath.Join(root, "keyrings", "noson.asc")
		sourcePath := filepath.Join(root, "sources.list.d", "noson.sources")
		_, keyErr := os.Lstat(keyPath)
		_, srcErr := os.Lstat(sourcePath)
		if when == "before" {
			if !errors.Is(keyErr, os.ErrNotExist) || !errors.Is(srcErr, os.ErrNotExist) {
				t.Errorf("files must not exist before publication: key=%v src=%v", keyErr, srcErr)
			}
		} else if when == "after" {
			if keyErr != nil || srcErr != nil {
				t.Errorf("files must exist after publication: key=%v src=%v", keyErr, srcErr)
			}
		}
	})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if !slices.Equal(commits, []string{"before", "after"}) {
		t.Fatalf("commits = %v, want [before after]", commits)
	}

	keyPath := filepath.Join(root, "keyrings", "noson.asc")
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if string(keyBytes) != string(res.Key.Data) {
		t.Fatalf("key bytes = %q, want %q", keyBytes, res.Key.Data)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0644 {
		t.Fatalf("key mode = %o, want 0644", keyInfo.Mode().Perm())
	}

	sourcePath := filepath.Join(root, "sources.list.d", "noson.sources")
	sourceBytes, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	wantSource := res.Candidate.Source.Render(keyPath)
	if string(sourceBytes) != wantSource {
		t.Fatalf("source bytes = %q, want %q", sourceBytes, wantSource)
	}
	srcInfo, err := os.Stat(sourcePath)
	if err != nil {
		t.Fatalf("stat source: %v", err)
	}
	if srcInfo.Mode().Perm() != 0644 {
		t.Fatalf("source mode = %o, want 0644", srcInfo.Mode().Perm())
	}

	assertNoTempFiles(t, root)
}

func TestInstallUsesInspectedKeyExtension(t *testing.T) {
	root := t.TempDir()
	res := sampleResult()
	res.Candidate.KeyURL = "https://example.com/key.asc"
	res.Key.Extension = ".gpg"

	if err := install(root, "noson", res, nil); err != nil {
		t.Fatalf("install failed: %v", err)
	}
	keyPath := filepath.Join(root, "keyrings", "noson.gpg")
	if _, err := os.Lstat(keyPath); err != nil {
		t.Fatalf("expected key at %s: %v", keyPath, err)
	}
	sourceBytes, err := os.ReadFile(filepath.Join(root, "sources.list.d", "noson.sources"))
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	if !strings.Contains(string(sourceBytes), "Signed-By: "+keyPath+"\n") {
		t.Fatalf("source did not reference inspected key extension:\n%s", sourceBytes)
	}
	assertNoTempFiles(t, root)
}

func TestInstallRollbackChecksFileIdentity(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "noson.asc")
	if err := os.WriteFile(target, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}

	// Replace target with a distinct file (different inode).
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("other key"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, target); err != nil {
		t.Fatal(err)
	}

	if err := removeMatchingFile(target, origInfo); err == nil {
		t.Fatal("expected error when file identity changed")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "other key" {
		t.Fatalf("competing key altered: %q %v", got, err)
	}
}

func TestInstallConflict(t *testing.T) {
	t.Run("existing-key", func(t *testing.T) {
		root := t.TempDir()
		res := sampleResult()
		keyringsDir := filepath.Join(root, "keyrings")
		if err := os.MkdirAll(keyringsDir, 0755); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(keyringsDir, "noson.asc")
		if err := os.WriteFile(keyPath, []byte("existing key"), 0644); err != nil {
			t.Fatal(err)
		}

		var commits []string
		err := install(root, "noson", res, func(when string) {
			commits = append(commits, when)
		})
		if err == nil {
			t.Fatal("expected error when key already exists")
		}
		if len(commits) != 0 {
			t.Fatalf("expected no commits, got %v", commits)
		}
		gotKey, err := os.ReadFile(keyPath)
		if err != nil || string(gotKey) != "existing key" {
			t.Fatalf("existing key altered: %q %v", gotKey, err)
		}
		_, srcErr := os.Lstat(filepath.Join(root, "sources.list.d", "noson.sources"))
		if !errors.Is(srcErr, os.ErrNotExist) {
			t.Fatalf("source must not be created: %v", srcErr)
		}
		assertNoTempFiles(t, root)
	})

	t.Run("existing-source", func(t *testing.T) {
		root := t.TempDir()
		res := sampleResult()
		sourcesDir := filepath.Join(root, "sources.list.d")
		if err := os.MkdirAll(sourcesDir, 0755); err != nil {
			t.Fatal(err)
		}
		sourcePath := filepath.Join(sourcesDir, "noson.sources")
		if err := os.WriteFile(sourcePath, []byte("existing source"), 0644); err != nil {
			t.Fatal(err)
		}

		var commits []string
		err := install(root, "noson", res, func(when string) {
			commits = append(commits, when)
		})
		if err == nil {
			t.Fatal("expected error when source already exists")
		}
		if len(commits) != 0 {
			t.Fatalf("expected no commits, got %v", commits)
		}
		gotSource, err := os.ReadFile(sourcePath)
		if err != nil || string(gotSource) != "existing source" {
			t.Fatalf("existing source altered: %q %v", gotSource, err)
		}
		_, keyErr := os.Lstat(filepath.Join(root, "keyrings", "noson.asc"))
		if !errors.Is(keyErr, os.ErrNotExist) {
			t.Fatalf("key must not be created: %v", keyErr)
		}
		assertNoTempFiles(t, root)
	})

	t.Run("dangling-symlink", func(t *testing.T) {
		for _, target := range []string{
			filepath.Join("keyrings", "noson.asc"),
			filepath.Join("sources.list.d", "noson.sources"),
		} {
			t.Run(target, func(t *testing.T) {
				root := t.TempDir()
				res := sampleResult()
				full := filepath.Join(root, target)
				if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
					t.Fatal(err)
				}
				dangling := filepath.Join(root, "does-not-exist")
				if err := os.Symlink(dangling, full); err != nil {
					t.Fatal(err)
				}

				var commits []string
				err := install(root, "noson", res, func(when string) {
					commits = append(commits, when)
				})
				if err == nil {
					t.Fatalf("expected error for dangling symlink at %s", target)
				}
				if len(commits) != 0 {
					t.Fatalf("expected no commits, got %v", commits)
				}
				linkTarget, readErr := os.Readlink(full)
				if readErr != nil || linkTarget != dangling {
					t.Fatalf("dangling symlink altered: %q %v", linkTarget, readErr)
				}
				if _, statErr := os.Lstat(dangling); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("symlink destination must not be created: %v", statErr)
				}
				assertNoTempFiles(t, root)
			})
		}
	})

	t.Run("racing-source-created-by-before-callback", func(t *testing.T) {
		root := t.TempDir()
		res := sampleResult()
		sourcesDir := filepath.Join(root, "sources.list.d")
		if err := os.MkdirAll(sourcesDir, 0755); err != nil {
			t.Fatal(err)
		}
		sourcePath := filepath.Join(sourcesDir, "noson.sources")
		keyPath := filepath.Join(root, "keyrings", "noson.asc")

		var commits []string
		err := install(root, "noson", res, func(when string) {
			commits = append(commits, when)
			if when == "before" {
				if writeErr := os.WriteFile(sourcePath, []byte("other writer"), 0644); writeErr != nil {
					t.Fatalf("simulate competing writer: %v", writeErr)
				}
			}
		})
		existing, readErr := os.ReadFile(sourcePath)
		if readErr != nil {
			t.Fatalf("read racing source: %v", readErr)
		}
		_, keyErr := os.Lstat(keyPath)
		if err == nil || string(existing) != "other writer" || !errors.Is(keyErr, os.ErrNotExist) {
			t.Fatal(err, keyErr)
		}
		if !slices.Equal(commits, []string{"before"}) {
			t.Fatal(commits)
		}
		assertNoTempFiles(t, root)
	})

	t.Run("invalid-inputs", func(t *testing.T) {
		cases := []struct {
			name   string
			pkg    string
			mutate func(*finder.Result)
		}{
			{name: "empty-name", pkg: ""},
			{name: "sanitizes-empty", pkg: "***"},
			{name: "traversal", pkg: "../evil"},
			{name: "slash", pkg: "a/b"},
			{name: "backslash", pkg: `a\b`},
			{name: "bad-extension", pkg: "noson", mutate: func(r *finder.Result) { r.Key.Extension = ".txt" }},
			{name: "empty-extension", pkg: "noson", mutate: func(r *finder.Result) { r.Key.Extension = "" }},
			{name: "empty-key", pkg: "noson", mutate: func(r *finder.Result) { r.Key.Data = nil }},
			{name: "invalid-source", pkg: "noson", mutate: func(r *finder.Result) { r.Candidate.Source.URI = "" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				res := sampleResult()
				if tc.mutate != nil {
					tc.mutate(&res)
				}
				var commits []string
				err := install(root, tc.pkg, res, func(when string) {
					commits = append(commits, when)
				})
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
				if len(commits) != 0 {
					t.Fatalf("expected no commits, got %v", commits)
				}
				assertNoTempFiles(t, root)
			})
		}
	})
}
