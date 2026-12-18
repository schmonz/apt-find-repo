package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"apt-find-repo/internal/finder"
)

const defaultAptRoot = "/etc/apt"

var aptRoot = defaultAptRoot

var (
	unsafeNameCharsRe = regexp.MustCompile(`[^a-z0-9-]`)
	multiDashRe       = regexp.MustCompile(`-+`)
)

type installPlan struct {
	baseName      string
	keyringsDir   string
	sourcesDir    string
	keyPath       string
	sourcePath    string
	sourceContent string
}

func sanitizeBaseName(raw string) (string, error) {
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("unsafe package name %q: contains control characters", raw)
		}
	}
	if strings.ContainsAny(raw, `/\`) || strings.Contains(raw, "..") {
		return "", fmt.Errorf("unsafe package name %q: path separators and parent references are not allowed", raw)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." {
		return "", fmt.Errorf("empty package name")
	}
	name := unsafeNameCharsRe.ReplaceAllString(strings.ToLower(trimmed), "-")
	name = multiDashRe.ReplaceAllString(name, "-")
	name = strings.Trim(name, "-")
	if name == "" {
		return "", fmt.Errorf("could not derive safe filename from %q", raw)
	}
	return name, nil
}

func planInstall(root, name string, result finder.Result) (installPlan, error) {
	if strings.TrimSpace(root) == "" {
		return installPlan{}, fmt.Errorf("empty APT root directory")
	}
	baseName, err := sanitizeBaseName(name)
	if err != nil {
		return installPlan{}, err
	}
	ext := result.Key.Extension
	if ext != ".gpg" && ext != ".asc" {
		return installPlan{}, fmt.Errorf("unsupported key extension %q", ext)
	}
	if len(result.Key.Data) == 0 {
		return installPlan{}, fmt.Errorf("empty key data")
	}

	keyringsDir := filepath.Join(root, "keyrings")
	sourcesDir := filepath.Join(root, "sources.list.d")
	keyPath := filepath.Join(keyringsDir, baseName+ext)
	sourcePath := filepath.Join(sourcesDir, baseName+".sources")

	sourceContent := result.Candidate.Source.Render(keyPath)
	if sourceContent == "" {
		return installPlan{}, fmt.Errorf("failed to render source for %s", result.Candidate.Source.URI)
	}

	return installPlan{
		baseName:      baseName,
		keyringsDir:   keyringsDir,
		sourcesDir:    sourcesDir,
		keyPath:       keyPath,
		sourcePath:    sourcePath,
		sourceContent: sourceContent,
	}, nil
}

func ensureNotExists(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("file already exists at %s", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	return nil
}

func writeTempFile(dir, pattern string, data []byte) (string, os.FileInfo, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", nil, err
	}
	tmpPath := f.Name()

	fail := func(cause error) (string, os.FileInfo, error) {
		closeErr := f.Close()
		removeErr := os.Remove(tmpPath)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		return "", nil, errors.Join(cause, closeErr, removeErr)
	}

	if err := f.Chmod(0644); err != nil {
		return fail(fmt.Errorf("chmod %s: %w", tmpPath, err))
	}
	if _, err := f.Write(data); err != nil {
		return fail(fmt.Errorf("write %s: %w", tmpPath, err))
	}
	if err := f.Sync(); err != nil {
		return fail(fmt.Errorf("sync %s: %w", tmpPath, err))
	}
	info, err := f.Stat()
	if err != nil {
		return fail(fmt.Errorf("stat %s: %w", tmpPath, err))
	}
	if err := f.Close(); err != nil {
		removeErr := os.Remove(tmpPath)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		return "", nil, errors.Join(fmt.Errorf("close %s: %w", tmpPath, err), removeErr)
	}
	return tmpPath, info, nil
}

func removeTempFile(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temp file %s: %w", path, err)
	}
	return nil
}

func removeMatchingFile(path string, expected os.FileInfo) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("rollback stat %s: %w", path, err)
	}
	if !os.SameFile(expected, info) {
		return fmt.Errorf("rollback skipped %s: file identity changed", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rollback remove %s: %w", path, err)
	}
	return nil
}

func install(root, name string, result finder.Result, commit func(string)) (err error) {
	plan, err := planInstall(root, name, result)
	if err != nil {
		return err
	}
	if err := ensureNotExists(plan.keyPath); err != nil {
		return err
	}
	if err := ensureNotExists(plan.sourcePath); err != nil {
		return err
	}

	if commit != nil {
		commit("before")
	}

	if err := os.MkdirAll(plan.keyringsDir, 0755); err != nil {
		return fmt.Errorf("create keyrings directory: %w", err)
	}
	if err := os.MkdirAll(plan.sourcesDir, 0755); err != nil {
		return fmt.Errorf("create sources directory: %w", err)
	}

	var keyTmp, sourceTmp string
	defer func() {
		err = errors.Join(err, removeTempFile(sourceTmp), removeTempFile(keyTmp))
	}()

	keyTmp, keyInfo, err := writeTempFile(plan.keyringsDir, "."+plan.baseName+".key-*", result.Key.Data)
	if err != nil {
		return fmt.Errorf("prepare key file: %w", err)
	}
	sourceTmp, _, err = writeTempFile(plan.sourcesDir, "."+plan.baseName+".sources-*", []byte(plan.sourceContent))
	if err != nil {
		return fmt.Errorf("prepare source file: %w", err)
	}

	if err := os.Link(keyTmp, plan.keyPath); err != nil {
		return fmt.Errorf("publish key %s: %w", plan.keyPath, err)
	}
	if err := os.Link(sourceTmp, plan.sourcePath); err != nil {
		pubErr := fmt.Errorf("publish source %s: %w", plan.sourcePath, err)
		if rbErr := removeMatchingFile(plan.keyPath, keyInfo); rbErr != nil {
			return errors.Join(pubErr, rbErr)
		}
		return pubErr
	}

	// Remove temporary names before running the post-install commit hook.
	cleanupErr := errors.Join(removeTempFile(sourceTmp), removeTempFile(keyTmp))
	sourceTmp = ""
	keyTmp = ""
	if cleanupErr != nil {
		return cleanupErr
	}

	if commit != nil {
		commit("after")
	}
	return nil
}
