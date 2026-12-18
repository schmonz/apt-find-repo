package finder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var validArchRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

func aptQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

func hasASCIIPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		p := prefix[i]
		if p >= 'A' && p <= 'Z' {
			p += 'a' - 'A'
		}
		if c != p {
			return false
		}
	}
	return true
}

func isDeb822Source(content string) bool {
	sawNonComment := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !sawNonComment {
			sawNonComment = true
			if hasASCIIPrefixFold(trimmed, "deb ") || hasASCIIPrefixFold(trimmed, "deb\t") ||
				hasASCIIPrefixFold(trimmed, "deb-src ") || hasASCIIPrefixFold(trimmed, "deb-src\t") {
				return false
			}
		}
		if hasASCIIPrefixFold(trimmed, "types:") {
			return true
		}
	}
	return false
}

func newAPTCommand(ctx context.Context, name string, env []string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

func prepareRootSandbox(readOnlyDirs, writableDirs, readOnlyFiles []string) error {
	aptUser, err := user.Lookup("_apt")
	if err != nil {
		return fmt.Errorf("lookup _apt sandbox user: %w", err)
	}
	uid, err := strconv.Atoi(aptUser.Uid)
	if err != nil {
		return fmt.Errorf("parse _apt uid %q: %w", aptUser.Uid, err)
	}
	gid, err := strconv.Atoi(aptUser.Gid)
	if err != nil {
		return fmt.Errorf("parse _apt gid %q: %w", aptUser.Gid, err)
	}

	for _, dir := range readOnlyDirs {
		if err := os.Chown(dir, 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0750); err != nil {
			return fmt.Errorf("chmod %s: %w", dir, err)
		}
	}
	for _, file := range readOnlyFiles {
		if err := os.Chown(file, 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", file, err)
		}
		if err := os.Chmod(file, 0640); err != nil {
			return fmt.Errorf("chmod %s: %w", file, err)
		}
	}
	for _, dir := range writableDirs {
		if err := os.Chown(dir, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return fmt.Errorf("chmod %s: %w", dir, err)
		}
	}
	return nil
}

// checkAPT verifies a single rendered Signed-By source inside an isolated temporary
// APT environment, then returns package names available for arch or "all".
func checkAPT(ctx context.Context, render func(keyPath string) string, key Key, arch string) ([]string, error) {
	if render == nil {
		return nil, fmt.Errorf("source renderer is nil")
	}
	if len(key.Data) == 0 {
		return nil, fmt.Errorf("key data is empty")
	}
	if key.Extension != ".asc" && key.Extension != ".gpg" {
		return nil, fmt.Errorf("unsupported key extension: %q", key.Extension)
	}
	if !validArchRe.MatchString(arch) {
		return nil, fmt.Errorf("invalid architecture: %q", arch)
	}

	workDir, err := os.MkdirTemp("", "apt-find-repo-apt-*")
	if err != nil {
		return nil, fmt.Errorf("create temp apt directory: %w", err)
	}
	defer os.RemoveAll(workDir)

	etcDir := filepath.Join(workDir, "etc")
	aptConfD := filepath.Join(etcDir, "apt.conf.d")
	sourcePartsD := filepath.Join(etcDir, "sources.list.d")
	prefsPartsD := filepath.Join(etcDir, "preferences.d")
	trustedPartsD := filepath.Join(etcDir, "trusted.gpg.d")
	netrcPartsD := filepath.Join(etcDir, "auth.conf.d")
	keyringsDir := filepath.Join(etcDir, "keyrings")
	stateDir := filepath.Join(workDir, "state")
	listsDir := filepath.Join(stateDir, "lists")
	listsPartialDir := filepath.Join(listsDir, "partial")
	cacheDir := filepath.Join(workDir, "cache")
	archivesDir := filepath.Join(cacheDir, "archives")
	archivesPartialDir := filepath.Join(archivesDir, "partial")
	logDir := filepath.Join(workDir, "log")
	tmpDir := filepath.Join(workDir, "tmp")
	homeDir := filepath.Join(workDir, "home")

	readOnlyDirs := []string{
		workDir,
		etcDir,
		aptConfD,
		sourcePartsD,
		prefsPartsD,
		trustedPartsD,
		netrcPartsD,
		keyringsDir,
		stateDir,
		listsDir,
		cacheDir,
		archivesDir,
		logDir,
		homeDir,
	}
	writableDirs := []string{
		listsPartialDir,
		archivesPartialDir,
		tmpDir,
	}

	for _, dirs := range [][]string{readOnlyDirs, writableDirs} {
		for _, dir := range dirs {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return nil, fmt.Errorf("create %s: %w", dir, err)
			}
		}
	}

	mainConf := filepath.Join(etcDir, "apt.conf")
	sourcesList := filepath.Join(etcDir, "sources.list")
	prefsFile := filepath.Join(etcDir, "preferences")
	trustedFile := filepath.Join(etcDir, "trusted.gpg")
	netrcFile := filepath.Join(etcDir, "auth.conf")
	statusFile := filepath.Join(stateDir, "status")
	extStatesFile := filepath.Join(stateDir, "extended_states")
	keyPath := filepath.Join(keyringsDir, "candidate"+key.Extension)
	aptConfPath := filepath.Join(workDir, "apt.conf")

	readOnlyFiles := []string{
		mainConf,
		sourcesList,
		prefsFile,
		statusFile,
		keyPath,
		aptConfPath,
	}

	for _, emptyFile := range []string{mainConf, sourcesList, prefsFile, statusFile} {
		if err := os.WriteFile(emptyFile, nil, 0600); err != nil {
			return nil, fmt.Errorf("write %s: %w", emptyFile, err)
		}
	}

	if err := os.WriteFile(keyPath, key.Data, 0600); err != nil {
		return nil, fmt.Errorf("write key file: %w", err)
	}

	rendered := render(keyPath)
	if strings.TrimSpace(rendered) == "" {
		return nil, fmt.Errorf("rendered source is empty")
	}
	if !strings.HasSuffix(rendered, "\n") {
		rendered += "\n"
	}

	if isDeb822Source(rendered) {
		deb822Path := filepath.Join(sourcePartsD, "candidate.sources")
		if err := os.WriteFile(deb822Path, []byte(rendered), 0600); err != nil {
			return nil, fmt.Errorf("write deb822 source: %w", err)
		}
		readOnlyFiles = append(readOnlyFiles, deb822Path)
	} else {
		if err := os.WriteFile(sourcesList, []byte(rendered), 0600); err != nil {
			return nil, fmt.Errorf("write sources.list: %w", err)
		}
	}

	aptConf := strings.Join([]string{
		"Dir::Etc " + aptQuote(etcDir) + ";",
		"Dir::Etc::sourcelist " + aptQuote(sourcesList) + ";",
		"Dir::Etc::sourceparts " + aptQuote(sourcePartsD) + ";",
		"Dir::Etc::main " + aptQuote(mainConf) + ";",
		"Dir::Etc::parts " + aptQuote(aptConfD) + ";",
		"Dir::Etc::preferences " + aptQuote(prefsFile) + ";",
		"Dir::Etc::preferencesparts " + aptQuote(prefsPartsD) + ";",
		"Dir::Etc::trusted " + aptQuote(trustedFile) + ";",
		"Dir::Etc::trustedparts " + aptQuote(trustedPartsD) + ";",
		"Dir::Etc::netrc " + aptQuote(netrcFile) + ";",
		"Dir::Etc::netrcparts " + aptQuote(netrcPartsD) + ";",
		"Dir::State " + aptQuote(stateDir) + ";",
		"Dir::State::status " + aptQuote(statusFile) + ";",
		"Dir::State::lists " + aptQuote(listsDir) + ";",
		"Dir::State::extended_states " + aptQuote(extStatesFile) + ";",
		"Dir::Cache " + aptQuote(cacheDir) + ";",
		"Dir::Cache::archives " + aptQuote(archivesDir) + ";",
		"Dir::Cache::srcpkgcache " + aptQuote(filepath.Join(cacheDir, "srcpkgcache.bin")) + ";",
		"Dir::Cache::pkgcache " + aptQuote(filepath.Join(cacheDir, "pkgcache.bin")) + ";",
		"Dir::Log " + aptQuote(logDir) + ";",
		"Dir::Log::Terminal " + aptQuote(filepath.Join(logDir, "term.log")) + ";",
		"Dir::Log::History " + aptQuote(filepath.Join(logDir, "history.log")) + ";",
		"Dir::Log::Planner " + aptQuote(filepath.Join(logDir, "eipp.log.xz")) + ";",
		"APT::Architecture " + aptQuote(arch) + ";",
		"APT::Architectures { " + aptQuote(arch) + "; };",
		`Acquire::Retries "0";`,
		`Acquire::http::Timeout "15";`,
		`Acquire::https::Timeout "15";`,
		`Acquire::Languages { "none"; };`,
		`Acquire::AllowInsecureRepositories "false";`,
		`Acquire::AllowDowngradeToInsecureRepositories "false";`,
		`Acquire::AllowWeakRepositories "false";`,
		`APT::Get::AllowUnauthenticated "false";`,
		"",
	}, "\n")

	if err := os.WriteFile(aptConfPath, []byte(aptConf), 0600); err != nil {
		return nil, fmt.Errorf("write apt.conf: %w", err)
	}

	if os.Geteuid() == 0 {
		if err := prepareRootSandbox(readOnlyDirs, writableDirs, readOnlyFiles); err != nil {
			return nil, fmt.Errorf("prepare apt sandbox: %w", err)
		}
	}

	env := []string{
		"APT_CONFIG=" + aptConfPath,
		"TMPDIR=" + tmpDir,
		"HOME=" + homeDir,
		"LC_ALL=C",
		"PATH=" + cmdPath(),
	}

	var updateStderr bytes.Buffer
	updateCmd := newAPTCommand(ctx, "apt-get", env, "update", "--error-on=any")
	updateCmd.Stderr = &updateStderr
	if err := updateCmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("apt-get update: %w", ctx.Err())
		}
		return nil, fmt.Errorf("apt-get update failed: %w: %s", err, strings.TrimSpace(updateStderr.String()))
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("apt-get update: %w", err)
	}

	return streamPackagesCommand(ctx, "apt-cache", env, arch, "dumpavail")
}

func streamPackagesCommand(ctx context.Context, name string, env []string, arch string, args ...string) ([]string, error) {
	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()

	var stderr bytes.Buffer
	cmd := newAPTCommand(cmdCtx, name, env, args...)
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%s stdout pipe: %w", name, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}

	names, parseErr := parsePackages(stdout, arch)
	if parseErr != nil {
		cancelCmd()
	}
	waitErr := cmd.Wait()

	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s: %w", name, ctx.Err())
	}
	if parseErr != nil {
		return nil, fmt.Errorf("parse package records: %w", parseErr)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("%s failed: %w: %s", name, waitErr, strings.TrimSpace(stderr.String()))
	}

	return names, nil
}
