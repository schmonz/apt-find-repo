# CLAUDE.md

Contributor guidance for `apt-find-repo`.

## Project Overview

`apt-find-repo` is a Go CLI tool (Go 1.21+, Linux with APT, `dpkg`, and GnuPG) that discovers a compatible signed third-party APT repository supplying a requested package, verifies it inside an isolated temporary APT environment, previews the result with `--dry-run`, and publishes key and deb822 `.sources` files without overwriting existing files.

## CLI Interface

```text
apt-find-repo [-v] [--dry-run] [--exact] <package-glob> [url]
```

- Bare names without `*` or `?` get `*` appended for prefix matching unless `--exact` is passed.
- `--exact` rejects patterns containing `*` or `?`.
- Only `*` and `?` act as wildcards; all other characters match literally against the full package name.
- `--dry-run` prints the provenance summary, target paths, and rendered deb822 stanza without requiring root or writing to `/etc/apt/`.
- `-v` logs discovery decisions, skipped candidates, verification failures, and install details to stderr.
- Omitting `[url]` invokes `ddgr` to search the web. Supplying `[url]` bypasses `ddgr`.

Examples:

```sh
apt-find-repo --dry-run goland https://github.com/JonasGroeger/jetbrains-ppa
sudo apt-find-repo --exact goland https://github.com/JonasGroeger/jetbrains-ppa
apt-find-repo --dry-run 'tailscale*'
sudo apt-find-repo tailscale
```

Exit status is `0` on success (preview, install, or help) and `1` on error.

## Architecture

Keep installation strictly separate from `internal/finder/` so discovery tests can never write to `/etc/apt/`.

### `cmd/apt-find-repo/`

- `main.go`: Parses flags (`-v`, `--dry-run`, `--exact`, `--search`), wires `DetectSystem`, `NewFetch`, `NewConfiguredSearch`, `NewVerifier`, and `Finder.Find`, prints provenance summary (`Page`, `URI`, `Suite`, optional `Components`, `Architecture`, `Packages`, `Key URL`, `Fingerprint`, optional `Fallback`), handles `--dry-run`, and runs optional `etckeeper` commits before/after installation when `/etc/.git` exists.
- `install.go`: Sanitizes base names, renders install plans, verifies target key/source paths do not exist, writes temp files with `fsync`, publishes via hard links (`os.Link`) so competing writers are never clobbered, and rolls back a newly linked key only if its file identity still matches.

### `internal/finder/`

- `system.go`: Reads `/etc/os-release` once (nonempty `UBUNTU_CODENAME` overrides `VERSION_CODENAME` regardless of line order), runs `dpkg --print-architecture`, and computes `allowedSuites` (ordinary sources: native codename only; PPAs: native or mapped Debian-to-Ubuntu codename plus known non-LTS-to-nearest-past-LTS fallback, with no invented fallbacks; LTS codenames including `resolute` return `""` from `GetNearestPastLTS`; generic suites are handled in `validation.go`).
- `source.go`: Parses one-line and deb822 APT sources into structured `Source` values and renders `Signed-By` deb822 stanzas. Omits disabled entries, `deb-src`-only entries, and entries excluding `sys.Architecture`; rejects trust-override options (`trusted`, `allow-insecure`, `allow-weak`, `allow-downgrade-to-insecure`, `check-valid-until`, `check-date`), placeholders, unresolved expressions, and control characters.
- `validation.go`: Pairs signing keys with sources inside one instruction group (`pair`), filters/ranks candidates (`rankCandidates`: native > generic > labeled fallback, encounter order breaks ties), enforces prerelease channel exclusion unless allowed by an explicit URL host/path token, and checks root privileges (`CheckPrivileges`).
- `parser.go`: Deterministic static HTML/text extraction into instruction-scoped `Evidence` groups (`Keys`, `Sources`, `Lists`, `Scripts`, `PPAs`). Excludes `<script>`/`<style>` payloads; never executes JavaScript or shell commands.
- `ppa.go`: Resolves explicit `ppa:owner/name` references via one Launchpad API call and binds the archive's 40-hex `signing_key_fingerprint` to its keyserver URL and `ppa.launchpadcontent.net` source.
- `fetch.go`: Bounded HTTP(S) fetcher (`15s` timeout, HTTP/HTTPS only including redirects, max 10 redirects, HTTP `200 OK`, `8 MiB` decoded body limit).
- `search.go`, `search_web.go`, `search_indexes.go`: `SearchProvider` interface, `NewMultiSearch` failover orchestrator, `NewConfiguredSearch` (`auto`, `kagi`, `brave`, `searxng`, `ddgr`, `github`, `launchpad`), Kagi/Brave/SearXNG JSON web search providers (HTTPS-only except loopback, secret-free errors), GitHub Repository Search API + Launchpad PPA static HTML search providers, and `ddgr` runner with rate-limit detection (`errSearchRateLimited`), exclusion rules, GitHub root expansion, and hostname-label ranking.
- `key.go`: Validates OpenPGP public key bytes via `gpg --show-keys` in an isolated temp homedir. Accepts one or more primary public keys (supporting rotated vendor archive keyrings and recording all fingerprints in `Key.Fingerprints`); rejects secret keys, garbage, trailing data, and intervening prose; preserves subkeys; derives `.asc` or `.gpg` from validated bytes. PPAs still enforce a strict single-key fingerprint match in `discover.go`.
- `apt.go`: Runs `apt-get update --error-on=any` and `apt-cache dumpavail` inside a fresh temporary APT root (`APT_CONFIG` override, host sources/status/hooks isolated, `Acquire::Retries "0"`, `Acquire::http::Timeout "15"`, `Acquire::https::Timeout "15"`, insecure/weak/unauthenticated repos disabled). Uses `_apt` sandbox permissions when running as root.
- `packages.go`: Streams Debian `Packages`/`dumpavail` records filtered to target architecture or `all`, and performs literal-safe `*`/`?` glob matching against complete package names.
- `discover.go`: `Finder.Find` and `NewVerifier` orchestration, retries past confirmed misses and non-fatal verification failures, enforces budgets (`90s` overall, `30s` per-candidate APT verification timeout, `8` linked docs/scripts/PPA lookups per page, 1 script level + 1 list level, `32` candidates/page without permanently discarding overflow seen on later pages), stops immediately on cancellation/discovery deadline/`exec.ErrNotFound`, and formats exhaustion/timeout errors with counts and reasons.

## Provenance, Trust Limits, and Dependencies

- Runtime dependencies: `apt-get`, `apt-cache`, `dpkg`, `gpg`. `ddgr` is optional (used as zero-config web search fallback when `[url]` is omitted and no API/SearXNG backend is configured; GitHub and Launchpad PPA search work without `ddgr`). `etckeeper` is optional. Root is required only for writes to `/etc/apt/`.
- Go dependency: `github.com/PuerkitoBio/goquery` (standard library otherwise).
- Verification proves metadata matches the key advertised on the page (or Launchpad API for PPAs), not that the page or software is trustworthy. Keep `--dry-run` prominent in user guidance.

## Build and Test Commands

```sh
# Offline verification suite (default, no root, never touches /etc/apt/)
go test -count=1 ./...
go test -race ./...
go vet ./...
go build ./...
git diff --check

# Focused acceptance corpus (22 cases) and loopback full-path test
go test ./internal/finder -run 'DiscoveryCorpus|VerifiedDiscovery' -v

# Build binary / Debian package / manpage preview
make build
make deb
make man

# Manual live Launchpad PPA lookup and live discovery canary (never run in default test.yml CI)
APT_FIND_REPO_LIVE_PPA=ppa:owner/name go test -tags=integration -count=1 ./internal/finder -run TestLivePPACandidates -v
make canary
```

Verified environments (2026-12-18, see [testdata/apt/README.md](../testdata/apt/README.md)):
- Host: Go `1.26.0`, `gpg 2.4.8`, `apt 3.2.2 (amd64)`, `dpkg 1.23.7 (amd64)`
- Container (`ubuntu:24.04`, `--network=none`): `apt 2.8.4 (amd64)`, both unprivileged and root `_apt` sandbox modes

See [TESTING.md](../TESTING.md) for CI details, the scheduled weekly live discovery canary (`.github/workflows/live-canary.yml` using `testdata/live_canary.json` and `canary-drift` issue automation), and instructions on reducing a new failure to a fixture without committing machine logs, private URLs, or private keys.
