# Testing Guide

## Local-Only Verification (Default)

All default tests run offline, without root, and never modify `/etc/apt/` or host APT state. They require Linux with `apt-get`, `apt-cache`, `dpkg`, and `gpg`.

```sh
go test -count=1 ./...
go test -race ./...
go vet ./...
go build ./...
git diff --check
```

Focused acceptance tests:

```sh
go test ./internal/finder -run 'DiscoveryCorpus|VerifiedDiscovery' -v
```

`Makefile` provides `make test` (`go test -v ./...`).

## Test Suites and Fixtures

- **Acceptance corpus (`TestDiscoveryCorpus` + `testdata/discovery.json`)**: Exercises `Finder.Find` across 15 cases (saved HTML/list/Packages fixtures plus explicitly labeled synthetic downstream responses and synthetic HTML for ambiguous keys). Reports per-case outcomes and requires `len(cases) >= 12` with `wrong=0`, `missed=0`, and `unexpectedSuccess=0`.
- **Full-path local verified discovery (`TestVerifiedDiscovery`)**: Routes a synthetic documentation page on a loopback `httptest.Server` through the real `NewFetch` (with a loopback-only `RoundTripper`), parser, `inspectKey`, `checkAPT`, and `matchPackages` against the signed local APT repository in `testdata/apt/`. Verifies `demo-arm` succeeds on `arm64`, fails with `no matching package` on `amd64`, and fails with `apt verification failed` when the `Packages` index is altered. Kept separate from simulated vendor outcomes in `testdata/discovery.json`.
- **Isolated APT & key gate (`TestInspectKey`, `TestIsolatedAPT` in `internal/finder/apt_test.go`)**: Uses disposable signed repositories and public keys in `testdata/apt/` (`repo/`, `flat/`, `expired/`, `key.{asc,gpg}`, `wrong-key.{asc,gpg}`). No private keys are committed.
- **Fixture directories (`testdata/`)**:
  - `webpages/`: 44 saved vendor/community HTML pages
  - `lists/`: 5 saved `.list`/`.sources` files (`jammy.list`, `focal.list`, `brave-{release,beta,nightly}.sources`)
  - `packages/`: 7 `Packages` fixtures (including `tailscale-real.txt`, `zoom-real.txt`, `jetbrains-real.txt`)
  - `keys/`: 9 key format and negative edge-case fixtures
  - `apt/`: disposable signed standard, flat, and expired APT fixtures (see [testdata/apt/README.md](testdata/apt/README.md))
  - `discovery.json`: acceptance corpus manifest

## Verified Tool and APT Versions

Recorded in [testdata/apt/README.md](testdata/apt/README.md) (2026-12-18):

- **Host**: Go `1.26.0`, `gpg (GnuPG) 2.4.8` (libgcrypt `1.12.0`), `apt 3.2.2 (amd64)`, `dpkg 1.23.7 (amd64)`
- **Ubuntu 24.04 container (`docker.io/library/ubuntu:24.04`, offline `--network=none`)**: `apt 2.8.4 (amd64)`, `_apt` uid `42` / gid `65534(nogroup)`, verified both unprivileged (`--userns=keep-id`) and as `root` with the `_apt` sandbox active

## Continuous Integration

`.github/workflows/test.yml` runs on `push` and `pull_request` on `ubuntu-latest` across Go `1.21` and `stable` with APT, `dpkg`, and GnuPG installed (`fetch-depth: 0`). It runs `go test -count=1 ./...`, `go test -race ./...`, `go vet ./...`, `go build ./...`, and `git diff --check` over the actual PR or pushed commit range (falling back to the merge base with the default branch or `git diff-tree --no-commit-id --check -r --root` for new/root branches). It does not run live network tests.

## Live Checks (Manual Only)

Live network checks are guarded by `//go:build integration` in `internal/finder/live_test.go` (`TestLivePPACandidates`) and are never run by default or in CI:

```sh
APT_FIND_REPO_LIVE_PPA=ppa:owner/name go test -tags=integration -count=1 ./internal/finder -run TestLivePPACandidates -v
```

`make integration` runs `go test -tags=integration -count=1 ./...`; without `APT_FIND_REPO_LIVE_PPA`, `TestLivePPACandidates` skips cleanly.

## Reducing a New Failure to a Fixture

When discovery fails or picks the wrong repository on a real page:

1. **Reproduce with verbose preview** (never installs):
   `apt-find-repo -v --dry-run <pattern> <url>`
   Note the target (`os`/`codename`/`arch`), query pattern, page URL, candidate URIs/suites, and rejection or verification reason.
2. **Capture only the minimal public inputs** needed to reproduce the bug:
   - Reduce the page HTML (or linked `.list`/`.sources`/script snippet) to the smallest standalone fragment containing the failing instruction block, or save a public documentation page if DOM structure matters.
   - Do **not** commit machine logs, `/etc/apt/` dumps, terminal transcripts, hostnames, credentials, auth tokens, query strings with secrets, or private/internal URLs. Replace private hosts/paths with `example.invalid` / `.test` domains.
   - Do **not** commit private GPG keys. If a real key fails `inspectKey`, reproduce using a synthetic key generated in `t.TempDir()` or a minimal redacted public key fixture.
3. **Add a case to `testdata/discovery.json`** (or a focused unit test in the owning file such as `parser_test.go`, `source_test.go`, `validation_test.go`, or `discover_test.go`):
   - Record `page_file` (or synthetic `page_html`), `target` (or `os_release`), `query`, `linked_responses` / `synthetic_links`, `available_packages` / `package_files`, and expected selection or `expected_error`.
   - Label every synthetic downstream response clearly in `packages_source` / `evidence_note`.
4. **Watch the new test fail**, fix the bug in the owning component, and confirm the full offline verification suite passes (`wrong=0`, `missed=0`, `unexpectedSuccess=0`).
5. **Note on page drift**: Saved vendor HTML fixtures represent snapshots; if a vendor redesigns a live page, add a new reduced fixture or update the snapshot intentionally rather than adding live network fetches to default tests.
