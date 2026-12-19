# apt-find-repo

Find a compatible signed APT repository that actually supplies a requested package, preview the configuration, and write modern deb822 files without overwriting existing config.

## Quick Start

Preview an explicit documentation page without root or `ddgr`:

```sh
$ apt-find-repo --dry-run goland https://github.com/JonasGroeger/jetbrains-ppa
```

Install after reviewing the preview (prefix match by default, or `--exact` for an exact package name):

```sh
$ sudo apt-find-repo --exact goland https://github.com/JonasGroeger/jetbrains-ppa
$ sudo apt update
$ sudo apt install goland
```

Search automatically (uses configured search APIs or `ddgr`, with automatic GitHub and Launchpad PPA fallback):

```sh
$ apt-find-repo --dry-run 'tailscale*'
$ apt-find-repo --dry-run --search launchpad noson
$ sudo apt-find-repo tailscale
$ sudo apt update
$ sudo apt install tailscale
```

Pass `-v` to print skipped/rejected candidates, search-provider failovers, fetch/verification failures, and installation details to stderr. Pass `--search <backend>` (`auto`, `kagi`, `brave`, `searxng`, `ddgr`, `github`, `launchpad`) to target a specific backend; in `auto` mode, configured API backends (`KAGI_API_KEY`, `BRAVE_API_KEY`, `APT_FIND_REPO_SEARXNG_URL` — HTTPS required unless loopback) are tried before `ddgr`, with GitHub repository search (optional `GITHUB_TOKEN`) and Launchpad PPA search as zero-config fallbacks. API tokens are never logged or included in errors.

## Matching, Preview, and Installation

- **Package matching**: Only `*` and `?` act as wildcards; other characters (such as `+`, `.`, `[`, and `]`) match literally against the full package name. A bare name without wildcards gets `*` appended for prefix matching (for example, `tailscale` becomes `tailscale*`) unless `--exact` is passed. `--exact` rejects patterns containing `*` or `?`.
- **Preview (`--dry-run`)**: Prints the verified page URL, repository URI, suite, components (if any), verified architecture, matched package names, key URL, primary OpenPGP fingerprint, any fallback label, destination key and `.sources` paths, and the exact deb822 stanza that would be written. Requires no root access and does not touch `/etc/apt/`.
- **Safe writes**: Without `--dry-run`, installation requires root (`sudo`), writes the key to `/etc/apt/keyrings/<name>.{asc,gpg}` and the deb822 source to `/etc/apt/sources.list.d/<name>.sources` via temporary files, syncs, and publishes with hard links so existing files are never overwritten. If publishing the `.sources` file fails, rollback removes the key only if its file identity still matches. If `etckeeper` is installed and `/etc/.git` exists, commits are run before and after installation.
- **No overwrite**: If either target file already exists, `apt-find-repo` fails rather than replacing it.

## Fallback and Prerelease Policy

- **Release detection**: Reads `/etc/os-release` and prefers a nonempty `UBUNTU_CODENAME` over `VERSION_CODENAME` regardless of line order (so Ubuntu-based derivatives such as Linux Mint 22 `zena` target `ubuntu/noble`). Uses `dpkg --print-architecture` for the target architecture.
- **Ordinary third-party repositories**: Accept only the native codename (or `<native>-<suffix>` such as `resolute-pgdg` when `<suffix>` is not a prerelease token), generic suites (`<os>`, `stable`, `any`, `any-version`), host-matching non-codename vendor suites (such as `syncthing` on `apt.syncthing.net`), or compatible flat directory suites ending in `/` (with no foreign release codename in the URI or suite path). A vendor-hosted `.sources`/`.list` file whose URLs contain no distro or release codename (such as Signal's universal `signal-desktop.sources` using `xenial`) is accepted only as a lowest-priority labeled `Fallback:`. No cross-release fallback is invented for inline or release-specific non-PPA sources.
- **Ubuntu PPAs (`ppa.launchpad.net`, `ppa.launchpadcontent.net`)**: Allow known Debian-to-Ubuntu mappings (`trixie`->`noble`, `bookworm`->`jammy`, `bullseye`->`focal`, `buster`->`bionic`, `stretch`->`xenial`) and known non-LTS-to-nearest-past-LTS fallbacks (for example, `questing`->`noble`). Unknown non-LTS Ubuntu releases and unmapped Debian or derivative codenames receive no fallback. Any fallback used is labeled in the `Fallback:` summary line.
- **Ranking**: Native suites are tried before generic suites, which are tried before labeled fallbacks; encounter order breaks ties. Discovery continues past valid repositories that do not supply the requested package.
- **Prerelease exclusion**: Channels containing tokens such as `alpha`, `beta`, `canary`, `candidate`, `daily`, `dev`, `devel`, `edge`, `experimental`, `insider`, `insiders`, `next`, `nightly`, `preview`, `rc`, `snapshot`, `testing`, or `unstable` are excluded unless the same token appears in the host or path (not query or fragment) of an explicit URL argument.

## Provenance and Trust Limits

- **What is verified**: Static DOM/text extraction never executes JavaScript or shell commands. Downloaded keys must parse under GnuPG as one or more OpenPGP public keys (supporting rotated vendor archive keyrings while rejecting secret keys, garbage, trailing data, and intervening prose). For PPAs, the keyring must contain a single primary key whose fingerprint matches the Launchpad API's `signing_key_fingerprint`. Each candidate is checked inside a fresh isolated temporary APT environment (`Signed-By` only, rejecting trust-override options such as `trusted=yes`, `allow-insecure`, `allow-weak`, `allow-downgrade-to-insecure`, `check-valid-until`, `check-date`, `valid-until-min`, `valid-until-max`, and `date-max-future`, running `apt-get update --error-on=any` and `apt-cache dumpavail` with `Acquire::Retries "0"`, 15s HTTP(S) timeouts, and host status/sources/hooks isolated), and at least one package matching the pattern must exist for the target architecture or `all`.
- **What is NOT verified**: Cryptographic verification proves repository metadata matches the key advertised by the discovered page (or Launchpad API for PPAs). It does **not** prove the webpage itself is authoritative or that the third-party software is trustworthy. Always inspect the `--dry-run` summary (especially `Page`, `URI`, `Key URL`, `Fingerprint`, `Fallback`, and `Packages`) before installing with `sudo`.
- **Static extraction limit**: Pages whose installation instructions exist only inside `<script>` JSON or require JavaScript execution produce no candidates.

## Requirements

- **Linux with APT and dpkg**: `apt-get`, `apt-cache`, and `dpkg`
- **GnuPG**: `gpg` (used for key inspection)
- **`ddgr`** (optional): Zero-config web search fallback when `[url]` is omitted and no API/SearXNG backend is configured (`apt install ddgr`). Even without `ddgr`, `--search github` / `--search launchpad` and `auto` fallback still discover community GitHub APT repos and Launchpad PPAs.
- **`etckeeper`** (optional): Automatic `/etc` commits before and after installation
- **Root access (`sudo`)**: Required only when writing files to `/etc/apt/` (not required for `--dry-run`)

## Discovery Budgets

- Overall discovery timeout: `90s`
- Per-request HTTP fetch timeout: `15s` (HTTP/HTTPS only including redirects, max 10 redirects, HTTP `200 OK` only, max `8 MiB` decoded body)
- `ddgr` search timeout: `15s` (requests `25` results, keeps up to `10` ranked URLs)
- Per-page linked documents (`.list`, `.sources`, scripts): max `8`, depth capped at 1 script level and 1 list level
- Per-page candidate verification cap: max `32` (candidates beyond the cap on an earlier page remain eligible if seen again on a later page)
- Per-candidate APT retries: `0` (`Acquire::Retries "0"`)

## Exit Status

- `0`: Preview printed (`--dry-run`), repository installed, or help displayed (`-h`/`--help`).
- `1`: Invalid arguments or flags, wildcards with `--exact`, unsafe package name, missing required tool (`ddgr`, `gpg`, `apt-get`, `apt-cache`, `dpkg`), search failure, discovery timeout or exhaustion (prints checked page/source counts, confirmed misses, verification failures, reason counts, and `-v` hint), missing root without `--dry-run`, existing file conflict, or write failure.

## Installation

From source (requires Go 1.21+):

```sh
$ make build
$ sudo make install
```

Build Debian package:

```sh
$ make deb
$ sudo dpkg -i apt-find-repo_*.deb
```

## Supported Repository Types

- Official vendor repositories (one-line `deb` and deb822 `.sources`, standard and flat)
- Ubuntu PPAs (`ppa:owner/name`)
- OpenBuildService repositories (e.g., Kubernetes `pkgs.k8s.io`)
- GitHub-hosted and self-hosted APT repositories with static instructions

## Development and Testing

See [TESTING.md](TESTING.md) for offline test commands, the 18-case fixture corpus, verified APT versions, manual live checks, and the scheduled weekly live discovery canary (`.github/workflows/live-canary.yml`, `make canary`, and `canary-drift` issue automation). See [docs/CLAUDE.md](docs/CLAUDE.md) for architecture and contributor guidance.
