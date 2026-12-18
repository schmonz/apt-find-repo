# Local APT verification fixtures

Disposable signed APT repositories used by `TestInspectKey` and `TestIsolatedAPT` in `internal/finder/apt_test.go`.

Only **public** key material, signed metadata, and minimal package indexes are committed here. No private/secret GPG keys are stored in the repository.

## Contents

- `key.asc`, `key.gpg`: Public key for the disposable fixture signing key (Ed25519 primary `9E1A2AD9C544FB23C93CAD9CA2A3F1245FDD3366`, Ed25519 signing subkey `424E73394B10897C45195066766A068E8F245615`, never expires).
- `wrong-key.asc`, `wrong-key.gpg`: Unrelated disposable public key (`47C52E3A35B795C0E79878CBB8AB432EEE48C6E9`) that did not sign the fixtures.
- `repo/`: Standard `noble` repository with `main` and `extras`:
  - `main/binary-arm64/Packages`: `demo-all` (`Architecture: all`)
  - `main/binary-amd64/Packages`: `demo-all` (`Architecture: all`), `demo-amd` (`Architecture: amd64`)
  - `extras/binary-arm64/Packages`: `demo-arm` (`Architecture: arm64`)
  - `extras/binary-amd64/Packages`: empty
  - `Release`, `Release.gpg`, `InRelease`: signed with relative paths inside `SHA256:`.
- `flat/`: Flat repository served at `/flat/ /` with `demo-all`, `demo-arm`, and `demo-amd` in `Packages`, plus signed `Release`, `Release.gpg`, `InRelease` using relative path `Packages`.
- `expired/`: Copy of `repo/` with `Date: Wed, 01 Jan 2020 00:00:00 UTC` and `Valid-Until: Thu, 02 Jan 2020 00:00:00 UTC`, signed with the same disposable key.

Altered-index, missing-signature, and timeout scenarios are synthesized by `TestIsolatedAPT`'s loopback `httptest.Server` wrapper. Secret-key rejection tests in `TestInspectKey` generate a disposable secret key inside `t.TempDir()` at runtime.

## Regeneration

Run in a shell; temporary GnuPG homes are deleted on exit via `trap`:

```bash
set -euo pipefail
out="testdata/apt"
rm -rf "$out"
mkdir -p "$out/repo/dists/noble/main/binary-arm64" \
         "$out/repo/dists/noble/main/binary-amd64" \
         "$out/repo/dists/noble/extras/binary-arm64" \
         "$out/repo/dists/noble/extras/binary-amd64" \
         "$out/flat" \
         "$out/expired/dists/noble/main/binary-arm64" \
         "$out/expired/dists/noble/main/binary-amd64" \
         "$out/expired/dists/noble/extras/binary-arm64" \
         "$out/expired/dists/noble/extras/binary-amd64"

gpghome="$(mktemp -d)"
wronghome="$(mktemp -d)"
trap 'rm -rf "$gpghome" "$wronghome"' EXIT
chmod 700 "$gpghome" "$wronghome"

GNUPGHOME="$gpghome" gpg --batch --no-options --passphrase "" \
  --quick-generate-key "APT Find Repo Test Fixture <fixture@example.invalid>" ed25519 default never
fpr="$(GNUPGHOME="$gpghome" gpg --batch --no-options --with-colons --list-keys | awk -F: '$1=="fpr"{print $10; exit}')"
GNUPGHOME="$gpghome" gpg --batch --no-options --passphrase "" \
  --quick-add-key "$fpr" ed25519 sign never

GNUPGHOME="$gpghome" gpg --batch --no-options --armor --export > "$out/key.asc"
GNUPGHOME="$gpghome" gpg --batch --no-options --export > "$out/key.gpg"

GNUPGHOME="$wronghome" gpg --batch --no-options --passphrase "" \
  --quick-generate-key "Wrong Test Key <wrong@example.invalid>" ed25519 default never
GNUPGHOME="$wronghome" gpg --batch --no-options --armor --export > "$out/wrong-key.asc"
GNUPGHOME="$wronghome" gpg --batch --no-options --export > "$out/wrong-key.gpg"
```

Then write the `Packages` files, generate each `Release` file with relative SHA256 checksums, and sign each `Release`:

```bash
cat > "$out/repo/dists/noble/main/binary-arm64/Packages" <<'EOF'
Package: demo-all
Version: 1.0.0
Architecture: all
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/main/d/demo-all/demo-all_1.0.0_all.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: Architecture-independent demo package
EOF

cat > "$out/repo/dists/noble/main/binary-amd64/Packages" <<'EOF'
Package: demo-all
Version: 1.0.0
Architecture: all
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/main/d/demo-all/demo-all_1.0.0_all.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: Architecture-independent demo package

Package: demo-amd
Version: 1.0.0
Architecture: amd64
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/main/d/demo-amd/demo-amd_1.0.0_amd64.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: amd64-only demo package
EOF

cat > "$out/repo/dists/noble/extras/binary-arm64/Packages" <<'EOF'
Package: demo-arm
Version: 1.0.0
Architecture: arm64
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/extras/d/demo-arm/demo-arm_1.0.0_arm64.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: arm64-only demo package in extras
EOF

: > "$out/repo/dists/noble/extras/binary-amd64/Packages"

cat > "$out/flat/Packages" <<'EOF'
Package: demo-all
Version: 1.0.0
Architecture: all
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/demo-all_1.0.0_all.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: Architecture-independent demo package

Package: demo-arm
Version: 1.0.0
Architecture: arm64
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/demo-arm_1.0.0_arm64.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: arm64-only demo package

Package: demo-amd
Version: 1.0.0
Architecture: amd64
Maintainer: Test Fixture <fixture@example.invalid>
Filename: pool/demo-amd_1.0.0_amd64.deb
Size: 123
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Description: amd64-only demo package
EOF

cp -a "$out/repo/dists/noble/." "$out/expired/dists/noble/"

sha_entry() {
  local base="$1" rel="$2"
  printf ' %s %16d %s\n' "$(sha256sum "$base/$rel" | awk '{print $1}')" "$(wc -c < "$base/$rel")" "$rel"
}

write_repo_release() {
  local dir="$1" origin="$2" date="$3" valid_until="$4" desc="$5"
  {
    printf 'Origin: %s\n' "$origin"
    printf 'Label: %s\n' "$origin"
    printf 'Suite: noble\n'
    printf 'Codename: noble\n'
    printf 'Date: %s\n' "$date"
    if [ -n "$valid_until" ]; then
      printf 'Valid-Until: %s\n' "$valid_until"
    fi
    printf 'Architectures: arm64 amd64\n'
    printf 'Components: main extras\n'
    printf 'Description: %s\n' "$desc"
    printf 'SHA256:\n'
    sha_entry "$dir" "main/binary-arm64/Packages"
    sha_entry "$dir" "main/binary-amd64/Packages"
    sha_entry "$dir" "extras/binary-arm64/Packages"
    sha_entry "$dir" "extras/binary-amd64/Packages"
  } > "$dir/Release"
}

write_repo_release "$out/repo/dists/noble" "APT Find Repo Fixture" \
  "Fri, 18 Dec 2026 18:00:00 UTC" "" "Disposable local repository fixture"
write_repo_release "$out/expired/dists/noble" "APT Find Repo Expired Fixture" \
  "Wed, 01 Jan 2020 00:00:00 UTC" "Thu, 02 Jan 2020 00:00:00 UTC" "Disposable expired repository fixture"

{
  printf 'Origin: APT Find Repo Flat Fixture\n'
  printf 'Label: APT Find Repo Flat Fixture\n'
  printf 'Date: Fri, 18 Dec 2026 18:00:00 UTC\n'
  printf 'Description: Disposable local flat repository fixture\n'
  printf 'SHA256:\n'
  sha_entry "$out/flat" "Packages"
} > "$out/flat/Release"

for dir in "$out/repo/dists/noble" "$out/flat" "$out/expired/dists/noble"; do
  GNUPGHOME="$gpghome" gpg --batch --no-options --yes --digest-algo SHA256 \
    -abs -o "$dir/Release.gpg" "$dir/Release"
  GNUPGHOME="$gpghome" gpg --batch --no-options --yes --digest-algo SHA256 \
    --clearsign -o "$dir/InRelease" "$dir/Release"
done
```

After regenerating, update `fixtureKeyFPR`, `fixtureSubkeyFPR`, and `wrongKeyFPR` in `internal/finder/apt_test.go`. Keep `Date:` in the past for `repo/` and `flat/` and omit `Valid-Until:` on non-expired fixtures so tests do not age out.

## Gate Measurements (2026-12-18)

### Tool versions

- Host: Go `1.26.0`, `gpg (GnuPG) 2.4.8` (libgcrypt `1.12.0`), `apt 3.2.2 (amd64)`, `dpkg 1.23.7 (amd64)`
- Container: `docker.io/library/ubuntu:24.04` (`apt 2.8.4 (amd64)`, `_apt` uid `42` / gid `65534(nogroup)`, no `gpg` binary installed)

### Elapsed time and HTTP request counts (`TestIsolatedAPT`)

| Scenario | Host unprivileged (`apt 3.2.2`) | Container unprivileged `--userns=keep-id` (`apt 2.8.4`) | Container root with `_apt` sandbox (`apt 2.8.4`) | Requests | Returned packages |
| --- | --- | --- | --- | --- | --- |
| `noble-arm64-armored` (one-line deb) | `78.6ms` | `189.3ms` | `283.5ms` | `3` | `[demo-all demo-arm]` |
| `noble-arm64-binary-deb822` (deb822) | `102.6ms` | `90.2ms` | `255.8ms` | `3` | `[demo-all demo-arm]` |
| `flat-arm64` (`flat/ /`) | `117.2ms` | `117.4ms` | `161.4ms` | `2` | `[demo-all demo-arm]` |

Negative subtests (`wrong-key`, `altered-index`, `missing-signature`, `expired-metadata`) all returned errors with zero package names (`40–70ms` host, `30–140ms` container root). `timeout-cleanup` returned `context.DeadlineExceeded` in `~200ms` with an empty temp root.

### `apt-config dump` isolation audit

Tested under `env -i APT_CONFIG=<tmp>/apt.conf TMPDIR=<tmp>/tmp HOME=<tmp>/home LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin apt-config dump` on both host (`apt 3.2.2`) and container (`apt 2.8.4`):

- Inherited `"/etc`, `"/var`, or `"/home` paths: `NONE`
- Inherited `*Invoke*` or `*Hook*` entries: `NONE`
- `APT::Architecture`: `"arm64"`
- `APT::Architectures::`: `"arm64"` (target architecture only)
- `APT::Sandbox::User`: `"_apt"` (active)
- `Acquire::Retries`: `"0"` (`Acquire::http::Timeout "15"` and `Acquire::https::Timeout "15"` were added subsequently and are verified via `apt-config dump` in `TestAPTConfigTimeouts`)
- `Acquire::Languages::`: `"none"`
- `Acquire::AllowInsecureRepositories`: `"false"`
- `Acquire::AllowDowngradeToInsecureRepositories`: `"false"`
- `Acquire::AllowWeakRepositories`: `"false"`
- `APT::Get::AllowUnauthenticated`: `"false"`
- All `Dir::Etc*`, `Dir::State*` (except relative `cdroms.list` under `Dir::State`), `Dir::Cache*`, and `Dir::Log*` entries resolve under the temporary attempt directory. (Static compiled defaults `Dir::Media::MountPath "/media/apt"` and `Dir::Bin::*` remain as expected.)

### Container root-mode `_apt` sandbox verification

Ran compiled `./internal/finder` test binary inside `podman run --rm --network=none docker.io/library/ubuntu:24.04` as `uid=0(root)`:

- `prepareRootSandbox` set read-only dirs to `0750 root:_apt`, read-only files to `0640 root:_apt`, and writable partial/tmp dirs to `0700 _apt:_apt` strictly inside the fresh attempt directory (no host directory permissions changed).
- `su -s /bin/sh _apt -c 'test -r apt.conf && test -r etc/sources.list && test -w state/lists/partial && test -w tmp'` printed `_APT_ACCESS_OK`.
- `TestIsolatedAPT` passed all 8 subtests with `apt-get update --error-on=any` (no unsandboxed fallback warning).

### Note on `unshare -rn`

`unshare -rn` creates a single-UID user namespace mapping only `0 -> callerUID` (`1000`). Inside that namespace, `os.Geteuid() == 0` is true while `_apt` (`uid=42`, `gid=65534`) is unmapped in `/proc/self/{uid,gid}_map`, so `chown` fails with `EINVAL` and `apt-get` itself fails `setgroups`/`setegid`/`seteuid` with error code `112`; `lo` is also down by default. Offline isolation was therefore verified via `podman run --rm --network=none` both as root (with `_apt` sandbox active) and unprivileged (`--userns=keep-id --user 1000:1000`).
