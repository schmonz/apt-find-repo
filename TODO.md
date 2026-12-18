# TODO

## 3. Test existing behavior "completely"

- [ ] Make sure all remaining edge cases are microtested
- [ ] Investigate:
    - [ ] Do some of our example webpages change every fetch? (Prior manual check saw Docker and Grafana drift; no automated drift check yet.)
    - [x] Do some of our example webpages have JavaScript that make them useless if we don't execute it? (Investigated; `<script>` JSON such as GitHub CLI and Tailscale Focal are excluded without executing JavaScript, and discovery reports `no compatible candidates` / exact rejection reasons.)

## 4. Get realer

- [ ] Can `apt install ungoogled-chromium`, not finding such a package, be configured to call out to us?
- [ ] Explain how this relates to extrepo
- [ ] Other popular packages
- [ ] Less popular packages whose webpages we can't parse yet

## 5. Prepare for maintenance

- GitHub Actions workflow:
    - [x] On every push (and pull request): build, vet, race detector, commit/PR whitespace check, and offline tests (`.github/workflows/test.yml`, Go 1.21 and stable on Linux with APT and GnuPG)
    - [ ] On tags: integration-test/build/microtest/release
    - [ ] By manual request: integration-test (fetch fresh testdata, fail if any diffs)
- Packaging:
    - [ ] Debian with OpenBuildService (so there's a repo!)
        - [ ] Also available from GitHub Releases, with GPG key and source list included? (Because they don't have `apt-find-repo` yet!)
    - [ ] Homebrew tap
    - [ ] pkgsrc (of course of course)
- Rewrite in C:
    - [ ] CMake
    - [ ] libcheck
    - [ ] program dependency on `ddgr`
    - [ ] library dependencies for json, regex, whatever else
- Experimental cleanups:
    - [ ] If we reduce HTML to Markdown before parsing, does that simplify our code?
    - [ ] Where else is there duplication or other opportunity for confusion?
    - [ ] Where else can we get smaller and simpler?
- Docs:
    - [x] Tighten manpage and `README.md`
    - [ ] Remove this `TODO.md`, maybe also `CLAUDE.md` and `TESTING.md`
