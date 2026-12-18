package finder

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIsValidGPGURL(t *testing.T) {
	tests := []struct {
		name  string
		url   string
		valid bool
	}{
		{
			name:  "valid-gpg-url",
			url:   "https://packages.example.com/keys/repo.gpg",
			valid: true,
		},
		{
			name:  "valid-asc-url",
			url:   "https://packages.example.com/keys/repo.asc",
			valid: true,
		},
		{
			name:  "valid-key-url",
			url:   "https://packages.example.com/keys/repo.key",
			valid: true,
		},
		{
			name:  "valid-gpg-path",
			url:   "https://packages.example.com/gpg",
			valid: true,
		},
		{
			name:  "bash-brace-expansion",
			url:   "https://dl.brave.com/install.sh{,.asc",
			valid: false,
		},
		{
			name:  "bash-brace-expansion-closing",
			url:   "https://example.com/key.gpg}",
			valid: false,
		},
		{
			name:  "multi-line-config",
			url:   "https://packages.microsoft.com/yumrepos/vscode\nenabled=1\nautorefresh=1",
			valid: false,
		},
		{
			name:  "config-with-equals",
			url:   "https://example.com/repo?key=value.gpg",
			valid: false,
		},
		{
			name:  "config-with-brackets",
			url:   "https://example.com/repo[arch=amd64].gpg",
			valid: false,
		},
		{
			name:  "install-script-signature",
			url:   "https://example.com/install.sh.asc",
			valid: false,
		},
		{
			name:  "install-script-in-path",
			url:   "https://example.com/install.sh-key.gpg",
			valid: false,
		},
		{
			name:  "carriage-return",
			url:   "https://example.com/key.gpg\r\nmalicious",
			valid: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isValidGPGURL(tc.url)
			if got != tc.valid {
				t.Errorf("isValidGPGURL(%q) = %v, want %v", tc.url, got, tc.valid)
			}
		})
	}
}

func readFixture(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../testdata", rel))
	if err != nil {
		t.Fatalf("read fixture %s: %v", rel, err)
	}
	return data
}

func resolveAndPairGroups(t *testing.T, page string, groups []Evidence, sys SystemInfo, lists map[string][]byte) []Candidate {
	t.Helper()
	var out []Candidate
	for _, g := range groups {
		merged := g
		for _, link := range g.Lists {
			body, ok := lists[link]
			if !ok {
				continue
			}
			for _, child := range extract(body, sys) {
				merged = mergeEvidence(merged, child)
			}
		}
		cands, err := pair(page, merged)
		if err != nil {
			continue
		}
		out = append(out, cands...)
	}
	return out
}

func TestVendorInstructions(t *testing.T) {
	ubuntuNobleArm64 := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "arm64"}
	ubuntuJammyAmd64 := SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"}

	t.Run("docker", func(t *testing.T) {
		page := "https://docs.docker.com/engine/install/ubuntu/"
		groups := extract(readFixture(t, "webpages/docker-official.html"), ubuntuNobleArm64)
		cands := resolveAndPairGroups(t, page, groups, ubuntuNobleArm64, nil)
		if len(cands) != 1 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		docker := cands[0].Source
		if docker.URI != "https://download.docker.com/linux/ubuntu" || docker.Suite != "noble" || !slices.Equal(docker.Components, []string{"stable"}) {
			t.Fatal(docker)
		}
		if cands[0].KeyURL != "https://download.docker.com/linux/ubuntu/gpg" {
			t.Fatalf("unexpected docker key: %+v", cands[0])
		}
	})

	t.Run("kubernetes", func(t *testing.T) {
		page := "https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/"
		groups := extract(readFixture(t, "webpages/kubernetes-official.html"), ubuntuNobleArm64)
		cands := resolveAndPairGroups(t, page, groups, ubuntuNobleArm64, nil)
		if len(cands) != 1 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		kube := cands[0].Source
		if kube.Suite != "/" || !strings.HasSuffix(kube.URI, "/deb/") {
			t.Fatal(kube)
		}
		if cands[0].KeyURL != "https://pkgs.k8s.io/core:/stable:/v1.35/deb/Release.key" {
			t.Fatalf("expected deb Release.key, got %q", cands[0].KeyURL)
		}
		for _, g := range groups {
			for _, k := range g.Keys {
				if strings.Contains(k, "/rpm/") || strings.Contains(k, "repomd") {
					t.Fatalf("unexpected rpm key %q", k)
				}
			}
		}
	})

	t.Run("brave", func(t *testing.T) {
		page := "https://brave.com/linux/"
		groups := extract(readFixture(t, "webpages/brave-official.html"), ubuntuNobleArm64)
		lists := map[string][]byte{
			"https://brave-browser-apt-release.s3.brave.com/brave-browser.sources": readFixture(t, "lists/brave-release.sources"),
			"https://brave-browser-apt-beta.s3.brave.com/brave-browser.sources":    readFixture(t, "lists/brave-beta.sources"),
			"https://brave-browser-apt-nightly.s3.brave.com/brave-browser.sources": readFixture(t, "lists/brave-nightly.sources"),
		}
		brave := resolveAndPairGroups(t, page, groups, ubuntuNobleArm64, lists)
		if len(brave) != 3 {
			t.Fatal(brave)
		}
		for _, c := range brave {
			if !strings.HasPrefix(c.KeyURL, c.Source.URI) {
				t.Fatal("cross-channel key", c)
			}
		}
		wantOrder := []string{
			"https://brave-browser-apt-release.s3.brave.com",
			"https://brave-browser-apt-beta.s3.brave.com",
			"https://brave-browser-apt-nightly.s3.brave.com",
		}
		var gotOrder []string
		for _, c := range brave {
			gotOrder = append(gotOrder, c.Source.URI)
		}
		if !slices.Equal(gotOrder, wantOrder) {
			t.Fatalf("brave order = %v, want %v", gotOrder, wantOrder)
		}
	})

	t.Run("tailscale", func(t *testing.T) {
		page := "https://tailscale.com/download/linux"
		groups := extract(readFixture(t, "webpages/tailscale-official.html"), ubuntuJammyAmd64)
		var keys, links []string
		for _, g := range groups {
			keys = append(keys, g.Keys...)
			links = append(links, g.Lists...)
		}
		wantKeys := []string{"https://pkgs.tailscale.com/stable/ubuntu/jammy.noarmor.gpg"}
		wantLinks := []string{"https://pkgs.tailscale.com/stable/ubuntu/jammy.tailscale-keyring.list"}
		if !slices.Equal(keys, wantKeys) {
			t.Fatalf("tailscale keys = %v, want %v (must exclude script JSON focal)", keys, wantKeys)
		}
		if !slices.Equal(links, wantLinks) {
			t.Fatalf("tailscale links = %v, want %v (must exclude script JSON focal)", links, wantLinks)
		}
		lists := map[string][]byte{
			wantLinks[0]: readFixture(t, "lists/jammy.list"),
		}
		cands := resolveAndPairGroups(t, page, groups, ubuntuJammyAmd64, lists)
		if len(cands) != 1 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		c := cands[0]
		if c.KeyURL != wantKeys[0] || c.Source.URI != "https://pkgs.tailscale.com/stable/ubuntu" || c.Source.Suite != "jammy" || !slices.Equal(c.Source.Components, []string{"main"}) {
			t.Fatalf("unexpected tailscale candidate: %+v", c)
		}
	})

	t.Run("github-cli", func(t *testing.T) {
		// The saved GitHub HTML stores the rendered markdown exclusively inside <script> JSON.
		groups := extract(readFixture(t, "webpages/github-cli-official.html"), ubuntuNobleArm64)
		if len(groups) != 0 {
			t.Fatalf("expected no evidence from script JSON payload, got %+v", groups)
		}
	})

	t.Run("zoom", func(t *testing.T) {
		page := "https://mirror.mwt.me/zoom/"
		groups := extract(readFixture(t, "webpages/zoom-unofficial.html"), ubuntuJammyAmd64)
		cands := resolveAndPairGroups(t, page, groups, ubuntuJammyAmd64, nil)
		if len(cands) != 2 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		const wantKey = "https://mirror.mwt.me/zoom/gpgkey"
		if cands[0].KeyURL != wantKey || cands[0].Source.URI != "https://mirror.mwt.me/zoom/deb" || cands[0].Source.Suite != "any" || !slices.Equal(cands[0].Source.Components, []string{"main"}) {
			t.Fatalf("unexpected zoom candidate[0]: %+v", cands[0])
		}
		if cands[1].KeyURL != wantKey || cands[1].Source.URI != "https://mirror.mwt.me/rstudio/deb/jammy" || cands[1].Source.Suite != "jammy" || !slices.Equal(cands[1].Source.Components, []string{"main"}) {
			t.Fatalf("unexpected zoom candidate[1]: %+v", cands[1])
		}
	})

	t.Run("jetbrains", func(t *testing.T) {
		page := "https://github.com/JonasGroeger/jetbrains-ppa"
		groups := extract(readFixture(t, "webpages/jetbrains-unofficial.html"), ubuntuNobleArm64)
		cands := resolveAndPairGroups(t, page, groups, ubuntuNobleArm64, nil)
		if len(cands) == 0 {
			t.Fatalf("expected jetbrains candidates, got none from groups %+v", groups)
		}
		const wantKey = "https://s3.eu-central-1.amazonaws.com/jetbrains-ppa/0xA6E8698A.pub.asc"
		const wantURI = "http://jetbrains-ppa.s3-website.eu-central-1.amazonaws.com"
		for _, c := range cands {
			if c.KeyURL != wantKey || c.Source.URI != wantURI || c.Source.Suite != "any" || !slices.Equal(c.Source.Components, []string{"main"}) {
				t.Fatalf("unexpected jetbrains candidate: %+v", c)
			}
		}

		// Explicit cross-host unique group without download path metadata.
		manual := Evidence{
			Keys: []string{wantKey},
			Sources: []Source{{
				URI:        wantURI,
				Suite:      "any",
				Components: []string{"main"},
			}},
		}
		paired, err := pair(page, manual)
		if err != nil {
			t.Fatalf("pair cross-host failed: %v", err)
		}
		if len(paired) != 1 || paired[0].KeyURL != wantKey || paired[0].Source.URI != wantURI {
			t.Fatalf("unexpected cross-host pair: %+v", paired)
		}
	})

	t.Run("sublime-echo-newlines", func(t *testing.T) {
		page := "https://www.sublimetext.com/docs/linux_repositories.html"
		groups := extract(readFixture(t, "webpages/sublime-official.html"), ubuntuNobleArm64)
		cands := resolveAndPairGroups(t, page, groups, ubuntuNobleArm64, nil)
		if len(cands) != 2 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		if cands[0].Source.Suite != "apt/stable/" || cands[1].Source.Suite != "apt/dev/" {
			t.Fatalf("unexpected sublime suites: %+v", cands)
		}
		for _, c := range cands {
			if c.KeyURL != "https://download.sublimetext.com/sublimehq-pub.gpg" {
				t.Fatalf("unexpected sublime key: %+v", c)
			}
		}
	})
}

func TestExtractTemplatesAndSafety(t *testing.T) {
	sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "arm64"}

	t.Run("known-templates", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/$OS/$VERSION/$TRACK/key.gpg -o /etc/apt/keyrings/example.gpg`,
			`echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/example.gpg] https://example.com/${OS}/${TRACK} ` + "`lsb_release -cs`" + ` main" | sudo tee /etc/apt/sources.list.d/example.list`,
			`echo "deb [arch=` + "`dpkg --print-architecture`" + `] https://example2.com/$OS/${VERSION} $(lsb_release -cs) ${TRACK}"`,
			`sudo tee /etc/apt/sources.list.d/docker.sources <<EOF`,
			`Types: deb`,
			`URIs: https://download.example.com/linux/$OS`,
			`Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")`,
			`Components: $TRACK`,
			`Signed-By: /etc/apt/keyrings/example.gpg`,
			`EOF`,
		}, "\n")

		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		g := groups[0]
		if !slices.Equal(g.Keys, []string{"https://example.com/ubuntu/noble/stable/key.gpg"}) {
			t.Fatalf("keys = %v", g.Keys)
		}
		wantSources := []Source{
			{URI: "https://example.com/ubuntu/stable", Suite: "noble", Components: []string{"main"}, Architectures: []string{"arm64"}},
			{URI: "https://example2.com/ubuntu/noble", Suite: "noble", Components: []string{"stable"}, Architectures: []string{"arm64"}},
			{URI: "https://download.example.com/linux/ubuntu", Suite: "noble", Components: []string{"stable"}},
		}
		if len(g.Sources) != len(wantSources) {
			t.Fatalf("got %d sources: %+v", len(g.Sources), g.Sources)
		}
		for i, want := range wantSources {
			got := g.Sources[i]
			if got.URI != want.URI || got.Suite != want.Suite || !slices.Equal(got.Components, want.Components) || !slices.Equal(got.Architectures, want.Architectures) {
				t.Fatalf("source[%d] = %+v, want %+v", i, got, want)
			}
		}
	})

	t.Run("continuations-and-echo-newlines", func(t *testing.T) {
		snippet := "curl -fsSL https://example.com/key.gpg \\\n  -o /etc/apt/keyrings/ex.gpg\n" +
			"echo -e 'Types: deb\\nURIs: https://example.com/apt\\nSuites: noble\\nComponents: main\\nSigned-By: /etc/apt/keyrings/ex.gpg' | sudo tee /etc/apt/sources.list.d/ex.sources\n"
		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		cands, err := pair("https://example.com", groups[0])
		if err != nil {
			t.Fatalf("pair failed: %v", err)
		}
		if len(cands) != 1 || cands[0].KeyURL != "https://example.com/key.gpg" || cands[0].Source.URI != "https://example.com/apt" || cands[0].Source.Suite != "noble" {
			t.Fatalf("unexpected candidates: %+v", cands)
		}
	})

	t.Run("unknown-variable-and-command-substitution", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "should-not-exist")
		script := strings.Join([]string{
			"#!/bin/sh",
			`curl -fsSL https://evil.example/$UNKNOWN_VAR/key.gpg -o /etc/apt/keyrings/evil.gpg`,
			`echo "deb https://evil.example/${UNKNOWN_VAR} $(touch ` + marker + `) main" | sudo tee /etc/apt/sources.list.d/evil.list`,
			`echo "deb https://evil.example/` + "`touch " + marker + "`" + ` noble main" | sudo tee /etc/apt/sources.list.d/evil2.list`,
			`echo "deb https://evil.example/repo $TRACKING main"`,
		}, "\n")

		groups := extract([]byte(script), sys)
		cands := resolveAndPairGroups(t, "https://evil.example/install.sh", groups, sys, nil)
		if len(cands) != 0 {
			t.Fatalf("expected no candidates from unsafe script, got %+v", cands)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("command substitution had side effect: marker stat err = %v", err)
		}
		for _, g := range groups {
			if len(g.Keys) != 0 || len(g.Sources) != 0 || len(g.Lists) != 0 {
				t.Fatalf("expected unsafe evidence to be rejected, got %+v", g)
			}
		}
	})

	t.Run("linked-list-scoped-to-parent-group", func(t *testing.T) {
		html := `<html><body>
			<section id="a">
				<pre>curl -fsSLo /usr/share/keyrings/a.gpg https://a.example/a.gpg
curl -fsSLo /etc/apt/sources.list.d/a.list https://a.example/a.list</pre>
			</section>
			<section id="b">
				<pre>curl -fsSLo /usr/share/keyrings/b.gpg https://b.example/b.gpg
curl -fsSLo /etc/apt/sources.list.d/b.list https://b.example/b.list</pre>
			</section>
		</body></html>`
		groups := extract([]byte(html), sys)
		if len(groups) != 2 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		lists := map[string][]byte{
			"https://a.example/a.list": []byte("deb https://a.example/apt noble main\n"),
			"https://b.example/b.list": []byte("deb https://b.example/apt noble main\n"),
		}
		cands := resolveAndPairGroups(t, "https://example.com", groups, sys, lists)
		if len(cands) != 2 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		if cands[0].KeyURL != "https://a.example/a.gpg" || cands[0].Source.URI != "https://a.example/apt" {
			t.Fatalf("candidate[0] cross-paired: %+v", cands[0])
		}
		if cands[1].KeyURL != "https://b.example/b.gpg" || cands[1].Source.URI != "https://b.example/apt" {
			t.Fatalf("candidate[1] cross-paired: %+v", cands[1])
		}
	})
}

func TestPairRules(t *testing.T) {
	page := "https://example.com/install"

	t.Run("explicit-local-key-filename", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://cdn.example/keys/one.gpg -o /etc/apt/keyrings/one.gpg`,
			`curl -fsSL https://cdn.example/keys/two.gpg -o /etc/apt/keyrings/two.gpg`,
			`echo "deb [signed-by=/etc/apt/keyrings/two.gpg] https://cdn.example/repo-alpha noble main"`,
			`echo "deb [signed-by=/etc/apt/keyrings/one.gpg] https://cdn.example/repo-beta noble main"`,
		}, "\n")
		groups := extract([]byte(snippet), SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"})
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		cands, err := pair(page, groups[0])
		if err != nil {
			t.Fatalf("pair failed: %v", err)
		}
		if len(cands) != 2 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		if cands[0].Source.URI != "https://cdn.example/repo-alpha" || cands[0].KeyURL != "https://cdn.example/keys/two.gpg" {
			t.Fatalf("candidate[0] = %+v", cands[0])
		}
		if cands[1].Source.URI != "https://cdn.example/repo-beta" || cands[1].KeyURL != "https://cdn.example/keys/one.gpg" {
			t.Fatalf("candidate[1] = %+v", cands[1])
		}
	})

	t.Run("skip-mismatched-local-key-filename", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/a.gpg -o /etc/apt/keyrings/a.gpg`,
			`echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://example.com/apt noble main"`,
		}, "\n")
		groups := extract([]byte(snippet), SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"})
		cands, err := pair(page, groups[0])
		if err == nil || len(cands) != 0 {
			t.Fatalf("expected mismatch error and no candidates, got %+v, err=%v", cands, err)
		}
	})

	t.Run("unique-host-path-prefix", func(t *testing.T) {
		group := Evidence{
			Keys: []string{
				"https://dl.example.com/release/key.gpg",
				"https://dl.example.com/nightly/key.gpg",
			},
			Sources: []Source{
				{URI: "https://dl.example.com/release/deb", Suite: "stable", Components: []string{"main"}},
				{URI: "https://dl.example.com/nightly/deb", Suite: "stable", Components: []string{"main"}},
			},
		}
		cands, err := pair(page, group)
		if err != nil {
			t.Fatalf("pair failed: %v", err)
		}
		if len(cands) != 2 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		if cands[0].KeyURL != group.Keys[0] || cands[1].KeyURL != group.Keys[1] {
			t.Fatalf("wrong path matches: %+v", cands)
		}
	})

	t.Run("unique-host-suite-match", func(t *testing.T) {
		group := Evidence{
			Keys: []string{
				"https://pkgs.example.com/ubuntu/jammy.gpg",
				"https://pkgs.example.com/ubuntu/noble.gpg",
			},
			Sources: []Source{
				{URI: "https://pkgs.example.com/ubuntu", Suite: "noble", Components: []string{"main"}},
				{URI: "https://pkgs.example.com/ubuntu", Suite: "jammy", Components: []string{"main"}},
			},
		}
		cands, err := pair(page, group)
		if err != nil {
			t.Fatalf("pair failed: %v", err)
		}
		if len(cands) != 2 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		if cands[0].KeyURL != group.Keys[1] || cands[1].KeyURL != group.Keys[0] {
			t.Fatalf("wrong suite matches in encounter order: %+v", cands)
		}
	})

	t.Run("skip-ambiguous-retain-valid-group", func(t *testing.T) {
		ambig := Evidence{
			Keys: []string{
				"https://ambig.example/key1.gpg",
				"https://ambig.example/key2.gpg",
			},
			Sources: []Source{
				{URI: "https://ambig.example/apt", Suite: "stable", Components: []string{"main"}},
			},
		}
		valid := Evidence{
			Keys: []string{"https://good.example/key.gpg"},
			Sources: []Source{
				{URI: "https://good.example/apt", Suite: "stable", Components: []string{"main"}},
			},
		}
		cands := resolveAndPairGroups(t, page, []Evidence{ambig, valid}, SystemInfo{}, nil)
		if len(cands) != 1 || cands[0].KeyURL != "https://good.example/key.gpg" {
			t.Fatalf("expected only valid group candidate, got %+v", cands)
		}
	})

	t.Run("skip-ambiguous-cross-host-multi-source", func(t *testing.T) {
		group := Evidence{
			Keys: []string{"https://keys.example/key.gpg"},
			Sources: []Source{
				{URI: "https://a.example/apt", Suite: "stable", Components: []string{"main"}},
				{URI: "https://b.example/apt", Suite: "stable", Components: []string{"main"}},
			},
		}
		cands, err := pair(page, group)
		if err == nil || len(cands) != 0 {
			t.Fatalf("expected ambiguous cross-host error, got %+v, err=%v", cands, err)
		}
	})

	t.Run("mixed-keypaths-excludes-contradicting-key", func(t *testing.T) {
		src := Source{URI: "https://example.com/apt", Suite: "noble", Components: []string{"main"}}
		sameHostGroup := Evidence{
			Keys: []string{
				"https://example.com/a.gpg",
				"https://example.com/b.gpg",
			},
			Sources: []Source{src},
			keyPaths: map[string][]string{
				"https://example.com/a.gpg": {"/etc/apt/keyrings/a.gpg"},
			},
			sourceKeys: map[string]string{
				sourceIdentity(src): "/etc/apt/keyrings/b.gpg",
			},
		}
		cands, err := pair(page, sameHostGroup)
		if err != nil {
			t.Fatalf("pair failed: %v", err)
		}
		if len(cands) != 1 || cands[0].KeyURL != "https://example.com/b.gpg" {
			t.Fatalf("expected unpathed same-host key b.gpg, got %+v", cands)
		}

		// Contradicting same-host key must not match, and unrelated unpathed cross-host key must not be forced.
		crossHostGroup := Evidence{
			Keys: []string{
				"https://example.com/a.gpg",
				"https://other.example/unrelated.gpg",
			},
			Sources: []Source{src},
			keyPaths: map[string][]string{
				"https://example.com/a.gpg": {"/etc/apt/keyrings/a.gpg"},
			},
			sourceKeys: map[string]string{
				sourceIdentity(src): "/etc/apt/keyrings/b.gpg",
			},
		}
		cands, err = pair(page, crossHostGroup)
		if err == nil || len(cands) != 0 {
			t.Fatalf("expected contradiction rejection, got %+v, err=%v", cands, err)
		}
	})
}

func TestExtractDeb822LeadingFieldsAndFDRedirects(t *testing.T) {
	sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}

	t.Run("standalone-deb822-leading-enabled-or-uris", func(t *testing.T) {
		doc := strings.Join([]string{
			"Enabled: yes",
			"Types: deb",
			"URIs: https://enabled.example/apt",
			"Suites: noble",
			"Components: main",
			"",
			"URIs: https://uris-first.example/apt",
			"Types: deb",
			"Suites: noble",
			"Components: main",
			"Signed-By: /etc/apt/keyrings/uris-first.gpg",
			"",
			"X-Repolib-Name: Example",
			"Types: deb",
			"URIs: https://repolib.example/apt",
			"Suites: noble",
			"Components: main",
			"curl -fsSL https://repolib.example/key.gpg -o /etc/apt/keyrings/repolib.gpg",
		}, "\n")

		groups := extract([]byte(doc), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		g := groups[0]
		wantURIs := []string{
			"https://enabled.example/apt",
			"https://uris-first.example/apt",
			"https://repolib.example/apt",
		}
		if len(g.Sources) != len(wantURIs) {
			t.Fatalf("got %d sources: %+v", len(g.Sources), g.Sources)
		}
		for i, want := range wantURIs {
			if g.Sources[i].URI != want || g.Sources[i].Suite != "noble" || !slices.Equal(g.Sources[i].Components, []string{"main"}) {
				t.Fatalf("source[%d] = %+v, want URI %s", i, g.Sources[i], want)
			}
		}
		if !slices.Equal(g.Keys, []string{"https://repolib.example/key.gpg"}) {
			t.Fatalf("expected following curl key to be parsed, got keys=%v", g.Keys)
		}
	})

	t.Run("fd-redirections-preserve-keypath-and-deb-components", func(t *testing.T) {
		cases := []struct {
			name    string
			snippet string
		}{
			{
				name: "curl-and-echo-with-2-to-1",
				snippet: strings.Join([]string{
					`curl -fsSL https://example.com/key.gpg >/etc/apt/keyrings/ex.gpg 2>&1`,
					`echo "deb [signed-by=/etc/apt/keyrings/ex.gpg] https://example.com/apt noble main" 2>&1`,
				}, "\n"),
			},
			{
				name: "curl-and-echo-with-2-to-dev-null",
				snippet: strings.Join([]string{
					`curl -fsSL https://example.com/key.gpg >/etc/apt/keyrings/ex.gpg 2>/dev/null`,
					`echo "deb [signed-by=/etc/apt/keyrings/ex.gpg] https://example.com/apt noble main" 2>/dev/null`,
				}, "\n"),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				groups := extract([]byte(tc.snippet), sys)
				if len(groups) != 1 {
					t.Fatalf("got %d groups: %+v", len(groups), groups)
				}
				g := groups[0]
				if got := g.keyPaths["https://example.com/key.gpg"]; !slices.Equal(got, []string{"/etc/apt/keyrings/ex.gpg"}) {
					t.Fatalf("keyPaths = %v, want [/etc/apt/keyrings/ex.gpg]", got)
				}
				cands, err := pair("https://example.com", g)
				if err != nil {
					t.Fatalf("pair failed: %v", err)
				}
				if len(cands) != 1 {
					t.Fatalf("got %d candidates: %+v", len(cands), cands)
				}
				if cands[0].KeyURL != "https://example.com/key.gpg" {
					t.Fatalf("unexpected key: %+v", cands[0])
				}
				if !slices.Equal(cands[0].Source.Components, []string{"main"}) {
					t.Fatalf("components = %v, want [main]", cands[0].Source.Components)
				}
			})
		}
	})
}

func TestParserDeferredFixes(t *testing.T) {
	sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}

	t.Run("chained-command-before-heredoc-and-quoted-heredoc", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/key.gpg -o /etc/apt/keyrings/ex.gpg && sudo tee /etc/apt/sources.list.d/ex.sources <<EOF`,
			`Types: deb`,
			`URIs: https://example.com/linux/$OS`,
			`Suites: noble`,
			`Components: main`,
			`Signed-By: /etc/apt/keyrings/ex.gpg`,
			`EOF`,
			`sudo tee /etc/apt/sources.list.d/quoted.sources <<'EOF'`,
			`Types: deb`,
			`URIs: https://quoted.example/linux/$OS`,
			`Suites: noble`,
			`Components: main`,
			`EOF`,
			`sudo tee /etc/apt/sources.list.d/quoted-dash.sources <<-'END'`,
			`Types: deb`,
			`URIs: https://quoted-dash.example/linux/$OS`,
			`Suites: noble`,
			`Components: main`,
			`END`,
			`sudo tee /etc/apt/sources.list.d/dquoted.sources <<"EOF"`,
			`Types: deb`,
			`URIs: https://dquoted.example/linux/$OS`,
			`Suites: noble`,
			`Components: main`,
			`EOF`,
			`sudo tee /etc/apt/sources.list.d/dquoted-dash.sources <<-"END"`,
			`Types: deb`,
			`URIs: https://dquoted-dash.example/linux/$OS`,
			`Suites: noble`,
			`Components: main`,
			`END`,
		}, "\n")

		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		g := groups[0]
		if !slices.Equal(g.Keys, []string{"https://example.com/key.gpg"}) {
			t.Fatalf("keys = %v, want [https://example.com/key.gpg]", g.Keys)
		}
		if len(g.Sources) != 1 || g.Sources[0].URI != "https://example.com/linux/ubuntu" {
			t.Fatalf("expected only expanded unquoted heredoc source, got %+v", g.Sources)
		}
		cands, err := pair("https://example.com", g)
		if err != nil || len(cands) != 1 {
			t.Fatalf("pair failed: cands=%+v err=%v", cands, err)
		}
	})

	t.Run("curl-wget-flags-and-gpg-pipeline-and-split-pre-propagation", func(t *testing.T) {
		html := `<html><body>
			<section>
				<pre>curl -fsSL -Hfoo -o/tmp/k1.gpg https://h1.example/key.gpg
curl -fsSL https://h2.example/key.gpg -- -o
curl -fsSL -o /tmp/raw.asc https://g1.example/raw.asc</pre>
				<pre>mv /tmp/k1.gpg /etc/apt/keyrings/k1.gpg
cat /tmp/raw.asc | gpg --dearmor --output=/etc/apt/keyrings/g1.gpg
echo "deb [signed-by=/etc/apt/keyrings/k1.gpg] https://h1.example/apt noble main"
echo "deb [signed-by=/etc/apt/keyrings/g1.gpg] https://g1.example/apt noble main"</pre>
			</section>
			<section>
				<pre>wget -q -P /etc/apt/keyrings https://w1.example/w1.gpg
echo "deb [signed-by=/etc/apt/keyrings/w1.gpg] https://w1.example/apt noble main"</pre>
			</section>
		</body></html>`

		groups := extract([]byte(html), sys)
		cands := resolveAndPairGroups(t, "https://example.com", groups, sys, nil)
		if len(cands) != 3 {
			t.Fatalf("got %d candidates from groups=%+v: %+v", len(cands), groups, cands)
		}
		want := map[string]string{
			"https://h1.example/apt": "https://h1.example/key.gpg",
			"https://w1.example/apt": "https://w1.example/w1.gpg",
			"https://g1.example/apt": "https://g1.example/raw.asc",
		}
		for _, c := range cands {
			if want[c.Source.URI] != c.KeyURL {
				t.Errorf("source %s paired with %s, want %s", c.Source.URI, c.KeyURL, want[c.Source.URI])
			}
		}

		// Verify -- stops curl flag parsing and -Hfoo does not treat 'o' in "foo" as -o.
		u, out := parseDownloadCommand("curl", []string{"curl", "-Hfoo", "https://example.com/k.gpg", "--", "-o/should/ignore"})
		if u != "https://example.com/k.gpg" || out != "" {
			t.Fatalf("curl parse got u=%q out=%q, want url and empty out", u, out)
		}
		// Verify cat | gpg --dearmor -o /path propagation.
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/k.asc -o /tmp/k.asc`,
			`cat /tmp/k.asc | gpg --dearmor -o /etc/apt/keyrings/k.gpg`,
			`echo "deb [signed-by=/etc/apt/keyrings/k.gpg] https://example.com/apt noble main"`,
		}, "\n")
		gs := extract([]byte(snippet), sys)
		if len(gs) != 1 || !slices.Equal(gs[0].keyPaths["https://example.com/k.asc"], []string{"/tmp/k.asc", "/etc/apt/keyrings/k.gpg"}) {
			t.Fatalf("unexpected gpg pipeline keyPaths: %+v", gs)
		}
	})

	t.Run("conflicting-signed-by-marks-source-ambiguous", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/a.gpg -o /etc/apt/keyrings/a.gpg`,
			`curl -fsSL https://example.com/b.gpg -o /etc/apt/keyrings/b.gpg`,
			`echo "deb [signed-by=/etc/apt/keyrings/a.gpg] https://example.com/apt noble main"`,
			`echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://example.com/apt noble main"`,
		}, "\n")
		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		cands, err := pair("https://example.com", groups[0])
		if err == nil || len(cands) != 0 {
			t.Fatalf("expected ambiguous rejection for conflicting signed-by, got cands=%+v err=%v", cands, err)
		}
	})

	t.Run("rpm-key-url-tightened", func(t *testing.T) {
		if isRPMKeyURL("https://example.com/foo-rpm-tools/key.gpg") {
			t.Fatal("foo-rpm-tools APT key URL must not be treated as RPM")
		}
		for _, rpmURL := range []string{
			"https://pkgs.k8s.io/core:/stable:/v1.35/rpm/repodata/repomd.xml.key",
			"https://example.com/rpms/key.gpg",
			"https://example.com/keys/RPM-GPG-KEY-demo",
			"https://example.com/pkg.rpm",
			"https://download.sublimetext.com/sublimehq-rpm-pub.gpg",
		} {
			if !isRPMKeyURL(rpmURL) {
				t.Errorf("expected %q to be classified as RPM", rpmURL)
			}
		}
	})

	t.Run("key-suffix-checked-on-url-path", func(t *testing.T) {
		snippet := `echo_key https://example.com/key.gpg?download`
		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 || !slices.Equal(groups[0].Keys, []string{"https://example.com/key.gpg?download"}) {
			t.Fatalf("expected bare key URL with query string to match u.Path, got %+v", groups)
		}
	})

	t.Run("deb822-fingerprint-signed-by-not-treated-as-path", func(t *testing.T) {
		fp40 := strings.Repeat("A", 40)
		fp64 := strings.Repeat("B", 64)
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/key.gpg -o /etc/apt/keyrings/ex.gpg`,
			`Types: deb`,
			`URIs: https://example.com/apt`,
			`Suites: noble`,
			`Components: main`,
			`Signed-By: ` + fp40,
			``,
			`Types: deb`,
			`URIs: https://example.com/apt2`,
			`Suites: noble`,
			`Components: main`,
			`Signed-By: ` + fp64,
		}, "\n")
		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		if len(groups[0].sourceKeys) != 0 {
			t.Fatalf("expected fingerprints excluded from sourceKeys, got %+v", groups[0].sourceKeys)
		}
		cands, err := pair("https://example.com", groups[0])
		if err != nil || len(cands) != 2 {
			t.Fatalf("expected both sources to pair with key, got cands=%+v err=%v", cands, err)
		}
	})

	t.Run("add-apt-repository-inline-deb", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/key.gpg -o /etc/apt/keyrings/ex.gpg`,
			`sudo add-apt-repository -y "deb [signed-by=/etc/apt/keyrings/ex.gpg] https://example.com/apt noble main"`,
		}, "\n")
		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		cands, err := pair("https://example.com", groups[0])
		if err != nil || len(cands) != 1 {
			t.Fatalf("pair failed: cands=%+v err=%v", cands, err)
		}
		if cands[0].Source.URI != "https://example.com/apt" || cands[0].Source.Suite != "noble" {
			t.Fatalf("unexpected candidate: %+v", cands[0])
		}
	})

	t.Run("reused-tmp-key-does-not-contaminate-across-pre-blocks", func(t *testing.T) {
		html := `<html><body><section>
			<pre>curl -fsSL https://a.example/a.gpg -o /tmp/key.gpg
mv /tmp/key.gpg /etc/apt/keyrings/a.gpg
echo "deb [signed-by=/etc/apt/keyrings/a.gpg] https://a.example/apt noble main"</pre>
			<pre>curl -fsSL https://b.example/b.gpg -o /tmp/key.gpg
mv /tmp/key.gpg /etc/apt/keyrings/b.gpg
echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://b.example/apt noble main"</pre>
		</section></body></html>`
		groups := extract([]byte(html), sys)
		cands := resolveAndPairGroups(t, "https://example.com", groups, sys, nil)
		if len(cands) != 2 {
			t.Fatalf("got %d candidates from groups=%+v: %+v", len(cands), groups, cands)
		}
		if cands[0].Source.URI != "https://a.example/apt" || cands[0].KeyURL != "https://a.example/a.gpg" {
			t.Fatalf("candidate[0] = %+v", cands[0])
		}
		if cands[1].Source.URI != "https://b.example/apt" || cands[1].KeyURL != "https://b.example/b.gpg" {
			t.Fatalf("candidate[1] = %+v", cands[1])
		}
	})

	t.Run("deb822-starting-with-forbidden-field-rejected", func(t *testing.T) {
		for _, snippet := range []string{
			"Valid-Until-Min: 0\nTypes: deb\nURIs: https://evil.example/apt\nSuites: noble\nComponents: main\n",
			"Trusted: yes\nTypes: deb\nURIs: https://evil.example/apt\nSuites: noble\nComponents: main\n",
		} {
			groups := extract([]byte(snippet), sys)
			if len(groups) != 0 {
				t.Fatalf("expected forbidden-leading deb822 stanza rejected, got %+v", groups)
			}
		}
	})

	t.Run("pipeline-output-skips-stdout-and-handles-tee-dash-dash", func(t *testing.T) {
		if got := extractPipelineOutputPath([]string{`gpg --dearmor -o - > /etc/apt/keyrings/k.gpg`}); got != "/etc/apt/keyrings/k.gpg" {
			t.Fatalf("gpg -o - fallback got %q, want /etc/apt/keyrings/k.gpg", got)
		}
		if got := extractPipelineOutputPath([]string{`gpg --dearmor -o /dev/null > /etc/apt/keyrings/k.gpg`}); got != "/etc/apt/keyrings/k.gpg" {
			t.Fatalf("gpg -o /dev/null fallback got %q, want /etc/apt/keyrings/k.gpg", got)
		}
		if got := extractPipelineOutputPath([]string{`tee -a -- -out.gpg`}); got != "-out.gpg" {
			t.Fatalf("tee -- got %q, want -out.gpg", got)
		}
	})

	t.Run("conflicting-signed-by-normalized-source-identity", func(t *testing.T) {
		snippet := strings.Join([]string{
			`curl -fsSL https://example.com/a.gpg -o /etc/apt/keyrings/a.gpg`,
			`curl -fsSL https://example.com/b.gpg -o /etc/apt/keyrings/b.gpg`,
			`echo "deb [signed-by=/etc/apt/keyrings/a.gpg] https://example.com/apt noble main"`,
			`echo "deb [signed-by=/etc/apt/keyrings/b.gpg] https://example.com/apt/ Noble main"`,
		}, "\n")
		groups := extract([]byte(snippet), sys)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		cands, err := pair("https://example.com", groups[0])
		if err == nil || len(cands) != 0 {
			t.Fatalf("expected ambiguous rejection for normalized conflicting signed-by, got cands=%+v err=%v", cands, err)
		}
	})
}

func TestExtractScriptedVarsAndNonAPTExclusion(t *testing.T) {
	ubuntuResolute := SystemInfo{OSName: "ubuntu", Codename: "resolute", Architecture: "amd64"}

	t.Run("tailscale-install-script-excerpt", func(t *testing.T) {
		script := strings.Join([]string{
			`#!/bin/sh`,
			`case "$APT_KEY_TYPE" in`,
			`  legacy)`,
			`    $CURL "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION.asc" | $SUDO apt-key add -`,
			`    $CURL "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION.list" | $SUDO tee /etc/apt/sources.list.d/tailscale.list`,
			`    ;;`,
			`  keyring)`,
			`    $CURL "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION.noarmor.gpg" | ${SUDO} tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null`,
			`    ${CURL} "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION.tailscale-keyring.list" | $SUDO tee /etc/apt/sources.list.d/tailscale.list`,
			`    ;;`,
			`esac`,
			`$SUDO rpm --import "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION/repo.gpg"`,
			`$SUDO dnf config-manager --add-repo "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION/tailscale.repo"`,
			`curl -fsSL "https://pkgs.tailscale.com/$TRACK/$OS/$VERSION/repo2.gpg" | $SUDO rpm --import -`,
		}, "\n")

		groups := extract([]byte(script), ubuntuResolute)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		g := groups[0]
		wantKeys := []string{
			"https://pkgs.tailscale.com/stable/ubuntu/resolute.asc",
			"https://pkgs.tailscale.com/stable/ubuntu/resolute.noarmor.gpg",
		}
		if !slices.Equal(g.Keys, wantKeys) {
			t.Fatalf("keys = %v, want %v", g.Keys, wantKeys)
		}
		wantLists := []string{
			"https://pkgs.tailscale.com/stable/ubuntu/resolute.list",
			"https://pkgs.tailscale.com/stable/ubuntu/resolute.tailscale-keyring.list",
		}
		if !slices.Equal(g.Lists, wantLists) {
			t.Fatalf("lists = %v, want %v", g.Lists, wantLists)
		}
		if got := g.keyPaths["https://pkgs.tailscale.com/stable/ubuntu/resolute.noarmor.gpg"]; !slices.Equal(got, []string{"/usr/share/keyrings/tailscale-archive-keyring.gpg"}) {
			t.Fatalf("keyPaths = %v, want [/usr/share/keyrings/tailscale-archive-keyring.gpg]", got)
		}

		// Pair with resolute.tailscale-keyring.list and verify exact keyring pairing and RPM exclusion.
		listBody := []byte("deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/ubuntu resolute main\n")
		merged := g
		for _, child := range extract(listBody, ubuntuResolute) {
			merged = mergeEvidence(merged, child)
		}
		cands, err := pair("https://tailscale.com/install.sh", merged)
		if err != nil {
			t.Fatalf("pair failed: %v", err)
		}
		if len(cands) != 1 {
			t.Fatalf("got %d candidates: %+v", len(cands), cands)
		}
		c := cands[0]
		if c.KeyURL != "https://pkgs.tailscale.com/stable/ubuntu/resolute.noarmor.gpg" ||
			c.Source.URI != "https://pkgs.tailscale.com/stable/ubuntu" ||
			c.Source.Suite != "resolute" ||
			!slices.Equal(c.Source.Components, []string{"main"}) {
			t.Fatalf("unexpected candidate: %+v", c)
		}
	})

	t.Run("wget-var-and-non-apt-managers-and-safety", func(t *testing.T) {
		script := strings.Join([]string{
			`$WGET -qO- "https://example.com/key.gpg" | $SUDO tee /etc/apt/keyrings/ex.gpg >/dev/null`,
			`${WGET} -P /etc/apt/keyrings "https://example.com/other.gpg"`,
			`$CURL "https://evil.example/$UNKNOWN_VAR/key.gpg" | $SUDO tee /etc/apt/keyrings/evil.gpg`,
			`$CURL "https://example.com/safe.gpg" | $SUDO tee /etc/apt/keyrings/$UNKNOWN_OUT`,
			`$SUDO tdnf makecache https://tdnf.example/key.gpg`,
			`${SUDO} zypper addrepo https://zypper.example/key.gpg`,
			`$SUDO pacman -U https://pacman.example/key.gpg`,
			`$SUDO apk add https://apk.example/key.gpg`,
			`$SUDO brew install https://brew.example/key.gpg`,
			`$SUDO yum install https://yum.example/key.gpg`,
			`$SUDO echo "deb https://example.com/apt resolute main"`,
		}, "\n")

		groups := extract([]byte(script), ubuntuResolute)
		if len(groups) != 1 {
			t.Fatalf("got %d groups: %+v", len(groups), groups)
		}
		g := groups[0]
		wantKeys := []string{
			"https://example.com/key.gpg",
			"https://example.com/other.gpg",
			"https://example.com/safe.gpg",
		}
		if !slices.Equal(g.Keys, wantKeys) {
			t.Fatalf("keys = %v, want %v", g.Keys, wantKeys)
		}
		if got := g.keyPaths["https://example.com/key.gpg"]; !slices.Equal(got, []string{"/etc/apt/keyrings/ex.gpg"}) {
			t.Fatalf("key.gpg keyPaths = %v", got)
		}
		if got := g.keyPaths["https://example.com/other.gpg"]; !slices.Equal(got, []string{"/etc/apt/keyrings/other.gpg"}) {
			t.Fatalf("other.gpg keyPaths = %v", got)
		}
		if got := g.keyPaths["https://example.com/safe.gpg"]; len(got) != 0 {
			t.Fatalf("expected unresolved output path rejected, got %v", got)
		}
		if got := extractPipelineOutputPath([]string{`$SUDO tee /etc/apt/keyrings/out.gpg`}); got != "/etc/apt/keyrings/out.gpg" {
			t.Fatalf("extractPipelineOutputPath($SUDO tee) = %q", got)
		}
		if got := extractPipelineOutputPath([]string{`${SUDO} gpg --dearmor -o /etc/apt/keyrings/out.gpg`}); got != "/etc/apt/keyrings/out.gpg" {
			t.Fatalf("extractPipelineOutputPath(${SUDO} gpg) = %q", got)
		}
		if u, out := parseDownloadCommand("$CURL", []string{"$CURL", "-fsSL", "-o", "/etc/apt/keyrings/a.gpg", "https://example.com/a.gpg"}); u != "https://example.com/a.gpg" || out != "/etc/apt/keyrings/a.gpg" {
			t.Fatalf("parseDownloadCommand($CURL) = (%q, %q)", u, out)
		}
		if u, out := parseDownloadCommand("${WGET}", []string{"${WGET}", "-P", "/etc/apt/keyrings", "https://example.com/b.gpg"}); u != "https://example.com/b.gpg" || out != "/etc/apt/keyrings/b.gpg" {
			t.Fatalf("parseDownloadCommand(${WGET}) = (%q, %q)", u, out)
		}
	})
}
