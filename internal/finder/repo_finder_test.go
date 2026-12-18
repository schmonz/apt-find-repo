package finder

import (
	"os"
	"slices"
	"testing"
)

func collectEvidence(groups []Evidence) (keys, lists, ppas []string, sources []Source) {
	for _, g := range groups {
		for _, k := range g.Keys {
			keys = dedupAppend(keys, k)
		}
		for _, l := range g.Lists {
			lists = dedupAppend(lists, l)
		}
		for _, p := range g.PPAs {
			ppas = dedupAppend(ppas, p)
		}
		sources = append(sources, g.Sources...)
	}
	return keys, lists, ppas, sources
}

func TestExtractRepoPages(t *testing.T) {
	sys := SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"}

	tests := []struct {
		name        string
		htmlFile    string
		wantKeys    []string
		wantLists   []string
		wantPPAs    []string
		wantSources []string // "URI|Suite|comp1,comp2"
	}{
		{
			name:     "zoom-unofficial",
			htmlFile: "../../testdata/webpages/zoom-unofficial.html",
			wantKeys: []string{"https://mirror.mwt.me/zoom/gpgkey"},
			wantSources: []string{
				"https://mirror.mwt.me/zoom/deb|any|main",
				"https://mirror.mwt.me/rstudio/deb/jammy|jammy|main",
			},
		},
		{
			name:     "jetbrains-unofficial",
			htmlFile: "../../testdata/webpages/jetbrains-unofficial.html",
			wantKeys: []string{"https://s3.eu-central-1.amazonaws.com/jetbrains-ppa/0xA6E8698A.pub.asc"},
			wantSources: []string{
				"http://jetbrains-ppa.s3-website.eu-central-1.amazonaws.com|any|main",
			},
		},
		{
			name:      "tailscale-official",
			htmlFile:  "../../testdata/webpages/tailscale-official.html",
			wantKeys:  []string{"https://pkgs.tailscale.com/stable/ubuntu/jammy.noarmor.gpg"},
			wantLists: []string{"https://pkgs.tailscale.com/stable/ubuntu/jammy.tailscale-keyring.list"},
		},
		{
			name:     "postgresql-official",
			htmlFile: "../../testdata/webpages/postgresql-official.html",
			wantKeys: []string{"https://www.postgresql.org/media/keys/ACCC4CF8.asc"},
		},
		{
			name:     "nginx-official",
			htmlFile: "../../testdata/webpages/nginx-official.html",
			wantKeys: []string{"https://nginx.org/keys/nginx_signing.key"},
			wantSources: []string{
				"https://nginx.org/packages/debian|jammy|nginx",
				"https://nginx.org/packages/mainline/debian|jammy|nginx",
				"https://nginx.org/packages/ubuntu|jammy|nginx",
				"https://nginx.org/packages/mainline/ubuntu|jammy|nginx",
			},
		},
		{
			name:     "sublime-official",
			htmlFile: "../../testdata/webpages/sublime-official.html",
			wantKeys: []string{"https://download.sublimetext.com/sublimehq-pub.gpg"},
			wantSources: []string{
				"https://download.sublimetext.com/|apt/stable/|",
				"https://download.sublimetext.com/|apt/dev/|",
			},
		},
		{
			name:      "signal-official",
			htmlFile:  "../../testdata/webpages/signal-official.html",
			wantKeys:  []string{"https://updates.signal.org/desktop/apt/keys.asc"},
			wantLists: []string{"https://updates.signal.org/static/desktop/apt/signal-desktop.sources"},
		},
		{
			name:     "grafana-official",
			htmlFile: "../../testdata/webpages/grafana-official.html",
			wantKeys: []string{"https://apt.grafana.com/gpg.key"},
			wantSources: []string{
				"https://apt.grafana.com|stable|main",
				"https://apt.grafana.com|beta|main",
			},
		},
		{
			name:     "github-cli-official",
			htmlFile: "../../testdata/webpages/github-cli-official.html",
		},
		{
			name:     "syncthing-official",
			htmlFile: "../../testdata/webpages/syncthing-official.html",
			wantKeys: []string{"https://syncthing.net/release-key.gpg"},
			wantSources: []string{
				"https://apt.syncthing.net/|syncthing|stable-v2",
				"https://apt.syncthing.net/|syncthing|candidate",
			},
		},
		{
			name:     "kubernetes-official",
			htmlFile: "../../testdata/webpages/kubernetes-official.html",
			wantKeys: []string{"https://pkgs.k8s.io/core:/stable:/v1.35/deb/Release.key"},
			wantSources: []string{
				"https://pkgs.k8s.io/core:/stable:/v1.35/deb/|/|",
			},
		},
		{
			name:     "1password-official",
			htmlFile: "../../testdata/webpages/1password-official.html",
			wantKeys: []string{"https://downloads.1password.com/linux/keys/1password.asc"},
			wantSources: []string{
				"https://downloads.1password.com/linux/debian/amd64|stable|main",
			},
		},
		{
			name:     "headscale-unofficial",
			htmlFile: "../../testdata/webpages/headscale-unofficial.html",
			wantKeys: []string{"https://allddd.github.io/headscale-apt/headscale-apt.gpg"},
			wantSources: []string{
				"https://allddd.github.io/headscale-apt/|stable|main",
			},
		},
		{
			name:     "hugo-unofficial",
			htmlFile: "../../testdata/webpages/hugo-unofficial.html",
			wantKeys: []string{"https://hugo-apt.8hob.io/signing-key"},
			wantSources: []string{
				"https://hugo-apt.8hob.io|latest|main",
			},
		},
		{
			name:     "ghostty-unofficial",
			htmlFile: "../../testdata/webpages/ghostty-unofficial.html",
		},
		{
			name:     "audacity-unofficial",
			htmlFile: "../../testdata/webpages/audacity-unofficial.html",
			wantPPAs: []string{"ppa:audacity-team/daily"},
		},
		{
			name:     "brave-official",
			htmlFile: "../../testdata/webpages/brave-official.html",
			wantKeys: []string{
				"https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg",
				"https://brave-browser-apt-beta.s3.brave.com/brave-browser-beta-archive-keyring.gpg",
				"https://brave-browser-apt-nightly.s3.brave.com/brave-browser-nightly-archive-keyring.gpg",
			},
			wantLists: []string{
				"https://brave-browser-apt-release.s3.brave.com/brave-browser.sources",
				"https://brave-browser-apt-beta.s3.brave.com/brave-browser.sources",
				"https://brave-browser-apt-nightly.s3.brave.com/brave-browser.sources",
			},
		},
		{
			name:     "caddy-official",
			htmlFile: "../../testdata/webpages/caddy-official.html",
			wantKeys: []string{
				"https://dl.cloudsmith.io/public/caddy/stable/gpg.key",
				"https://dl.cloudsmith.io/public/caddy/testing/gpg.key",
			},
			wantLists: []string{
				"https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt",
				"https://dl.cloudsmith.io/public/caddy/testing/debian.deb.txt",
			},
		},
		{
			name:     "docker-official",
			htmlFile: "../../testdata/webpages/docker-official.html",
			wantKeys: []string{"https://download.docker.com/linux/ubuntu/gpg"},
			wantSources: []string{
				"https://download.docker.com/linux/ubuntu|jammy|stable",
			},
		},
		{
			name:     "graphics-drivers-unofficial",
			htmlFile: "../../testdata/webpages/graphics-drivers-unofficial.html",
			wantPPAs: []string{"ppa:graphics-drivers/ppa"},
		},
		{
			name:     "handbrake-unofficial",
			htmlFile: "../../testdata/webpages/handbrake-unofficial.html",
			wantPPAs: []string{"ppa:savoury1/handbrake"},
		},
		{
			name:     "inkscape-unofficial",
			htmlFile: "../../testdata/webpages/inkscape-unofficial.html",
			wantPPAs: []string{"ppa:inkscape.dev/stable"},
		},
		{
			name:     "kdenlive-unofficial",
			htmlFile: "../../testdata/webpages/kdenlive-unofficial.html",
			wantPPAs: []string{"ppa:kdenlive/kdenlive-stable"},
		},
		{
			name:     "libreoffice-unofficial",
			htmlFile: "../../testdata/webpages/libreoffice-unofficial.html",
			wantPPAs: []string{"ppa:libreoffice/ppa"},
		},
		{
			name:     "lutris-unofficial",
			htmlFile: "../../testdata/webpages/lutris-unofficial.html",
			wantPPAs: []string{"ppa:lutris-team/lutris"},
		},
		{
			name:     "neovim-unofficial",
			htmlFile: "../../testdata/webpages/neovim-unofficial.html",
			wantPPAs: []string{"ppa:neovim-ppa/stable"},
		},
		{
			name:     "obs-studio-unofficial",
			htmlFile: "../../testdata/webpages/obs-studio-unofficial.html",
			wantPPAs: []string{"ppa:obsproject/obs-studio"},
		},
		{
			name:     "oibaf-graphics-unofficial",
			htmlFile: "../../testdata/webpages/oibaf-graphics-unofficial.html",
			wantPPAs: []string{"ppa:oibaf/graphics-drivers"},
		},
		{
			name:     "openshot-unofficial",
			htmlFile: "../../testdata/webpages/openshot-unofficial.html",
			wantPPAs: []string{"ppa:openshot.developers/ppa"},
		},
		{
			name:     "savoury-ffmpeg-unofficial",
			htmlFile: "../../testdata/webpages/savoury-ffmpeg-unofficial.html",
			wantPPAs: []string{"ppa:savoury1/ffmpeg5"},
		},
		{
			name:     "savoury-multimedia-unofficial",
			htmlFile: "../../testdata/webpages/savoury-multimedia-unofficial.html",
			wantPPAs: []string{"ppa:savoury1/multimedia"},
		},
		{
			name:     "terraform-official",
			htmlFile: "../../testdata/webpages/terraform-official.html",
			wantKeys: []string{"https://apt.releases.hashicorp.com/gpg"},
		},
		{
			name:     "ubuntuhandbook-ffmpeg-unofficial",
			htmlFile: "../../testdata/webpages/ubuntuhandbook-ffmpeg-unofficial.html",
			wantPPAs: []string{"ppa:ubuntuhandbook1/ffmpeg8"},
		},
		{
			name:        "vscode-official",
			htmlFile:    "../../testdata/webpages/vscode-official.html",
			wantKeys:    []string{"https://packages.microsoft.com/keys/microsoft.asc"},
			wantSources: []string{"https://packages.microsoft.com/repos/code|stable|main"},
		},
		{
			name:     "empty-and-stub-pages",
			htmlFile: "../../testdata/webpages/influxdb-official.html",
		},
		{
			name:     "chrome-official",
			htmlFile: "../../testdata/webpages/chrome-official.html",
		},
		{
			name:     "elasticsearch-official",
			htmlFile: "../../testdata/webpages/elasticsearch-official.html",
		},
		{
			name:     "gitlab-runner-official",
			htmlFile: "../../testdata/webpages/gitlab-runner-official.html",
		},
		{
			name:     "mongodb-official",
			htmlFile: "../../testdata/webpages/mongodb-official.html",
		},
		{
			name:     "nodejs-unofficial",
			htmlFile: "../../testdata/webpages/nodejs-unofficial.html",
		},
		{
			name:     "redis-official",
			htmlFile: "../../testdata/webpages/redis-official.html",
		},
		{
			name:     "slack-official",
			htmlFile: "../../testdata/webpages/slack-official.html",
		},
		{
			name:     "yarn-official",
			htmlFile: "../../testdata/webpages/yarn-official.html",
		},
		{
			name:     "spotify-empty",
			htmlFile: "../../testdata/webpages/spotify-official.html",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			html, err := os.ReadFile(tc.htmlFile)
			if err != nil {
				t.Fatalf("Failed to read test file %s: %v", tc.htmlFile, err)
			}
			groups := extract(html, sys)
			gotKeys, gotLists, gotPPAs, gotSources := collectEvidence(groups)
			var gotSrcStrs []string
			for _, s := range gotSources {
				comps := ""
				if len(s.Components) > 0 {
					comps = s.Components[0]
					for _, c := range s.Components[1:] {
						comps += "," + c
					}
				}
				gotSrcStrs = dedupAppend(gotSrcStrs, s.URI+"|"+s.Suite+"|"+comps)
			}
			if !slices.Equal(gotKeys, tc.wantKeys) {
				t.Errorf("keys = %v, want %v", gotKeys, tc.wantKeys)
			}
			if !slices.Equal(gotLists, tc.wantLists) {
				t.Errorf("lists = %v, want %v", gotLists, tc.wantLists)
			}
			if !slices.Equal(gotPPAs, tc.wantPPAs) {
				t.Errorf("ppas = %v, want %v", gotPPAs, tc.wantPPAs)
			}
			if !slices.Equal(gotSrcStrs, tc.wantSources) {
				t.Errorf("sources = %v, want %v", gotSrcStrs, tc.wantSources)
			}
		})
	}
}

func TestExtractSourcesFromHTML(t *testing.T) {
	sys := SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"}
	tests := []struct {
		name     string
		html     string
		wantURIs []string
	}{
		{
			name:     "simple-code-block",
			html:     `<pre><code>deb https://example.com/repo stable main</code></pre>`,
			wantURIs: []string{"https://example.com/repo"},
		},
		{
			name:     "with-echo-command",
			html:     `<code>echo "deb https://example.com/repo stable main" | sudo tee /etc/apt/sources.list.d/repo.list</code>`,
			wantURIs: []string{"https://example.com/repo"},
		},
		{
			name: "multiple-code-blocks-same-deb",
			html: `
				<code>echo "deb https://example.com/repo stable main" | sudo tee /etc/apt/sources.list.d/repo.list</code>
				<p>Then run:</p>
				<code>deb https://example.com/repo stable main</code>
			`,
			wantURIs: []string{"https://example.com/repo"},
		},
		{
			name: "different-repos",
			html: `
				<code>deb https://repo-a.com/deb stable main</code>
				<code>deb https://repo-b.com/deb stable main</code>
			`,
			wantURIs: []string{"https://repo-a.com/deb", "https://repo-b.com/deb"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			groups := extract([]byte(tc.html), sys)
			_, _, _, sources := collectEvidence(groups)
			var got []string
			for _, s := range sources {
				got = append(got, s.URI)
			}
			if !slices.Equal(got, tc.wantURIs) {
				t.Errorf("URIs = %v, want %v", got, tc.wantURIs)
			}
		})
	}
}

func TestLinkedLists(t *testing.T) {
	sys := SystemInfo{OSName: "ubuntu", Codename: "jammy", Architecture: "amd64"}
	page, err := os.ReadFile("../../testdata/webpages/tailscale-official.html")
	if err != nil {
		t.Fatalf("Failed to read Tailscale fixture: %v", err)
	}

	groups := extract(page, sys)
	keys, links, _, sources := collectEvidence(groups)
	wantKey := "https://pkgs.tailscale.com/stable/ubuntu/jammy.noarmor.gpg"
	wantLink := "https://pkgs.tailscale.com/stable/ubuntu/jammy.tailscale-keyring.list"
	if !slices.Equal(keys, []string{wantKey}) {
		t.Fatalf("keys = %v, want [%s]", keys, wantKey)
	}
	if !slices.Equal(links, []string{wantLink}) {
		t.Fatalf("links = %v, want [%s]", links, wantLink)
	}
	if len(sources) != 0 {
		t.Fatalf("expected no inline sources, got %+v", sources)
	}

	jammyList, err := os.ReadFile("../../testdata/lists/jammy.list")
	if err != nil {
		t.Fatalf("Failed to read jammy.list fixture: %v", err)
	}
	cands := resolveAndPairGroups(t, "https://tailscale.com/download/linux", groups, sys, map[string][]byte{
		wantLink: jammyList,
	})
	if len(cands) != 1 {
		t.Fatalf("got %d candidates: %+v", len(cands), cands)
	}
	if cands[0].KeyURL != wantKey || cands[0].Source.URI != "https://pkgs.tailscale.com/stable/ubuntu" || cands[0].Source.Suite != "jammy" {
		t.Fatalf("unexpected candidate: %+v", cands[0])
	}
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
