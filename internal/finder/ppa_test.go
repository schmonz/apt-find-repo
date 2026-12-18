package finder

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestPPACandidates(t *testing.T) {
	const fpr = "0123456789abcdef0123456789abcdef01234567"
	const upperFPR = "0123456789ABCDEF0123456789ABCDEF01234567"
	const page = "https://example.org/install"

	t.Run("non-lts-ubuntu-fetches-once-with-fallback", func(t *testing.T) {
		calls := 0
		var gotURL string
		fetch := func(_ context.Context, u string) ([]byte, error) {
			calls++
			gotURL = u
			return []byte(`{"signing_key_fingerprint":"` + fpr + `"}`), nil
		}
		sys := SystemInfo{OSName: "ubuntu", Codename: "questing", Architecture: "amd64"}
		ppas, err := ppaCandidates(context.Background(), fetch, page, "ppa:team/demo", sys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotURL != "https://api.launchpad.net/1.0/~team/+archive/ubuntu/demo" {
			t.Fatalf("fetched unexpected URL %q", gotURL)
		}
		if calls != 1 || len(ppas) != 2 || ppas[0].Source.Suite != "questing" || ppas[1].Source.Suite != "noble" {
			t.Fatal(calls, ppas)
		}
		if ppas[1].Fallback == "" || ppas[0].Fingerprint != ppas[1].Fingerprint {
			t.Fatal(ppas)
		}
		if ppas[0].Fallback != "" {
			t.Fatalf("expected empty fallback for primary suite, got %q", ppas[0].Fallback)
		}
		wantKey := "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x" + upperFPR
		wantURI := "https://ppa.launchpadcontent.net/team/demo/ubuntu"
		for i, cand := range ppas {
			if cand.Page != page || cand.KeyURL != wantKey || cand.Fingerprint != upperFPR {
				t.Fatalf("candidate %d metadata mismatch: %+v", i, cand)
			}
			if cand.Source.URI != wantURI {
				t.Fatalf("candidate %d URI got %q, want %q", i, cand.Source.URI, wantURI)
			}
			if !slices.Equal(cand.Source.Components, []string{"main"}) {
				t.Fatalf("candidate %d components got %v, want [main]", i, cand.Source.Components)
			}
			if !slices.Equal(cand.Source.Architectures, []string{"amd64"}) {
				t.Fatalf("candidate %d archs got %v, want [amd64]", i, cand.Source.Architectures)
			}
		}
	})

	t.Run("lts-ubuntu-single-candidate", func(t *testing.T) {
		calls := 0
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			calls++
			return []byte(`{"signing_key_fingerprint":"` + upperFPR + `"}`), nil
		}
		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "arm64"}
		ppas, err := ppaCandidates(context.Background(), fetch, page, "ppa:team/demo", sys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 1 || len(ppas) != 1 || ppas[0].Source.Suite != "noble" || ppas[0].Fallback != "" {
			t.Fatal(calls, ppas)
		}
	})

	t.Run("known-debian-maps-to-ubuntu", func(t *testing.T) {
		calls := 0
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			calls++
			return []byte(`{"signing_key_fingerprint":"` + upperFPR + `"}`), nil
		}
		sys := SystemInfo{OSName: "debian", Codename: "bookworm", Architecture: "amd64"}
		ppas, err := ppaCandidates(context.Background(), fetch, page, "ppa:team/demo", sys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 1 || len(ppas) != 1 || ppas[0].Source.Suite != "jammy" || ppas[0].Fallback == "" {
			t.Fatal(calls, ppas)
		}
	})

	t.Run("unknown-debian-release", func(t *testing.T) {
		calls := 0
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			calls++
			return []byte(`{"signing_key_fingerprint":"` + upperFPR + `"}`), nil
		}
		sys := SystemInfo{OSName: "debian", Codename: "forky", Architecture: "amd64"}
		if _, err := ppaCandidates(context.Background(), fetch, page, "ppa:team/demo", sys); err == nil {
			t.Fatal("expected error for unknown Debian release")
		}
		if calls != 0 {
			t.Fatalf("expected no fetch calls, got %d", calls)
		}
	})

	t.Run("missing-or-invalid-fingerprint", func(t *testing.T) {
		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
		for _, body := range []string{
			`{}`,
			`{"signing_key_fingerprint": null}`,
			`{"signing_key_fingerprint": ""}`,
			`{"signing_key_fingerprint": "0123456789ABCDEF"}`,
			`{"signing_key_fingerprint": "0123456789abcdef0123456789abcdef0123456z"}`,
			`{"signing_key_fingerprint": "0123456789abcdef0123456789abcdef0123456700"}`,
			`{not json`,
		} {
			fetch := func(_ context.Context, _ string) ([]byte, error) {
				return []byte(body), nil
			}
			if _, err := ppaCandidates(context.Background(), fetch, page, "ppa:team/demo", sys); err == nil {
				t.Errorf("expected error for body %s", body)
			}
		}
	})

	t.Run("invalid-refs-rejected-without-fetch", func(t *testing.T) {
		calls := 0
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			calls++
			return []byte(`{"signing_key_fingerprint":"` + upperFPR + `"}`), nil
		}
		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
		for _, ref := range []string{
			"",
			"team/demo",
			"ppa:team",
			"ppa:team/",
			"ppa:/demo",
			"ppa:team/demo/extra",
			"ppa:../demo",
			"ppa:team/a..b",
			"ppa:-team/demo",
			"ppa:team/demo?x=1",
			"ppa:team/demo#frag",
			"ppa:team/demo ",
		} {
			if _, err := ppaCandidates(context.Background(), fetch, page, ref, sys); err == nil {
				t.Errorf("expected error for ref %q", ref)
			}
		}
		if calls != 0 {
			t.Fatalf("expected no fetch calls, got %d", calls)
		}
	})

	t.Run("canceled-fetch-propagates", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		fetch := func(c context.Context, _ string) ([]byte, error) {
			return nil, c.Err()
		}
		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
		_, err := ppaCandidates(ctx, fetch, page, "ppa:team/demo", sys)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("nil-fetch-rejected", func(t *testing.T) {
		sys := SystemInfo{OSName: "ubuntu", Codename: "noble", Architecture: "amd64"}
		if _, err := ppaCandidates(context.Background(), nil, page, "ppa:team/demo", sys); err == nil {
			t.Fatal("expected error for nil fetch")
		}
	})
}
