package main

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// In each scenario only the first collect should ship any file bytes.
func importMetadataUpdate(t *testing.T, low *LowServer, high *HighServer, result ExportResult, seq int64) {
	t.Helper()
	if result.Skipped || result.Sequence != seq || result.BundleID == "" {
		t.Fatalf("want export at sequence %d, got %+v", seq, result)
	}
	if seq > 1 {
		m := readBundleManifest(t, low, result.BundleID)
		if len(m.Files) == 0 || result.PriorFiles != len(m.Files) || countDelivered(m.Files) != 0 {
			t.Fatalf("expected all prior files, got %+v", m.Files)
		}
		if entries := listArchiveEntries(t, low.cfg.ExportDir, result.BundleID); len(entries) != 0 {
			t.Fatalf("unexpected files in metadata update: %v", entries)
		}
	}
	transferAptBundle(t, low, high, result.BundleID)
	if imported, err := high.ImportNext(); err != nil || !imported.Imported {
		t.Fatalf("import %s: %+v, %v", result.BundleID, imported, err)
	}
}

func TestGitMetadataSamePack(t *testing.T) {
	f := newGitTestFixture(t)
	fake := &fakeGitServer{t: t, pack: f.pack, sideband: true, advLines: []string{
		gitTestAdvHead(f.commitSHA(), "side-band-64k no-progress symref=HEAD:refs/heads/main"),
		f.commitSHA() + " refs/heads/main",
		f.commitSHA() + " refs/tags/v1",
	}}
	up := fake.start()
	ls, priv := newGitLowServer(t)
	hs := newTestHighServer(t, priv.Public().(ed25519.PublicKey))
	server := httptest.NewServer(hs)
	defer server.Close()
	// Removing a tag must export even if that earlier selection was seen before.
	for i, tagged := range []bool{false, true, false} {
		req := GitCollectRequest{URL: up.URL + "/repo.git", Name: "repo", Refs: []string{"refs/heads/main"}}
		if tagged {
			req.Refs = append(req.Refs, "refs/tags/v1")
		}
		res, err := ls.CollectGit(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		importMetadataUpdate(t, ls, hs, res, int64(i+1))
		code, refs := httpGet(t, server.URL+"/git/repo/info/refs")
		if code != http.StatusOK || !strings.Contains(refs, "refs/heads/main") || strings.Contains(refs, "refs/tags/v1") != tagged {
			t.Fatalf("unexpected advertised refs: %d %q", code, refs)
		}
		if again, err := ls.CollectGit(t.Context(), req); err != nil || !again.Skipped {
			t.Fatalf("unchanged refs: %+v, %v", again, err)
		}
	}
}

func TestAptMetadataSharedPool(t *testing.T) {
	stable, testingSuite := http.NewServeMux(), http.NewServeMux()
	registerAptRepo(t, stable, "/repos/code", "stable", "code", "1.0", false)
	registerAptRepo(t, testingSuite, "/repos/code", "testing", "code", "1.0", false)
	mux := http.NewServeMux()
	mux.Handle("/repos/code/dists/testing/", testingSuite)
	mux.Handle("/", stable)
	up := httptest.NewServer(mux)
	defer up.Close()
	ls, priv := newAptLowServer(t)
	hs := newTestHighServer(t, priv.Public().(ed25519.PublicKey))
	server := httptest.NewServer(hs)
	defer server.Close()
	req := AptCollectRequest{Name: "code", URI: up.URL + "/repos/code"}
	for i, suite := range []string{"stable", "testing"} {
		req.Suites = []string{suite}
		res, err := ls.CollectApt(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		importMetadataUpdate(t, ls, hs, res, int64(i+1))
	}
	for _, suite := range []string{"stable", "testing"} {
		code, packages := httpGet(t, server.URL+"/apt/code/dists/"+suite+"/main/binary-amd64/Packages")
		if code != http.StatusOK || !strings.Contains(packages, "Package: code") {
			t.Fatalf("suite %s: %d %q", suite, code, packages)
		}
		req.Suites = []string{suite}
		if res, err := ls.CollectApt(t.Context(), req); err != nil || !res.Skipped {
			t.Fatalf("unchanged suite %s: %+v, %v", suite, res, err)
		}
	}
}

func TestHFMetadataSharedBlobs(t *testing.T) {
	up := fakeGptOssRepo()
	gguf := makeFakeHFModel("Q4_0", "weights")
	hub := fakeHFHub(t, map[string]fakeHFModel{"alpha/model:Q4_0": gguf, "alpha/model:latest": gguf}, map[string]fakeHFRepoUpstream{"alpha/base": up, "beta/fork": up}, "")
	ls, priv := newHFLowServer(t, hub.URL)
	hs := newTestHighServer(t, priv.Public().(ed25519.PublicKey))
	server := httptest.NewServer(hs)
	defer server.Close()
	for i, req := range []HFCollectRequest{
		{Repos: []string{"alpha/base"}, Models: []string{"alpha/model:Q4_0"}},
		{Repos: []string{"beta/fork@" + up.sha}},
		{Repos: []string{"beta/fork"}},
		{Models: []string{"alpha/model:latest"}},
		{Repos: []string{"beta/fork@" + up.sha}, RepoExclude: []string{"original"}},
		{Repos: []string{"beta/fork"}},
	} {
		res, err := ls.CollectHF(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		importMetadataUpdate(t, ls, hs, res, int64(i+1))
		if again, err := ls.CollectHF(t.Context(), req); err != nil || !again.Skipped {
			t.Fatalf("unchanged request %+v: %+v, %v", req, again, err)
		}
	}
	for _, url := range []string{"/alpha/base/resolve/main/config.json", "/beta/fork/resolve/main/original/model.safetensors", "/v2/alpha/model/manifests/latest", "/v2/alpha/model/manifests/Q4_0"} {
		assertHTTPStatus(t, server.URL+url, http.StatusOK)
	}
}
