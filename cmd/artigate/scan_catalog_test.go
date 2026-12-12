package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func catalogTestReports(t *testing.T, dir, id, key, digest, subject, grype string) string {
	t.Helper()
	root := filepath.Join(dir, "scan-reports", id)
	output := filepath.Join(root, key)
	if err := os.MkdirAll(output, 0o700); err != nil {
		t.Fatal(err)
	}
	base := "/reports/" + id + "/" + key + "/"
	index := bundleScanIndex{BundleID: id, Completed: time.Unix(1000, 0).UTC(), Artifacts: []artifactScanReport{{
		Artifact: subject, SHA256: digest, SBOM: base + "sbom.syft.json", Vulnerabilities: base + "grype.json",
	}}}
	body, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "index.json"), body)
	writeFile(t, filepath.Join(output, "sbom.syft.json"), []byte(`{"artifacts":[{"name":"lodash","version":"4.17.10","type":"npm","purl":"pkg:npm/lodash@4.17.10"}]}`))
	writeFile(t, filepath.Join(output, "grype.json"), []byte(grype))
	return output
}

func TestScanCatalogIndexAndRefresh(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	id := bundleIDFor(streamGo, 3)
	key := strings.Repeat("a", 64)
	digest := strings.Repeat("f", 64)
	source := "uploads/demo/sample-1.0.tgz"
	initial := `{"descriptor":{"timestamp":"2026-12-01T22:00:00Z","db":{"status":{"built":"2026-12-01T01:00:00Z","valid":true,"schemaVersion":"v6"}}},
"matches":[{"vulnerability":{"id":"GHSA-123","severity":"High","fix":{"versions":["4.17.21"]}},
"artifact":{"name":"lodash","version":"4.17.10"},"relatedVulnerabilities":[{"id":"CVE-1234-5555"}]}]}`
	report := catalogTestReports(t, dir, id, key, digest, source, initial)
	c, err := openScanCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.indexBundle(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"", source, "sample", "lodash@4.17.10", "4.17.10", "cve-1234-5555", "GHSA-123", id, "sha256:" + digest} {
		got, err := c.search(ctx, query, 10, 0)
		if err != nil || len(got) != 1 || got[0].Key != key {
			t.Fatalf("search %q = %+v, %v", query, got, err)
		}
	}
	got, err := c.detail(ctx, id, key)
	if err != nil || got.Artifact != source || got.SHA256 != digest || got.High != 1 || got.Components != 1 || got.Findings != 1 ||
		got.DBSchema != "v6" || got.DBBuilt != "2026-12-01T01:00:00Z" || got.ScannedAt != "2026-12-01T22:00:00Z" || len(got.Matches) != 1 ||
		!slices.Equal(got.Matches[0].Fixed, []string{"4.17.21"}) || !slices.Equal(got.Matches[0].Aliases, []string{"CVE-1234-5555"}) {
		t.Fatalf("detail = %+v, %v", got, err)
	}
	if _, err := c.detail(ctx, id, strings.Repeat("0", 64)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing report returned %v", err)
	}
	tm, err := time.Parse(time.RFC3339, got.DBBuilt)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		db    scanDBBuild
		stale int
	}{
		{scanDBBuild{"v6", tm.Add(-time.Nanosecond)}, 0},
		{scanDBBuild{"v6", tm}, 0},
		{scanDBBuild{"v7", tm}, 1},
		{scanDBBuild{"v6", tm.Add(time.Nanosecond)}, 1},
	} {
		list, err := c.staleSubjects(ctx, tc.db, "", "", 10)
		if err != nil || len(list) != tc.stale {
			t.Fatalf("staleSubjects(%+v) returned %d, %v", tc.db, len(list), err)
		}
	}
	// Another handle sees the committed catalog without rebuilding it.
	reopened, err := openScanCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.detail(ctx, id, key); err != nil {
		t.Fatal(err)
	}
	// A repeated reconciliation and a vulnerability rescan never need to open the SBOM again.
	if err := os.Remove(filepath.Join(report, "sbom.syft.json")); err != nil {
		t.Fatal(err)
	}
	if err := reopened.indexBundle(ctx, id); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(report, "grype.json"), []byte(`{"matches":[],"descriptor":{"db":{"status":{"built":"2026-12-02T00:00:00Z","valid":true,"schemaVersion":"v6"}}}}`))
	if err := c.refreshSubject(ctx, id, key); err != nil {
		t.Fatal(err)
	}
	got, err = c.detail(ctx, id, key)
	if err != nil || got.Findings != 0 || got.High != 0 || got.Components != 1 || got.DBBuilt != "2026-12-02T00:00:00Z" {
		t.Fatalf("refreshed detail = %+v, %v", got, err)
	}
	list, err := c.search(ctx, "cve-1234-5555", 10, 0)
	if err != nil || len(list) != 0 {
		t.Fatalf("stale CVE matched %+v, %v", list, err)
	}
}

func TestScanCatalogRetryAndExactLookup(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	key, sha := strings.Repeat("a", 64), strings.Repeat("b", 64)
	first, second := bundleIDFor(streamGo, 1), bundleIDFor(streamGo, 2)
	a := catalogTestReports(t, dir, first, key, sha, "one", `{"matches":[}`)
	catalogTestReports(t, dir, second, key, sha, "two", `{"matches":[]}`)
	c, err := openScanCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.indexBundle(ctx, first); err == nil {
		t.Fatal("indexed malformed report")
	}
	if err := c.indexBundle(ctx, second); err != nil {
		t.Fatal(err)
	}
	rows, err := c.lookup(ctx, "", sha, 10, 0)
	if err != nil || len(rows) != 1 || rows[0].Artifact != "two" {
		t.Fatalf("partial bundle visible: %+v, %v", rows, err)
	}
	writeFile(t, filepath.Join(a, "grype.json"), []byte(`{"matches":[]}`))
	if err := c.indexBundle(ctx, first); err != nil {
		t.Fatal(err)
	}
	rows, err = c.lookup(ctx, "one", sha, 10, 0)
	if err != nil || len(rows) != 1 || rows[0].BundleID != first {
		t.Fatalf("exact lookup = %+v, %v", rows, err)
	}
	rows, err = c.staleSubjects(ctx, scanDBBuild{Built: time.Now()}, first, key, 1)
	if err != nil || len(rows) != 1 || rows[0].BundleID != second {
		t.Fatalf("keyset after first = %+v, %v", rows, err)
	}
}

func TestScanCatalogDetailAdvisory(t *testing.T) {
	dir := t.TempDir()
	c, err := openScanCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	id := bundleIDFor(streamGo, 3)
	key := strings.Repeat("a", 64)
	// One low severity finding lies beyond the default 500 rows of critical matches.
	crit := `{"vulnerability":{"id":"GHSA-others","severity":"Critical"},"artifact":{"name":"other"}},`
	last := `{"vulnerability":{"id":"GHSA-345","severity":"Low"},"artifact":{"name":"target"},"relatedVulnerabilities":[{"id":"CVE-1234-5555"}]}`
	report := `{"matches":[` + strings.Repeat(crit, 500) + last + `]}`
	catalogTestReports(t, dir, id, key, key, "sample", report)
	if err := c.indexBundle(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"cve-1234-5555", "GHSA-345"} {
		detail, err := c.detailAdvisory(ctx, id, key, query)
		if err != nil || len(detail.Matches) != 1 || detail.Matches[0].Component != "target" || detail.Findings != 501 {
			t.Fatalf("advisory detail returned %d matches of %d, err %v", len(detail.Matches), detail.Findings, err)
		}
	}
}

func TestScanCatalogRecovers(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	c, err := s.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.closeSecurityCatalog)
	ctx := t.Context()
	id := bundleIDFor(streamGo, 1)
	second := bundleIDFor(streamGo, 2)
	key := sha256Hex([]byte("subject"))
	first := filepath.Join(c.reports, id)
	index := filepath.Join(first, "index.json")
	if err := s.reconcileScanCatalog(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := c.indexBundle(ctx, id); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent report root: %v", err)
	}
	mustMkdir(t, first)
	mustMkdir(t, filepath.Join(c.reports, ".unpublished"))
	catalogTestReports(t, s.cfg.Root, second, key, key, "second", `{"matches":[]}`)
	// A damaged bundle must not hide another completed bundle. Updating
	// only the nested index must be enough to make the next pass succeed.
	for _, input := range []string{"", "{", `{"bundle_id":"go-bundle-000002"}`, `{"bundle_id":"go-bundle-000001","artifacts":[{"sbom":"unrelated"}]}`} {
		if input != "" {
			writeFile(t, index, []byte(input))
		}
		if err := s.reconcileScanCatalog(ctx, c); err == nil || !strings.Contains(err.Error(), id) {
			t.Fatalf("index %q: %v", input, err)
		}
		if rows, err := c.search(ctx, "", 10, 0); err != nil || len(rows) != 1 || rows[0].BundleID != second {
			t.Fatalf("partial catalog: %+v, %v", rows, err)
		}
	}
	catalogTestReports(t, s.cfg.Root, id, key, key, "first", `{"matches":[]}`)
	if err := s.reconcileScanCatalog(ctx, c); err != nil {
		t.Fatal(err)
	}
	if rows, err := c.lookup(ctx, "", key, 10, 0); err != nil || len(rows) != 2 {
		t.Fatalf("repaired catalog: %+v, %v", rows, err)
	}
}
