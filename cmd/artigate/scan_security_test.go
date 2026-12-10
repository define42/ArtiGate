package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSecurityFreshnessUsesInstalledBuild(t *testing.T) {
	built := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	st := scanSecurityStatus{Enabled: true, Known: true, Database: scanDBBuild{Schema: "v6", Built: built}}
	for _, tt := range []struct{ schema, stamp, want string }{
		{"v6", built.Format(time.RFC3339), "Current"},
		{"v6", built.Add(-time.Hour).Format(time.RFC3339), "Rescan pending"},
		{"v6", "", "Rescan pending"},
		{"v5", built.Format(time.RFC3339), "Rescan pending"},
		{"v7", built.Add(time.Hour).Format(time.RFC3339), "Report uses newer database"},
	} {
		if got := st.freshness(tt.schema, tt.stamp); got != tt.want {
			t.Errorf("freshness(%q, %q) = %q; want %q", tt.schema, tt.stamp, got, tt.want)
		}
	}
	st.Known = false
	if got := st.freshness("v6", ""); got != "Database failed validation" {
		t.Errorf("expired installed build: %s", got)
	}
	st.Database = scanDBBuild{}
	if got := st.freshness("v6", ""); got != "Database unknown" {
		t.Errorf("failed probe: %s", got)
	}
	st.Enabled = false
	if got := st.freshness("v6", ""); got != "Scanning disabled" {
		t.Errorf("scanner off: %s", got)
	}
}

// A high side can acquire scan-reports from an older release or be restored
// from backups with scanning disabled. It must rebuild search from disk even
// though neither a scanner process nor the original artifact is available.
func TestSecurityCatalogIndexesExistingReports(t *testing.T) {
	s := newTestHighServer(t, nil)
	t.Setenv("PATH", t.TempDir())
	id, key := "uploads-bundle-000001", sha256Hex([]byte("subject key"))
	sum := sha256Hex([]byte("original"))
	base := "/reports/" + id + "/" + key + "/"
	dir := filepath.Join(s.cfg.Root, "scan-reports", id, key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "sbom.syft.json"), []byte(`{"artifacts":[{"name":"example","version":"2.0"}]}`))
	writeFile(t, filepath.Join(dir, "grype.json"), []byte(`{"matches":[{"artifact":{"name":"example","version":"2.0"},"vulnerability":{"id":"GHSA-1111-2222-3333","severity":"High"},"relatedVulnerabilities":[{"id":"CVE-2026-1234"}]}]}`))
	entry := artifactScanReport{Artifact: "uploads/tools/example", SHA256: sum, SBOM: base + "sbom.syft.json", Vulnerabilities: base + "grype.json"}
	if err := writeJSONAtomic(filepath.Join(filepath.Dir(dir), "index.json"), bundleScanIndex{
		BundleID: id, Completed: time.Now().UTC(), Artifacts: []artifactScanReport{entry},
	}, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := s.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.closeSecurityCatalog)
	if err := s.reconcileScanCatalog(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	found, err := c.search(t.Context(), "CVE-2026-1234", 10, 0)
	if err != nil || len(found) != 1 || found[0].SHA256 != sum {
		t.Fatalf("restore lookup: %+v, %v", found, err)
	}
	if st := s.securityStatus(); st.Enabled || !st.Checked.IsZero() {
		t.Fatal("indexing an existing report ran the scanner")
	}
}
