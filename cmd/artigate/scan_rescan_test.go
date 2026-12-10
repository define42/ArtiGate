package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRefreshScanSubjectRetainsHistoryAcrossRetry(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	installScanStub(t, bin, "syft", "echo 'must reuse stored SBOM' >&2; exit 2")
	writeFile(t, filepath.Join(dir, "sbom.syft.json"), []byte(`{"artifacts":[{"name":"saved"}]}`))
	buildA := scanDBBuild{Schema: "v6.1", Built: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	buildB := scanDBBuild{Schema: "v6.1", Built: buildA.Built.Add(24 * time.Hour)}
	report := func(build scanDBBuild) string {
		return fmt.Sprintf(`{"matches":[],"descriptor":{"name":"grype","db":{"status":{"schemaVersion":%q,"built":%q,"valid":true}}}}`, build.Schema, build.Built.Format(time.RFC3339))
	}
	journal := func() error { return nil }
	canonical := filepath.Join(dir, "grype.json")
	original := report(buildA)
	writeFile(t, canonical, []byte(original))

	// A failure or a concurrent installation of an older DB keeps A live.
	for _, script := range []string{"exit 1", "echo '" + report(buildA) + "'"} {
		installScanStub(t, bin, "grype", script)
		if err := refreshScanSubject(t.Context(), dir, buildB, journal); err == nil {
			t.Fatal("expected a retry for an unsuccessful or obsolete scan")
		}
		wantScanBytes(t, canonical, original)
	}

	// The actual result may already use an even newer DB than the one the
	// worker observed before launching this job.
	buildC := scanDBBuild{Schema: buildB.Schema, Built: buildB.Built.Add(24 * time.Hour)}
	installScanStub(t, bin, "grype", `test "$5" = sbom:sbom.syft.json
test "$(cat sbom.syft.json)" = '{"artifacts":[{"name":"saved"}]}'
echo '`+report(buildC)+`'
`)
	if err := refreshScanSubject(t.Context(), dir, buildB, journal); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) == original {
		t.Fatal("rescan did not replace the canonical report")
	}
	for _, data := range []string{original, string(updated)} {
		wantScanBytes(t, filepath.Join(dir, "history", sha256Hex([]byte(data))+".json"), data)
	}

	// Simulate a crash after rename and before archiving/indexing. The next
	// pass repairs C's history without invoking Grype or rolling it back.
	newHistory := filepath.Join(dir, "history", sha256Hex(updated)+".json")
	if err := os.Remove(newHistory); err != nil {
		t.Fatal(err)
	}
	installScanStub(t, bin, "grype", "echo 'must not scan again' >&2; exit 1")
	if err := refreshScanSubject(t.Context(), dir, buildB, journal); err != nil {
		t.Fatal(err)
	}
	wantScanBytes(t, newHistory, string(updated))
	wantScanBytes(t, canonical, string(updated))
	history, err := os.ReadDir(filepath.Join(dir, "history"))
	if err != nil || len(history) != 2 {
		t.Fatalf("expected exactly two successful revisions, got %v (%v)", history, err)
	}
}

func wantScanBytes(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s: got %q; want %q (%v)", filepath.Base(path), got, want, err)
	}
}

// A batch of failing subjects must not keep the next page of stale subjects
// from being refreshed. This starts with an existing on-disk bundle only.
func TestRescanWorkerAdvancesPastFailures(t *testing.T) {
	s := newTestHighServer(t, nil)
	s.cfg.ScanArtifacts = true
	t.Cleanup(s.closeSecurityCatalog)
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	installScanStub(t, bin, "syft", "exit 1")
	installScanStub(t, bin, "grype", `
status='{"schemaVersion":"v6.1","built":"2026-12-09T01:00:00Z","valid":true}'
if test "$3" = db; then echo "$status"; exit 0; fi
if grep -q blocked sbom.syft.json; then exit 1; fi
printf '{"matches":[{"vulnerability":{"id":"CVE-2026-1234","severity":"High"}}],"descriptor":{"db":{"status":%s}}}\n' "$status"
`)
	index := bundleScanIndex{BundleID: bundleIDFor(streamUploads, 1), Completed: time.Now().UTC()}
	root := filepath.Join(s.cfg.Root, "scan-reports", index.BundleID)
	for i := range scanWorkerBatch + 1 {
		key := fmt.Sprintf("%064x", i+1)
		dir := filepath.Join(root, key)
		mustMkdir(t, dir)
		name := "blocked"
		if i == scanWorkerBatch {
			name = "works"
		}
		writeFile(t, filepath.Join(dir, "sbom.syft.json"), fmt.Appendf(nil, `{"artifacts":[{"name":%q}]}`, name))
		writeFile(t, filepath.Join(dir, "grype.json"), []byte(`{"matches":[]}`))
		base := "/reports/" + index.BundleID + "/" + key + "/"
		index.Artifacts = append(index.Artifacts, artifactScanReport{
			Artifact: name, SHA256: key, SBOM: base + "sbom.syft.json", Vulnerabilities: base + "grype.json",
		})
	}
	if err := writeJSONAtomic(filepath.Join(root, "index.json"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.observeScanDB(t.Context()); err != nil {
		t.Fatal(err)
	}
	var cursor scanWorkerCursor
	if !cursor.advance(t.Context(), s) {
		t.Fatal("expected another stale report page")
	}
	if cursor.advance(t.Context(), s) {
		t.Fatal("expected one complete sweep")
	}
	c, err := s.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	matches, err := c.search(t.Context(), "CVE-2026-1234", 10, 0)
	if err != nil || len(matches) != 1 || matches[0].Artifact != "works" {
		t.Fatalf("refreshed catalog matches: %+v, %v", matches, err)
	}

	// Model power loss after the filesystem rename, before the search index
	// advanced. Restart without either scanner or an installed database.
	key := fmt.Sprintf("%064x", 1)
	if _, err := c.db.ExecContext(t.Context(), "INSERT INTO scan_refresh_pending VALUES(?, ?)", index.BundleID, key); err != nil {
		t.Fatal(err)
	}
	now := `{"matches":[{"vulnerability":{"id":"CVE-2026-9876","severity":"High"}}]}`
	canonical := filepath.Join(root, key, "grype.json")
	if err := writeBytesAtomic(canonical, []byte(now), 0o600); err != nil {
		t.Fatal(err)
	}
	s.closeSecurityCatalog()
	cfg := s.cfg
	cfg.ScanArtifacts = false
	restarted, err := NewHighServer(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.closeSecurityCatalog)
	t.Setenv("PATH", t.TempDir())
	var resumed scanWorkerCursor
	resumed.advance(t.Context(), restarted)
	c, err = restarted.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	matches, err = c.search(t.Context(), "CVE-2026-9876", 10, 0)
	if err != nil || len(matches) != 1 || matches[0].Key != key {
		t.Fatalf("index repair did not recover canonical findings: %+v, %v", matches, err)
	}
	wantScanBytes(t, filepath.Join(root, key, "history", sha256Hex([]byte(now))+".json"), now)
	if left, err := c.pendingScanRevisions(t.Context(), "", ""); err != nil || len(left) != 0 {
		t.Fatalf("recovered journal has pending jobs: %v, %v", left, err)
	}
}
