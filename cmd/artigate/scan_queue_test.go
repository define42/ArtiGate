package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScanSnapshotVerifiedInputs(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	s.cfg.ScanArtifacts = true
	staging := t.TempDir()
	f := ManifestFile{Path: "uploads/pkg/a", Size: 3, SHA256: sha256Hex([]byte("one"))}
	prior := ManifestFile{Path: "example.com/mod/@v/v1.0.0.zip", Size: 3, SHA256: sha256Hex([]byte("two")), Prior: true}
	module := ManifestMod{Files: map[string]ManifestFile{"zip": prior}}
	m := BundleManifest{BundleID: bundleIDFor(streamGo, 1), Sequence: 1, Files: []ManifestFile{f, prior}, Modules: []ManifestMod{module}}
	src := filepath.Join(staging, f.Path)
	goSrc := filepath.Join(s.goModuleDir(), prior.Path)
	for name, contents := range map[string]string{src: "one", goSrc: "two"} {
		mustMkdir(t, filepath.Dir(name))
		writeFile(t, name, []byte(contents))
	}
	if err := s.enqueueScan(staging, m); err != nil {
		t.Fatal(err)
	}
	writeFile(t, src, []byte("new"))
	job := filepath.Join(s.cfg.Root, "scan-queue", m.BundleID)
	for rel, want := range map[string]string{f.Path: "one", "go/" + prior.Path: "two"} {
		got, err := os.ReadFile(filepath.Join(job, "files", rel))
		if err != nil || string(got) != want {
			t.Errorf("snapshot %s: got %q, err %v", rel, got, err)
		}
	}

	// Reject an equal-size prior file with a different digest on disk.
	writeFile(t, goSrc, []byte("bad"))
	writeFile(t, src, []byte("one"))
	if err := s.enqueueScan(staging, m); err == nil {
		t.Fatal("snapshot accepted mismatched prior file")
	}
	if !fileExists(filepath.Join(job, "manifest.json")) {
		t.Fatal("unsuccessful retry dropped pending scan")
	}
	abandoned := filepath.Join(filepath.Dir(job), "."+m.BundleID+".pending")
	mustMkdir(t, abandoned)
	writeFile(t, filepath.Join(abandoned, "leftover"), []byte("incomplete"))
	m.Part = &BundlePartInfo{Index: 1, Count: 2}
	if err := s.enqueueScan(staging, m); err != nil || dirExists(job) || dirExists(abandoned) {
		t.Fatalf("content-part replay left an obsolete job: %v", err)
	}
}

func TestScanWorkerProcessesOnlyCommittedJobs(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	s.cfg.ScanArtifacts = true
	queue := filepath.Join(s.cfg.Root, "scan-queue")
	stage := t.TempDir()
	for seq := int64(1); seq <= 3; seq++ {
		m := BundleManifest{BundleID: bundleIDFor(streamGo, seq), Sequence: seq}
		if err := s.enqueueScan(stage, m); err != nil {
			t.Fatal(err)
		}
	}
	// A corrupt first job must not stall later, independently scanned bundles.
	first := filepath.Join(queue, bundleIDFor(streamGo, 1), "manifest.json")
	writeFile(t, first, []byte("invalid json"))
	s.state.Imported = map[string]int64{streamGo: 2}
	s.processScanQueue(t.Context())
	if !fileExists(first) || !dirExists(filepath.Join(queue, bundleIDFor(streamGo, 3))) {
		t.Fatal("failed or uncommitted scan job was lost")
	}
	id := bundleIDFor(streamGo, 2)
	if dirExists(filepath.Join(queue, id)) || !fileExists(filepath.Join(s.cfg.Root, "scan-reports", id, "index.json")) {
		t.Fatal("committed scan did not publish reports and release the snapshot")
	}
}

// Drain one sweep in tests that explicitly control when initial jobs run.
func (s *HighServer) processScanQueue(ctx context.Context) {
	var cursor scanWorkerCursor
	for cursor.initialJobs(ctx, s) {
	}
}

func TestScanJobResume(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	id := bundleIDFor(streamGo, 1)
	job := filepath.Join(s.cfg.Root, "scan-queue", id)
	files := filepath.Join(job, "files")
	mustMkdir(t, files)
	writeFile(t, filepath.Join(files, "payload"), []byte("original"))
	process := func() error { return s.processScanJob(t.Context(), job) }
	if err := process(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("job without a manifest: %v", err)
	}
	writeFile(t, filepath.Join(job, "manifest.json"), []byte(`{"bundle_id":"go-bundle-000002"}`))
	if err := process(); err == nil || !dirExists(files) {
		t.Fatalf("mismatched manifest: %v", err)
	}

	// Once the inventory is durable, the worker can discard the source.
	// Retrying without a database must retain the saved inventory.
	writeFile(t, filepath.Join(job, "manifest.json"), []byte(`{"bundle_id":"go-bundle-000001"}`))
	inventory := filepath.Join(job, "inventory.json")
	saved := `[{"artifact":"payload","sha256":"` + sha256Hex([]byte("original")) + `"}]`
	writeFile(t, inventory, []byte(saved))
	for range 2 {
		if err := process(); !errors.Is(err, errScanAwaitingDB) || dirExists(files) {
			t.Fatalf("waiting for database: %v", err)
		}
		wantScanBytes(t, inventory, saved)
	}

	// A missing SBOM must preserve the queue entry until it can be recovered.
	s.setScanDBStatus(scanSecurityStatus{Known: true})
	if err := process(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("matching missing SBOM: %v", err)
	}
	wantScanBytes(t, inventory, saved)
	s.setScanDBStatus(scanSecurityStatus{})

	// A crash can leave a published report and an unretired queue entry.
	// Complete that retirement without replacing the report.
	root := filepath.Join(s.cfg.Root, "scan-reports", id)
	mustMkdir(t, root)
	index := filepath.Join(root, "index.json")
	const published = `{"bundle_id":"go-bundle-000001","artifacts":[]}`
	writeFile(t, index, []byte(published))
	if err := process(); err != nil || dirExists(job) {
		t.Fatalf("retire published report: %v", err)
	}
	wantScanBytes(t, index, published)
}

func TestScanWorkerRestart(t *testing.T) {
	s := newTestHighServer(t, nil)
	s.cfg.ScanArtifacts = true
	t.Setenv("PATH", t.TempDir()) // Simulate a missing local Grype installation.
	queue := filepath.Join(s.cfg.Root, "scan-queue")
	for i := 1; i <= scanWorkerBatch; i++ {
		mustMkdir(t, filepath.Join(queue, bundleIDFor(streamGo, int64(i))+".retired"))
	}
	other := filepath.Join(queue, "readme")
	writeFile(t, other, []byte("keep"))
	if _, err := s.securityCatalog(); err != nil {
		t.Fatal(err)
	}
	stop := s.startArtifactSecurity(t.Context())
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !s.securityStatus().Checked.IsZero() && !dirExists(filepath.Join(queue, bundleIDFor(streamGo, scanWorkerBatch)+".retired")) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	if st := s.securityStatus(); st.Checked.IsZero() || st.Known || s.security.catalog != nil {
		t.Fatalf("worker stopped with invalid status or open catalog: %+v", st)
	}
	if entries, err := os.ReadDir(queue); err != nil || len(entries) != 1 || entries[0].Name() != "readme" {
		t.Fatalf("unexpected queue after restart: %v, %v", entries, err)
	}
}

func TestScanInvalidInputs(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	id := bundleIDFor(streamGo, 1)
	job := filepath.Join(s.cfg.Root, "scan-queue", id)
	files := filepath.Join(job, "files")
	mustMkdir(t, files)
	for _, m := range []BundleManifest{
		{Files: []ManifestFile{{Path: "uploads/broken", SHA256: "invalid"}}},
		{HuggingFace: &HFManifest{Repos: []HFRepo{{Files: []HFRepoFile{{Path: "weights", SHA256: sha256Hex(nil)}}}}}},
		{Containers: &ContainerManifest{Repos: []ContainerRepo{{Images: []ContainerImage{{Digest: "sha256:" + sha256Hex(nil)}}}}}},
	} {
		m.BundleID = id
		if err := writeJSONAtomic(filepath.Join(job, "manifest.json"), m, 0o600); err != nil {
			t.Fatal(err)
		}
		err := s.processScanJob(t.Context(), job)
		if err == nil || errors.Is(err, errScanAwaitingDB) || !dirExists(files) || fileExists(filepath.Join(job, "inventory.json")) ||
			fileExists(filepath.Join(s.cfg.Root, "scan-reports", id, "index.json")) {
			t.Fatalf("incomplete inventory advanced: %+v, %v", m, err)
		}
	}
}
