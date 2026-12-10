package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
