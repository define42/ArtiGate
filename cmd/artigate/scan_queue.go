package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// scanFileRel matches the verified file installer's Go-module relocation.
func scanFileRel(f ManifestFile, goFiles map[string]bool) string {
	if goFiles[f.Path] {
		return path.Join(streamGo, f.Path)
	}
	return f.Path
}

// enqueueScan runs under importMu after extraction and before repository
// publication. In particular, regenerated indexes must never replace signed
// input files in a scan. The worker consumes only committed sequence numbers.
func (s *HighServer) enqueueScan(staging string, m BundleManifest) error {
	queue := filepath.Join(s.cfg.Root, "scan-queue")
	job := filepath.Join(queue, m.BundleID)
	pending := filepath.Join(queue, "."+m.BundleID+".pending")
	if !s.cfg.ScanArtifacts || m.Part != nil {
		// A replay may replace a previously queued, uncommitted import.
		if err := purgeScanInputs(pending); err != nil {
			return err
		}
		return discardScanJob(job)
	}
	if err := os.MkdirAll(queue, 0o700); err != nil {
		return err
	}
	if err := os.RemoveAll(pending); err != nil {
		return err
	}
	if err := os.Mkdir(pending, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(pending)
	if err := s.writeScanSnapshot(staging, pending, m); err != nil {
		return err
	}
	if err := discardScanJob(job); err != nil {
		return err
	}
	if err := os.Rename(pending, job); err != nil {
		return err
	}
	return syncDirectories(fsyncDir, queue)
}

func discardScanJob(job string) error {
	if _, err := os.Lstat(job); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	// Remove the visible queue entry in one rename. A crash during recursive
	// deletion must not leave the worker retrying a job without a manifest.
	retired := job + ".retired"
	if err := os.RemoveAll(retired); err != nil {
		return err
	}
	if err := os.Rename(job, retired); err != nil {
		return err
	}
	if err := os.RemoveAll(retired); err != nil {
		return err
	}
	return fsyncDir(filepath.Dir(job))
}

func (s *HighServer) writeScanSnapshot(staging, pending string, m BundleManifest) error {
	goFiles := goBundleFilePaths(m)
	files := filepath.Join(pending, "files")
	if err := os.Mkdir(files, 0o700); err != nil {
		return err
	}
	dirs := []string{files}
	for _, f := range m.Files {
		rel := filepath.FromSlash(scanFileRel(f, goFiles))
		src := filepath.Join(staging, filepath.FromSlash(f.Path))
		if f.Prior {
			src = filepath.Join(s.downloadDir, rel)
		}
		dst := filepath.Join(files, rel)
		if err := snapshotScanFile(src, dst, f); err != nil {
			return fmt.Errorf("snapshot %s: %w", f.Path, err)
		}
		dirs = append(dirs, filepath.Dir(dst))
	}
	if err := syncDirectories(fsyncDir, dirs...); err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeBytesAtomic(filepath.Join(pending, "manifest.json"), b, 0o600)
}

func snapshotScanFile(src, dst string, f ManifestFile) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != f.Size {
		return fmt.Errorf("expected a regular file of %d bytes", f.Size)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	// Copy mutable files so in-place maintenance of the mirror cannot
	// change a queued scan. Immutable files can share the verified inode.
	if !mutableRepoPath(f.Path) && os.Link(src, dst) == nil {
		if !f.Prior { // extractAndVerifyTarGz just hashed this inode.
			return nil
		}
		sum, err := sha256File(dst)
		if err != nil {
			return err
		}
		return checkScanDigest(sum, f)
	}
	return copyScanFile(src, dst, f)
}

func copyScanFile(src, dst string, f ManifestFile) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, hash), in); err != nil {
		return err
	}
	if err := checkScanDigest(hex.EncodeToString(hash.Sum(nil)), f); err != nil {
		return err
	}
	return out.Sync()
}

func checkScanDigest(sum string, f ManifestFile) error {
	if sum != f.SHA256 {
		return fmt.Errorf("SHA-256 mismatch for %s", f.Path)
	}
	return nil
}

func (s *HighServer) runScanWorker(ctx context.Context) {
	var cursor scanWorkerCursor
	for ctx.Err() == nil {
		delay := 30 * time.Second
		recoverWorkerPanic("artifact scan worker", func() {
			if cursor.advance(ctx, s) {
				delay = time.Second
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (s *HighServer) processScanEntry(ctx context.Context, queue string, entry os.DirEntry) {
	id := entry.Name()
	if !entry.IsDir() {
		return
	}
	if base, ok := strings.CutSuffix(id, ".retired"); ok && validScanBundleID(base) {
		if err := os.RemoveAll(filepath.Join(queue, id)); err != nil {
			log.Printf("remove retired artifact scan %s: %v", base, err)
		}
		return
	}
	stream, seq, ok := parseBundleName(id + ".manifest.json")
	if !ok || seq < 1 || id != bundleIDFor(stream, seq) || seq > s.importedSequence(stream) {
		return
	}
	recoverWorkerPanic("artifact scan "+id, func() {
		if err := s.processScanJob(ctx, filepath.Join(queue, id)); err != nil && !errors.Is(err, errScanAwaitingDB) && ctx.Err() == nil {
			log.Printf("artifact scan %s (will retry): %v", id, err)
		}
	})
}

func (s *HighServer) processScanJob(ctx context.Context, job string) error {
	// Fully inventoried jobs can wait for an offline DB import without
	// rereading large manifests, reopening snapshots, or invoking tools.
	if !s.securityStatus().Known && fileExists(filepath.Join(job, "inventory.json")) {
		id := filepath.Base(job)
		if !fileExists(filepath.Join(s.cfg.Root, "scan-reports", id, "index.json")) {
			if err := purgeScanInputs(filepath.Join(job, "files")); err != nil {
				return err
			}
			return errScanAwaitingDB
		}
	}
	var m BundleManifest
	f, err := os.Open(filepath.Join(job, "manifest.json"))
	if err != nil {
		return err
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(&m); err != nil {
		return err
	}
	if m.BundleID != filepath.Base(job) {
		return fmt.Errorf("scan manifest names a different bundle %q", m.BundleID)
	}
	if err := s.generateScanReports(ctx, m, filepath.Join(job, "files")); err != nil {
		return err
	}
	return discardScanJob(job)
}

// Remove an obsolete snapshot while leaving the mirror and SBOMs untouched.
// Sync the inventory entry before deleting the original bytes, including
// when retrying a previous inventory rename whose final directory sync failed.
func purgeScanInputs(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	parent := filepath.Dir(dir)
	if err := fsyncDir(parent); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return fsyncDir(parent)
}
