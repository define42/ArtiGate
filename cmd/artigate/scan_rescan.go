package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const scanWorkerBatch = 4

type scanWorkerCursor struct {
	job     string
	stale   scanSubjectCursor
	pending scanSubjectCursor
}

type scanSubjectCursor struct {
	bundle, key string
}

func (cursor *scanWorkerCursor) advance(ctx context.Context, s *HighServer) bool {
	var build scanDBBuild
	more := false
	if s.cfg.ScanArtifacts {
		more = cursor.initialJobs(ctx, s)
		// Read the independently monitored DB after processing imports: it
		// may have changed while a large bundle was being inventoried.
		if status := s.securityStatus(); status.Known {
			build = status.Database
		}
	}
	if ctx.Err() != nil || !dirExists(filepath.Join(s.cfg.Root, "scan-reports")) {
		return more
	}
	catalog, err := s.securityCatalog()
	if err != nil {
		log.Printf("open artifact scan catalog: %v", err)
		return more
	}
	if err := s.reconcileScanCatalog(ctx, catalog); err != nil {
		// Other bundles may already be indexed and eligible for rescanning.
		log.Printf("reconcile artifact scan catalog: %v", err)
	}
	more = cursor.repairPending(ctx, s, catalog) || more
	if build.Built.IsZero() {
		return more
	}
	return cursor.staleBatch(ctx, s, catalog, build) || more
}

func (cursor *scanWorkerCursor) initialJobs(ctx context.Context, s *HighServer) bool {
	queue := filepath.Join(s.cfg.Root, "scan-queue")
	entries, err := os.ReadDir(queue)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("read artifact scan queue: %v", err)
	}
	start := sort.Search(len(entries), func(i int) bool { return entries[i].Name() > cursor.job })
	end := min(start+scanWorkerBatch, len(entries))
	for _, e := range entries[start:end] {
		if ctx.Err() != nil {
			return false
		}
		cursor.job = e.Name()
		s.processScanEntry(ctx, queue, e)
	}
	if end == len(entries) {
		cursor.job = ""
		return false
	}
	return true
}

func (cursor *scanWorkerCursor) staleBatch(ctx context.Context, s *HighServer, c *scanCatalog, target scanDBBuild) bool {
	rows, err := c.staleSubjects(ctx, target, cursor.stale.bundle, cursor.stale.key, scanWorkerBatch+1)
	if err != nil {
		log.Printf("list outdated Grype reports: %v", err)
		return false
	}
	return cursor.stale.visit(ctx, rows, func(row scanCatalogArtifact) error {
		return s.refreshScanCatalogSubject(ctx, c, row, target)
	})
}

func (s *HighServer) refreshScanCatalogSubject(ctx context.Context, c *scanCatalog, row scanCatalogArtifact, target scanDBBuild) error {
	if !validScanBundleID(row.BundleID) || !recoveryValidDigest(row.Key) {
		return errors.New("invalid subject in scan catalog")
	}
	dir := filepath.Join(s.cfg.Root, "scan-reports", row.BundleID, row.Key)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	journal := func() error {
		_, err := c.db.ExecContext(ctx, "INSERT OR IGNORE INTO scan_refresh_pending(bundle,key) VALUES(?,?)", row.BundleID, row.Key)
		return err
	}
	if err := refreshScanSubject(ctx, dir, target, journal); err != nil {
		return err
	}
	// Filesystem publication precedes the index transaction. If a crash
	// intervenes, the old row comes back here; reading the canonical build
	// avoids rerunning Grype and lets just the index transaction retry.
	return c.indexScanRevision(ctx, row.BundleID, row.Key)
}

// A journal entry records the filesystem/index transaction boundary. A
// startup with a missing or rolled-back DB can still repair the index and
// history from the canonical file, without invoking either scanner.
func (cursor *scanWorkerCursor) repairPending(ctx context.Context, s *HighServer, c *scanCatalog) bool {
	pending, err := c.pendingScanRevisions(ctx, cursor.pending.bundle, cursor.pending.key)
	if err != nil {
		log.Printf("read scan publication journal: %v", err)
		return false
	}
	return cursor.pending.visit(ctx, pending, func(row scanCatalogArtifact) error {
		return s.repairScanRevision(ctx, c, row)
	})
}

// Advance past failures: the record remains in the journal or stale query for
// the next sweep. The extra row indicates that another page is ready now.
func (cursor *scanSubjectCursor) visit(ctx context.Context, rows []scanCatalogArtifact, work func(scanCatalogArtifact) error) bool {
	for _, row := range rows[:min(len(rows), scanWorkerBatch)] {
		if ctx.Err() != nil {
			return false
		}
		cursor.bundle, cursor.key = row.BundleID, row.Key
		if err := work(row); err != nil && ctx.Err() == nil {
			log.Printf("refresh scan %s/%s (will retry): %v", row.BundleID, row.Key, err)
		}
	}
	if len(rows) <= scanWorkerBatch {
		*cursor = scanSubjectCursor{}
		return false
	}
	return true
}

func (c *scanCatalog) pendingScanRevisions(ctx context.Context, afterBundle, afterKey string) ([]scanCatalogArtifact, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT bundle,key FROM scan_refresh_pending
WHERE (bundle,key)>(?,?) ORDER BY bundle,key LIMIT ?`, afterBundle, afterKey, scanWorkerBatch+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []scanCatalogArtifact
	for rows.Next() {
		var row scanCatalogArtifact
		if err := rows.Scan(&row.BundleID, &row.Key); err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func (s *HighServer) repairScanRevision(ctx context.Context, c *scanCatalog, row scanCatalogArtifact) error {
	if !validScanBundleID(row.BundleID) || !recoveryValidDigest(row.Key) {
		return errors.New("invalid subject in scan publication journal")
	}
	dir := filepath.Join(s.cfg.Root, "scan-reports", row.BundleID, row.Key)
	if err := archiveScanReport(ctx, dir, filepath.Join(dir, "grype.json")); err != nil {
		return err
	}
	return c.indexScanRevision(ctx, row.BundleID, row.Key)
}

func (c *scanCatalog) indexScanRevision(ctx context.Context, bundleID, key string) error {
	if err := c.refreshSubject(ctx, bundleID, key); err != nil {
		return err
	}
	_, err := c.db.ExecContext(ctx, `DELETE FROM scan_refresh_pending WHERE bundle=? AND key=?`, bundleID, key)
	return err
}

// refreshScanSubject keeps the prior report available until a complete scan
// of the saved SBOM names the requested database build (or a newer one).
func refreshScanSubject(ctx context.Context, dir string, target scanDBBuild, beforePublish func() error) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	canonical := filepath.Join(dir, "grype.json")
	current, err := readCatalogGrypeProvenance(ctx, root, "grype.json")
	if err != nil {
		return err
	}
	if err := archiveScanReport(ctx, dir, canonical); err != nil {
		return err
	}
	if scanBuildReached(current, target) {
		return fsyncDir(dir)
	}
	// The single worker owns this private directory. Reuse its name so
	// interrupted scans cannot leave an accumulating set of scratch files.
	temp := filepath.Join(dir, ".rescan")
	if err := os.RemoveAll(temp); err != nil {
		return err
	}
	if err := os.Mkdir(temp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	candidate := filepath.Join(temp, "grype.json")
	if err := runGrypeReport(ctx, filepath.Join(dir, "sbom.syft.json"), candidate); err != nil {
		return err
	}
	actual, err := readCatalogGrypeProvenance(ctx, root, filepath.Join(".rescan", "grype.json"))
	if err != nil {
		return err
	}
	if !scanBuildReached(actual, target) {
		return fmt.Errorf("generated report did not use database %s built %s or newer", target.Schema, target.Built.Format(time.RFC3339))
	}
	if err := beforePublish(); err != nil {
		return err
	}
	if err := os.Rename(candidate, canonical); err != nil {
		return err
	}
	// The pending journal entry survives a crash here, even if the DB is
	// rolled back or scanning is disabled before the service restarts.
	return archiveScanReport(ctx, dir, canonical)
}

func scanBuildReached(report grypeProvenance, want scanDBBuild) bool {
	built := report.DBTime()
	return built != 0 && (built > want.Built.UnixNano() || (built == want.Built.UnixNano() && report.Schema == want.Schema))
}

// Archive immutable revisions by their exact published bytes. Both source
// files are synced by the scanner before this call, and later reports are
// published by rename, so hard-linked revisions retain their original bytes.
func archiveScanReport(ctx context.Context, dir, report string) error {
	f, err := os.Open(report)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, containerIntegrityReader{ctx: ctx, reader: f}); err != nil {
		return err
	}
	history := filepath.Join(dir, "history")
	if err := os.MkdirAll(history, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(history, hex.EncodeToString(h.Sum(nil))+".json")
	if err := os.Link(report, dst); err != nil && !errors.Is(err, os.ErrExist) {
		if err := copyFileAtomicContent(report, dst, 0o600); err != nil {
			return err
		}
	}
	return syncDirectories(fsyncDir, history)
}
