package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type scanSecurityStatus struct {
	Enabled  bool
	Known    bool
	Database scanDBBuild
	Checked  time.Time
}

func (st scanSecurityStatus) freshness(schema, built string) string {
	switch {
	case !st.Enabled:
		return "Scanning disabled"
	case !st.Known && !st.Database.Built.IsZero():
		return "Database failed validation"
	case !st.Known:
		return "Database unknown"
	}
	last, err := time.Parse(time.RFC3339Nano, built)
	if err != nil || st.Database.Built.After(last) || (st.Database.Built.Equal(last) && st.Database.Schema != schema) {
		return "Rescan pending"
	}
	// A feed rollback must never replace a newer assessment.
	if last.After(st.Database.Built) {
		return "Report uses newer database"
	}
	return "Current"
}

type artifactSecurityState struct {
	mu      sync.Mutex
	catalog *scanCatalog
	status  scanSecurityStatus
	// Only the database monitor probes; the scan worker reads published status.
	monitor scanDBMonitor
	// Only the scan worker accesses this. New bundle directories are renamed
	// atomically into scan-reports. Rescans update the catalog individually.
	indexedDirTime time.Time
}

// Start the catalog worker even when new scans are disabled. Previously
// published reports are still browsable, including on an upgraded high side.
func (s *HighServer) startArtifactSecurity(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	if s.cfg.ScanArtifacts {
		workers.Go(func() { s.monitorScanDB(ctx) })
	}
	workers.Go(func() { s.runScanWorker(ctx) })
	return func() {
		cancel()
		workers.Wait()
		s.closeSecurityCatalog()
	}
}

func (s *HighServer) closeSecurityCatalog() {
	s.security.mu.Lock()
	defer s.security.mu.Unlock()
	if c := s.security.catalog; c != nil {
		if err := c.Close(); err != nil {
			log.Printf("close scan catalog: %v", err)
		}
		s.security.catalog = nil
	}
}

func (s *HighServer) securityCatalog() (*scanCatalog, error) {
	s.security.mu.Lock()
	defer s.security.mu.Unlock()
	if s.security.catalog == nil {
		c, err := openScanCatalog(s.cfg.Root)
		if err != nil {
			return nil, err
		}
		s.security.catalog = c
	}
	return s.security.catalog, nil
}

func (s *HighServer) monitorScanDB(ctx context.Context) {
	for ctx.Err() == nil {
		recoverWorkerPanic("Grype database monitor", func() {
			s.pollScanDB(ctx)
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (s *HighServer) pollScanDB(ctx context.Context) {
	monitor := &s.security.monitor
	if time.Now().Before(monitor.next) && inspectScanDBFiles(monitor.path).equal(monitor.files) {
		return
	}
	if _, err := s.observeScanDB(ctx); err != nil && ctx.Err() == nil {
		log.Printf("observe installed Grype database: %v", err)
	}
}

func (s *HighServer) observeScanDB(ctx context.Context) (scanDBBuild, error) {
	monitor := &s.security.monitor
	before := inspectScanDBFiles(monitor.path)
	now := time.Now().UTC()
	// Withdraw the cached result while validating a change or an expired DB.
	// An unrelated long-running bundle never delays the status monitor.
	s.setScanDBStatus(scanSecurityStatus{Checked: now})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	build, path, err := probeScanDB(ctx)
	if ctx.Err() != nil {
		monitor.next = now.Add(time.Minute)
		return scanDBBuild{}, ctx.Err()
	}
	after := inspectScanDBFiles(path)
	if path != "" && path == monitor.path && !before.equal(after) {
		// An import crossed the probe. Do not associate its result with the
		// new inode. The next tick validates the replacement from scratch.
		monitor.next = time.Time{}
		return scanDBBuild{}, errors.New("Grype database changed during validation")
	}
	status := scanSecurityStatus{Known: err == nil, Database: build, Checked: time.Now().UTC()}
	var invalid *scanDBValidationError
	if errors.As(err, &invalid) {
		status.Database = invalid.Build
	}
	*monitor = scanDBMonitor{path: path, files: after, next: nextScanDBValidation(status.Checked, status)}
	s.setScanDBStatus(status)
	return build, err
}

func (s *HighServer) setScanDBStatus(status scanSecurityStatus) {
	s.security.mu.Lock()
	defer s.security.mu.Unlock()
	s.security.status = status
}

func (s *HighServer) securityStatus() scanSecurityStatus {
	s.security.mu.Lock()
	defer s.security.mu.Unlock()
	status := s.security.status
	status.Enabled = s.cfg.ScanArtifacts
	return status
}

// Reconcile once at startup and when another bundle is published. Only record
// a successful pass, so an unavailable report or a canceled build is retried.
func (s *HighServer) reconcileScanCatalog(ctx context.Context, c *scanCatalog) error {
	root := filepath.Join(s.cfg.Root, "scan-reports")
	info, err := os.Stat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.ModTime().Equal(s.security.indexedDirTime) {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.IsDir() || !validScanBundleID(entry.Name()) {
			continue
		}
		if err := c.indexBundle(ctx, entry.Name()); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("index %s: %w", entry.Name(), err)
		}
	}
	if firstErr == nil {
		s.security.indexedDirTime = info.ModTime()
	}
	return firstErr
}
