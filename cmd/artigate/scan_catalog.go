package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type scanCatalog struct {
	db      *sql.DB
	reports string
}

type scanCatalogArtifact struct {
	BundleID, Key, Artifact, SHA256, SBOM, Vulnerabilities string
	ScannedAt, DBBuilt, DBSchema                           string
	Coverage                                               string
	Components, Findings                                   int
	Critical, High, Medium, Low, Negligible, Unknown       int
}

type scanCatalogDetail struct {
	scanCatalogArtifact

	Packages []scanCatalogPackage
	Matches  []scanCatalogFinding
}

type scanCatalogPackage struct {
	Name, Version, Type, PURL string
}

type scanCatalogFinding struct {
	ID, Severity, Component, Installed string
	Aliases, Fixed                     []string
}

// All catalog data is derived from committed reports. A marker and every
// subject in its bundle appear together, or a later reconciliation retries.
const scanCatalogSchema = `
CREATE TABLE IF NOT EXISTS scan_refresh_pending (bundle TEXT NOT NULL, key TEXT NOT NULL, PRIMARY KEY(bundle,key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scan_bundles (bundle TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scan_artifacts (
 id INTEGER PRIMARY KEY, bundle TEXT NOT NULL, key TEXT NOT NULL,
 artifact TEXT NOT NULL, sha TEXT NOT NULL, scanned_at TEXT NOT NULL, scan_time INTEGER NOT NULL,
 db_built TEXT NOT NULL DEFAULT '', db_schema TEXT NOT NULL DEFAULT '', db_time INTEGER NOT NULL DEFAULT 0,
 components INTEGER NOT NULL DEFAULT 0, findings INTEGER NOT NULL DEFAULT 0,
 critical INTEGER NOT NULL DEFAULT 0, high INTEGER NOT NULL DEFAULT 0, medium INTEGER NOT NULL DEFAULT 0,
 low INTEGER NOT NULL DEFAULT 0, negligible INTEGER NOT NULL DEFAULT 0, unknown INTEGER NOT NULL DEFAULT 0,
 UNIQUE(bundle,key));
CREATE INDEX IF NOT EXISTS scan_artifact_sha ON scan_artifacts(sha,scan_time DESC,id DESC);
CREATE INDEX IF NOT EXISTS scan_artifact_subject ON scan_artifacts(artifact,scan_time DESC,id DESC);
CREATE INDEX IF NOT EXISTS scan_artifact_recent ON scan_artifacts(scan_time DESC,id DESC);
CREATE INDEX IF NOT EXISTS scan_artifact_db_time ON scan_artifacts(db_time,db_schema);
CREATE TABLE IF NOT EXISTS scan_coverage (
 report_id INTEGER PRIMARY KEY REFERENCES scan_artifacts(id) ON DELETE CASCADE, summary TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scan_packages (report_id INTEGER NOT NULL,name TEXT NOT NULL,
 version TEXT NOT NULL,type TEXT NOT NULL,purl TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS scan_package_report ON scan_packages(report_id,name,version);
CREATE TABLE IF NOT EXISTS scan_matches (
 id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL,vuln TEXT NOT NULL COLLATE NOCASE,
 severity TEXT NOT NULL COLLATE NOCASE, component TEXT NOT NULL,installed TEXT NOT NULL,fixed TEXT NOT NULL,
 rank INTEGER GENERATED ALWAYS AS (CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1
 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'negligible' THEN 4 ELSE 5 END) VIRTUAL);
CREATE INDEX IF NOT EXISTS scan_match_report ON scan_matches(report_id,rank,vuln);
CREATE INDEX IF NOT EXISTS scan_match_vuln ON scan_matches(vuln,report_id);
CREATE TABLE IF NOT EXISTS scan_aliases (match_id INTEGER NOT NULL REFERENCES scan_matches(id) ON DELETE CASCADE,
 alias TEXT NOT NULL COLLATE NOCASE, PRIMARY KEY(match_id,alias)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS scan_alias_vuln ON scan_aliases(alias,match_id);
CREATE VIRTUAL TABLE IF NOT EXISTS scan_search USING fts5(text, report_id UNINDEXED);
`

func openScanCatalog(root string) (*scanCatalog, error) {
	file, err := filepath.Abs(filepath.Join(root, "scan-catalog.sqlite"))
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(file)}
	opts := url.Values{"_pragma": {"busy_timeout(10000)", "foreign_keys(1)"}}
	dsn.RawQuery = opts.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	if _, err := db.Exec("PRAGMA journal_mode=WAL;" + scanCatalogSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize scan catalog: %w", err)
	}
	return &scanCatalog{db: db, reports: filepath.Join(root, "scan-reports")}, nil
}

func (c *scanCatalog) Close() error { return c.db.Close() }

func (c *scanCatalog) openBundle(bundleID string) (*os.Root, error) {
	if !validScanBundleID(bundleID) {
		return nil, errors.New("invalid scan bundle ID")
	}
	reports, err := os.OpenRoot(c.reports)
	if err != nil {
		return nil, err
	}
	defer reports.Close()
	return reports.OpenRoot(bundleID)
}

func (c *scanCatalog) indexBundle(ctx context.Context, bundleID string) error {
	var exists bool
	if err := c.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scan_bundles WHERE bundle=?)", bundleID).Scan(&exists); err != nil || exists {
		return err
	}
	root, err := c.openBundle(bundleID)
	if err != nil {
		return err
	}
	defer root.Close()
	index, err := readCatalogIndex(ctx, root, bundleID)
	if err != nil {
		return err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO scan_bundles(bundle) VALUES(?)", bundleID)
	if err != nil {
		return err
	}
	created, err := result.RowsAffected()
	if err != nil || created == 0 {
		return err
	}
	seen := make(map[artifactScanReport]bool)
	for _, entry := range index.Artifacts {
		if seen[entry] {
			continue // A bundle can repeat the same image reference.
		}
		seen[entry] = true
		if err := indexCatalogArtifact(ctx, tx, root, index, entry); err != nil {
			return fmt.Errorf("index %s/%s: %w", bundleID, entry.Artifact, err)
		}
	}
	return tx.Commit()
}

func readCatalogIndex(ctx context.Context, root *os.Root, id string) (bundleScanIndex, error) {
	var index bundleScanIndex
	file, err := root.Open("index.json")
	if err != nil {
		return index, err
	}
	defer file.Close()
	if err := json.NewDecoder(containerIntegrityReader{ctx: ctx, reader: file}).Decode(&index); err != nil {
		return index, err
	}
	if index.BundleID != id {
		return index, errors.New("scan index has a different bundle ID")
	}
	return index, nil
}

func indexCatalogArtifact(ctx context.Context, tx *sql.Tx, root *os.Root, index bundleScanIndex, entry artifactScanReport) error {
	relative, ok := strings.CutPrefix(entry.SBOM, "/reports/"+index.BundleID+"/")
	key, leaf, _ := strings.Cut(relative, "/")
	if !ok || !recoveryValidDigest(key) || leaf != "sbom.syft.json" || !recoveryValidDigest(entry.SHA256) ||
		entry.Vulnerabilities != "/reports/"+index.BundleID+"/"+key+"/grype.json" {
		return errors.New("invalid scan report reference")
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO scan_artifacts(bundle,key,artifact,sha,scanned_at,scan_time)
VALUES(?,?,?,?,?,?)`, index.BundleID, key, entry.Artifact, entry.SHA256, index.Completed.UTC().Format(time.RFC3339Nano), index.Completed.UnixNano())
	if err != nil {
		return err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return err
	}
	if err := parseCatalogReports(ctx, tx, id, root, key, entry); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO scan_search(text,report_id) VALUES(?,?)`,
		entry.Artifact+" "+index.BundleID+" "+entry.SHA256, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO scan_search(text,report_id)
 SELECT name||' '||version||' '||purl,report_id FROM scan_packages WHERE report_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE scan_artifacts SET components=(SELECT COUNT(*) FROM scan_packages WHERE report_id=?) WHERE id=?`, id, id); err != nil {
		return err
	}
	return countCatalogFindings(ctx, tx, id)
}

func countCatalogFindings(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE scan_artifacts SET (findings,critical,high,medium,low,negligible,unknown)=(
SELECT count(*), count(*) FILTER(WHERE rank=0), count(*) FILTER(WHERE rank=1), count(*) FILTER(WHERE rank=2),
count(*) FILTER(WHERE rank=3), count(*) FILTER(WHERE rank=4), count(*) FILTER(WHERE rank=5)
FROM scan_matches WHERE report_id=?) WHERE id=?`, id, id)
	return err
}

func (c *scanCatalog) refreshSubject(ctx context.Context, bundleID, key string) error {
	if !recoveryValidDigest(key) {
		return errors.New("invalid scan report key")
	}
	root, err := c.openBundle(bundleID)
	if err != nil {
		return err
	}
	defer root.Close()
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Take the writer lock before reading. A concurrent refresh cannot
	// replace matches between determining the subject and reindexing it.
	if _, err := tx.ExecContext(ctx, `DELETE FROM scan_matches WHERE report_id=(SELECT id FROM scan_artifacts WHERE bundle=? AND key=?)`, bundleID, key); err != nil {
		return err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, "SELECT id FROM scan_artifacts WHERE bundle=? AND key=?", bundleID, key).Scan(&id); err != nil {
		return err
	}
	if err := parseCatalogGrype(ctx, tx, id, root, key); err != nil {
		return err
	}
	if err := countCatalogFindings(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}
