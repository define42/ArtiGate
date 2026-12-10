package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

const catalogArtifactColumns = `bundle,key,artifact,sha,scanned_at,db_built,db_schema,components,findings,
critical,high,medium,low,negligible,unknown,
COALESCE((SELECT summary FROM scan_coverage WHERE report_id=scan_artifacts.id),'')`

func readCatalogArtifact(row interface{ Scan(...any) error }) (scanCatalogArtifact, error) {
	var a scanCatalogArtifact
	err := row.Scan(&a.BundleID, &a.Key, &a.Artifact, &a.SHA256, &a.ScannedAt, &a.DBBuilt, &a.DBSchema, &a.Components,
		&a.Findings, &a.Critical, &a.High, &a.Medium, &a.Low, &a.Negligible, &a.Unknown, &a.Coverage)
	if a.Coverage == "" {
		a.Coverage = (scanArtifactContext{}).coverage(a.Artifact, false, catalogDistro{})
	}
	base := "/reports/" + a.BundleID + "/" + a.Key + "/"
	a.SBOM, a.Vulnerabilities = base+"sbom.syft.json", base+"grype.json"
	return a, err
}

func (c *scanCatalog) list(ctx context.Context, clause, order string, args []any, limit, offset int) ([]scanCatalogArtifact, error) {
	limit = min(max(limit, 1), 500)
	args = append(args, limit, max(offset, 0))
	rows, err := c.db.QueryContext(ctx, "SELECT "+catalogArtifactColumns+" FROM scan_artifacts "+clause+" ORDER BY "+order+" LIMIT ? OFFSET ?", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scanCatalogArtifact
	for rows.Next() {
		a, err := readCatalogArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func catalogDigest(query string) string {
	return strings.TrimPrefix(strings.ToLower(query), "sha256:")
}

func (c *scanCatalog) search(ctx context.Context, query string, limit, offset int) ([]scanCatalogArtifact, error) {
	query = strings.TrimSpace(query)
	if digest := catalogDigest(query); recoveryValidDigest(digest) {
		return c.lookup(ctx, "", digest, limit, offset)
	}
	if query == "" {
		return c.list(ctx, "", "scan_time DESC,id DESC", nil, limit, offset)
	}
	const advisories = `SELECT report_id FROM scan_matches WHERE vuln=?
UNION SELECT m.report_id FROM scan_aliases a JOIN scan_matches m ON m.id=a.match_id WHERE a.alias=?`
	if advisory := securityAdvisory(query); advisory != "" {
		return c.list(ctx, "WHERE id IN ("+advisories+")", "scan_time DESC,id DESC", []any{advisory, advisory}, limit, offset)
	}
	// Quote user input as a literal phrase. The FTS tokenizer treats package
	// separators such as @, / and . as word boundaries. Advisory identifiers
	// outside the CVE/GHSA namespaces are also compared by exact equality.
	query = strings.ReplaceAll(query, "\x00", " ")
	phrase := `"` + strings.ReplaceAll(query, `"`, `""`) + `"*`
	const conditions = "WHERE id IN (SELECT report_id FROM scan_search WHERE scan_search MATCH ? UNION " + advisories + ")"
	return c.list(ctx, conditions, "scan_time DESC,id DESC", []any{phrase, query, query}, limit, offset)
}

func (c *scanCatalog) lookup(ctx context.Context, subject, digest string, limit, offset int) ([]scanCatalogArtifact, error) {
	var conditions []string
	var args []any
	if subject != "" {
		conditions = append(conditions, "artifact=?")
		args = append(args, subject)
	}
	if digest != "" {
		conditions = append(conditions, "sha=?")
		args = append(args, catalogDigest(digest))
	}
	if len(conditions) == 0 {
		return nil, nil
	}
	return c.list(ctx, "WHERE "+strings.Join(conditions, " AND "), "scan_time DESC,id DESC", args, limit, offset)
}

func (c *scanCatalog) staleSubjects(ctx context.Context, build scanDBBuild, afterBundle, afterKey string, limit int) ([]scanCatalogArtifact, error) {
	built := build.Built.UnixNano()
	// In the steady state every row can be current. Check the three stale
	// ranges by build index before walking the subject-order cursor. These
	// seeks avoid visiting every artifact on every idle worker tick.
	const hasStale = `SELECT EXISTS(
SELECT 1 FROM scan_artifacts WHERE db_time<?
UNION ALL SELECT 1 FROM scan_artifacts WHERE db_time=? AND db_schema<?
UNION ALL SELECT 1 FROM scan_artifacts WHERE db_time=? AND db_schema>?)`
	var found bool
	if err := c.db.QueryRowContext(ctx, hasStale, built, built, build.Schema, built, build.Schema).Scan(&found); err != nil || !found {
		return nil, err
	}
	const conditions = `WHERE (bundle,key)>(?,?) AND (db_time<? OR (db_time=? AND db_schema<>?))`
	return c.list(ctx, conditions, "bundle,key", []any{afterBundle, afterKey, built, built, build.Schema}, limit, 0)
}

// Read all detail fields from one snapshot even if a background rescan
// replaces its vulnerability matches concurrently.
func (c *scanCatalog) detail(ctx context.Context, bundleID, key string) (scanCatalogDetail, error) {
	return c.detailAdvisory(ctx, bundleID, key, "")
}

func (c *scanCatalog) detailAdvisory(ctx context.Context, bundleID, key, advisory string) (scanCatalogDetail, error) {
	var detail scanCatalogDetail
	tx, err := c.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return detail, err
	}
	defer tx.Rollback()
	row := tx.QueryRowContext(ctx, "SELECT "+catalogArtifactColumns+" FROM scan_artifacts WHERE bundle=? AND key=?", bundleID, key)
	detail.scanCatalogArtifact, err = readCatalogArtifact(row)
	if err != nil {
		return detail, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, "SELECT id FROM scan_artifacts WHERE bundle=? AND key=?", bundleID, key).Scan(&id); err != nil {
		return detail, err
	}
	if err := detail.readPackages(ctx, tx, id); err != nil {
		return detail, err
	}
	if err := detail.readMatches(ctx, tx, id, advisory); err != nil {
		return detail, err
	}
	return detail, tx.Commit()
}

func (d *scanCatalogDetail) readPackages(ctx context.Context, tx *sql.Tx, id int64) error {
	rows, err := tx.QueryContext(ctx, "SELECT name,version,type,purl FROM scan_packages WHERE report_id=? ORDER BY name,version LIMIT 500", id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var p scanCatalogPackage
		if err := rows.Scan(&p.Name, &p.Version, &p.Type, &p.PURL); err != nil {
			return err
		}
		d.Packages = append(d.Packages, p)
	}
	return rows.Err()
}

func (d *scanCatalogDetail) readMatches(ctx context.Context, tx *sql.Tx, id int64, advisory string) error {
	query := `SELECT vuln,severity,component,installed,fixed,
(SELECT json_group_array(alias) FROM scan_aliases WHERE match_id=m.id) FROM scan_matches m WHERE report_id=?`
	args := []any{id}
	if advisory != "" {
		query += " AND (vuln=? OR id IN (SELECT match_id FROM scan_aliases WHERE alias=?))"
		args = append(args, advisory, advisory)
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY rank,vuln,id LIMIT 500", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var m scanCatalogFinding
		var fixed, aliases string
		if err := rows.Scan(&m.ID, &m.Severity, &m.Component, &m.Installed, &fixed, &aliases); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(fixed), &m.Fixed); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(aliases), &m.Aliases); err != nil {
			return err
		}
		d.Matches = append(d.Matches, m)
	}
	return rows.Err()
}
