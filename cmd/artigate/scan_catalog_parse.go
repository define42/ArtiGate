package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type catalogPackageRecord struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	PURL    string `json:"purl"`
}

type catalogMatchRecord struct {
	Artifact      catalogPackageRecord `json:"artifact"`
	Vulnerability struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Fix      struct {
			Versions []string `json:"versions"`
		} `json:"fix"`
	} `json:"vulnerability"`
	Related []struct {
		ID string `json:"id"`
	} `json:"relatedVulnerabilities"`
}

func parseCatalogReports(ctx context.Context, tx *sql.Tx, reportID int64, root *os.Root, key string, entry artifactScanReport) error {
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO scan_packages(report_id,name,version,type,purl) VALUES(?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	var primaryFound bool
	var distro catalogDistro
	packages := func(d *json.Decoder) error {
		return readCatalogArray(d, func(p catalogPackageRecord) error {
			primaryFound = primaryFound || entry.Context.matchesPackage(p)
			_, err := stmt.ExecContext(ctx, reportID, p.Name, p.Version, p.Type, p.PURL)
			return err
		})
	}
	err = readCatalogObject(ctx, root, filepath.Join(key, "sbom.syft.json"), "artifacts", map[string]func(*json.Decoder) error{
		"artifacts": packages,
		"distro":    func(d *json.Decoder) error { return d.Decode(&distro) },
	})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO scan_coverage(report_id,summary) VALUES(?,?)",
		reportID, entry.Context.coverage(entry.Artifact, primaryFound, distro)); err != nil {
		return err
	}
	return parseCatalogGrype(ctx, tx, reportID, root, key)
}

func parseCatalogGrype(ctx context.Context, tx *sql.Tx, reportID int64, root *os.Root, key string) error {
	match, err := tx.PrepareContext(ctx, `INSERT INTO scan_matches(report_id,vuln,severity,component,installed,fixed) VALUES(?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer match.Close()
	alias, err := tx.PrepareContext(ctx, `INSERT INTO scan_aliases(match_id,alias) VALUES(?,?) ON CONFLICT(match_id,alias) DO NOTHING`)
	if err != nil {
		return err
	}
	defer alias.Close()
	return readCatalogObject(ctx, root, filepath.Join(key, "grype.json"), "matches", map[string]func(*json.Decoder) error{
		"matches": func(d *json.Decoder) error {
			return readCatalogArray(d, func(m catalogMatchRecord) error {
				return m.insert(ctx, reportID, match, alias)
			})
		},
		"descriptor": func(d *json.Decoder) error { return setCatalogProvenance(ctx, d, tx, reportID) },
	})
}

func (m catalogMatchRecord) insert(ctx context.Context, reportID int64, match, alias *sql.Stmt) error {
	v := m.Vulnerability
	if v.Fix.Versions == nil {
		v.Fix.Versions = []string{}
	}
	fixed, err := json.Marshal(v.Fix.Versions)
	if err != nil {
		return err
	}
	res, err := match.ExecContext(ctx, reportID, v.ID, v.Severity, m.Artifact.Name, m.Artifact.Version, string(fixed))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	for _, a := range m.Related {
		if a.ID == "" {
			continue
		}
		if _, err := alias.ExecContext(ctx, id, a.ID); err != nil {
			return err
		}
	}
	return nil
}

type grypeProvenance struct {
	scanDBStatus

	Timestamp string
}

func (p *grypeProvenance) DBTime() int64 {
	build, err := p.build()
	if err != nil {
		return 0
	}
	return build.Built.UnixNano()
}

func (p *grypeProvenance) read(d *json.Decoder) error {
	var descriptor struct {
		Timestamp string `json:"timestamp"`
		DB        struct {
			Status scanDBStatus `json:"status"`
		} `json:"db"`
	}
	if err := d.Decode(&descriptor); err != nil {
		return err
	}
	p.Timestamp = descriptor.Timestamp
	p.scanDBStatus = descriptor.DB.Status
	return nil
}

func readCatalogGrypeProvenance(ctx context.Context, root *os.Root, path string) (grypeProvenance, error) {
	var p grypeProvenance
	err := readCatalogObject(ctx, root, path, "matches", map[string]func(*json.Decoder) error{"descriptor": p.read, "matches": skipScanArray})
	return p, err
}

func setCatalogProvenance(ctx context.Context, d *json.Decoder, tx *sql.Tx, reportID int64) error {
	var p grypeProvenance
	if err := p.read(d); err != nil {
		return err
	}
	dbTime := p.DBTime()
	if dbTime == 0 {
		p.Built, p.Schema = "", ""
	}
	var timestamp, epoch any
	if t, err := time.Parse(time.RFC3339Nano, p.Timestamp); err == nil && !t.IsZero() {
		timestamp, epoch = p.Timestamp, t.UnixNano()
	}
	_, err := tx.ExecContext(ctx, `UPDATE scan_artifacts SET db_built=?, db_schema=?, db_time=?,
		scanned_at=COALESCE(?,scanned_at), scan_time=COALESCE(?,scan_time) WHERE id=?`,
		p.Built, p.Schema, dbTime, timestamp, epoch, reportID)
	return err
}

// Read each package or finding individually so the index can be populated in
// one transaction without loading the complete report in memory.
func readCatalogArray[T any](d *json.Decoder, consume func(T) error) error {
	if _, err := beginContainerIntegrityJSON(d, '[', false); err != nil {
		return err
	}
	for d.More() {
		var item T
		if err := d.Decode(&item); err != nil {
			return err
		}
		if err := consume(item); err != nil {
			return err
		}
	}
	return endContainerIntegrityJSON(d, ']')
}

func readCatalogObject(ctx context.Context, root *os.Root, file, required string, fields map[string]func(*json.Decoder) error) error {
	f, err := root.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(containerIntegrityReader{ctx: ctx, reader: f})
	d.UseNumber()
	if _, err := beginContainerIntegrityJSON(d, '{', false); err != nil {
		return err
	}
	seen := make(map[string]bool)
	for d.More() {
		key, err := containerIntegrityUniqueJSONKey(d, seen)
		if err != nil {
			return err
		}
		read := fields[key]
		if read == nil {
			read = skipContainerIntegrityJSON
		}
		if err := read(d); err != nil {
			return fmt.Errorf("%s %s: %w", file, key, err)
		}
	}
	if !seen[required] {
		return fmt.Errorf("%s: missing %s array", file, required)
	}
	if err := endContainerIntegrityJSON(d, '}'); err != nil {
		return err
	}
	return finishContainerIntegrityJSON(d)
}
