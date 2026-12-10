package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

type scanDBBuild struct {
	Schema string    `json:"schema"`
	Built  time.Time `json:"built"`
}

// Grype uses the same fields in db status and descriptor.db.status.
type scanDBStatus struct {
	Schema string `json:"schemaVersion,omitempty"`
	Built  string `json:"built,omitempty"`
	Valid  *bool  `json:"valid,omitempty"`
}

// scanDBValidationError identifies an installed build that Grype rejected. It
// may be displayed as historical metadata, but cannot be used for a rescan.
type scanDBValidationError struct {
	Build scanDBBuild
}

func (*scanDBValidationError) Error() string {
	return "Grype rejected the installed vulnerability database"
}

func (s scanDBStatus) build() (scanDBBuild, error) {
	built, err := time.Parse(time.RFC3339, s.Built)
	if s.Valid == nil || s.Schema == "" || err != nil || built.IsZero() {
		return scanDBBuild{}, errors.New("Grype database status has no valid build")
	}
	build := scanDBBuild{Schema: s.Schema, Built: built.UTC()}
	if !*s.Valid {
		return scanDBBuild{}, &scanDBValidationError{Build: build}
	}
	return build, nil
}

// currentScanDB uses Grype's own local installation and validation rules.
func currentScanDB(ctx context.Context) (scanDBBuild, error) {
	build, _, err := probeScanDB(ctx)
	return build, err
}

// Return Grype's reported local path even for a missing or invalid database.
// Grype itself resolves cache-dir and schema-version directories.
func probeScanDB(ctx context.Context) (scanDBBuild, string, error) {
	var build scanDBBuild
	config, err := privateScanConfig("")
	if err != nil {
		return build, "", err
	}
	defer os.Remove(config)
	cmd := exec.CommandContext(ctx, "grype", "--config", config, "db", "status", "-o", "json")
	cmd.Dir = filepath.Dir(config)
	var output scanDiagnostic // status is a small document, even for large databases
	// Grype prints the installed build even when its validation fails and the
	// process exits nonzero. A canceled or otherwise failed probe stays unusable.
	runErr := runOfflineScanCommand(ctx, cmd, &output)
	if err := ctx.Err(); err != nil {
		return build, "", err
	}
	var status struct {
		scanDBStatus

		Path string `json:"path"`
	}
	if err := json.Unmarshal([]byte(output.String()), &status); err != nil {
		if runErr != nil {
			return build, "", runErr
		}
		return build, "", fmt.Errorf("decode Grype database status: %w", err)
	}
	build, err = status.build()
	if err := errors.Join(runErr, err); err != nil {
		return scanDBBuild{}, status.Path, err
	}
	return build, status.Path, nil
}

// Watch both the SQLite file and its import metadata. Atomic replacement can
// preserve the old size and mtime, so compare file identity as well.
type scanDBFiles struct {
	db, metadata os.FileInfo
}

func inspectScanDBFiles(path string) scanDBFiles {
	if path == "" {
		return scanDBFiles{}
	}
	db, _ := os.Stat(path)
	metadata, _ := os.Stat(filepath.Join(filepath.Dir(path), "import.json"))
	return scanDBFiles{db: db, metadata: metadata}
}

func sameScanDBFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.Mode() == b.Mode() && a.ModTime().Equal(b.ModTime())
}

func (f scanDBFiles) equal(other scanDBFiles) bool {
	return sameScanDBFile(f.db, other.db) && sameScanDBFile(f.metadata, other.metadata)
}

// Grype 0.122.1 validates the complete multi-gigabyte file on every status
// invocation. Revalidate unchanged files periodically for undetected changes,
// and at the configured age limit even when nothing changes on disk.
func nextScanDBValidation(now time.Time, status scanSecurityStatus) time.Time {
	if !status.Known {
		if status.Database.Built.IsZero() {
			return now.Add(time.Minute) // missing tool, transient failure or unreadable cache
		}
		return now.Add(time.Hour)
	}
	next := now.Add(24 * time.Hour)
	validateAge, err := strconv.ParseBool(os.Getenv("GRYPE_DB_VALIDATE_AGE"))
	if err == nil && !validateAge {
		return next
	}
	maxAge := 5 * 24 * time.Hour // default for the pinned Grype release
	if custom, err := time.ParseDuration(os.Getenv("GRYPE_DB_MAX_ALLOWED_BUILT_AGE")); err == nil {
		maxAge = custom
	}
	if expiry := status.Database.Built.Add(maxAge); expiry.Before(next) {
		return expiry
	}
	return next
}

type scanDBMonitor struct {
	path  string
	files scanDBFiles
	next  time.Time
}
