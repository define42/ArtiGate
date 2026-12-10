package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCurrentScanDB(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cache := t.TempDir()
	t.Setenv("GRYPE_DB_CACHE_DIR", cache)
	t.Setenv("GRYPE_DB_AUTO_UPDATE", "true")
	// Output shape from Grype 0.122.1's db status -o json.
	status := `{"schemaVersion":"v6.1.10","from":"https://upstream/database","built":"2026-12-09T06:24:53Z","path":"/private/vulnerability.db","valid":true}`
	installScanStub(t, bin, "grype", `
test "$1" = --config && test "$(cat "$2")" = '{}'
shift 2
test "$*" = "db status -o json"
test "$GRYPE_DB_AUTO_UPDATE" = false && test "$GRYPE_DB_REQUIRE_UPDATE_CHECK" = false
test "$GRYPE_DB_CACHE_DIR" = '`+cache+`'
echo '`+status+`'
`)
	got, err := currentScanDB(t.Context())
	want := scanDBBuild{Schema: "v6.1.10", Built: time.Date(2026, 12, 9, 6, 24, 53, 0, time.UTC)}
	if err != nil || got != want {
		t.Fatalf("local Grype DB = %+v, %v", got, err)
	}

	for _, bad := range []string{
		"echo 'database does not exist' >&2; exit 1",
		"echo '{}'",
		"echo 'bad response'",
		"echo '" + strings.Replace(status, `"valid":true`, `"valid":false`, 1) + "'",
	} {
		installScanStub(t, bin, "grype", bad)
		if got, err := currentScanDB(t.Context()); err == nil || got != (scanDBBuild{}) {
			t.Fatalf("accepted missing or invalid database: %+v, %v", got, err)
		}
	}
}

func TestCurrentScanDBRejectedBuild(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	want := scanDBBuild{Schema: "v6.1.10", Built: time.Date(2026, 12, 9, 6, 24, 53, 0, time.UTC)}
	for _, tc := range []struct {
		status     string
		identified bool
	}{
		{`{"schemaVersion":"v6.1.10","built":"2026-12-09T06:24:53Z","valid":false,"error":"database is too old"}`, true},
		{`{"schemaVersion":"v6.1.10","built":"2026-12-09T06:24:53Z","valid":true}`, false},
		{`{"schemaVersion":"v6.1.10","built":"2026-12-09T06:24:53Z"}`, false},
		{`{"schemaVersion":"v6.1.10","built":"","valid":false}`, false},
	} {
		installScanStub(t, bin, "grype", "echo '"+tc.status+"'; echo 'validation diagnostic' >&2; exit 1")
		got, err := currentScanDB(t.Context())
		var rejected *scanDBValidationError
		if got != (scanDBBuild{}) || err == nil || !strings.Contains(err.Error(), "validation diagnostic") {
			t.Fatalf("failed probe returned %+v, %v", got, err)
		}
		if errors.As(err, &rejected) != tc.identified || (tc.identified && rejected.Build != want) {
			t.Fatalf("wrong rejected build for %s: %+v", tc.status, rejected)
		}
	}
}

func TestRunGrypeReportFromSavedInventory(t *testing.T) {
	bin, saved, staging := t.TempDir(), t.TempDir(), t.TempDir()
	sbomPath := filepath.Join(saved, "inventory.json")
	if err := os.WriteFile(sbomPath, []byte(`{"artifacts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(staging, "findings.json")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	installScanStub(t, bin, "syft", "exit 4")
	installScanStub(t, bin, "grype", `
test "$5" = "sbom:inventory.json"
test "$(cat inventory.json)" = '{"artifacts":[]}'
echo '{"matches":[],"descriptor":{"configuration":{"db":{"cache-dir":"/private"}},"name":"grype","db":{"status":{"schemaVersion":"v6.1.10","path":"/private","built":"2026-12-09T06:24:53Z","valid":true}}}}'
`)
	if err := runGrypeReport(t.Context(), sbomPath, output); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(output)
	if err != nil || strings.Contains(string(b), "private") || !strings.Contains(string(b), "v6.1.10") {
		t.Fatalf("saved report: %s (%v)", b, err)
	}
}

func TestScanDBMonitorChecksMetadataBeforeHashing(t *testing.T) {
	bin, cache := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GRYPE_DB_CACHE_DIR", cache)
	t.Setenv("GRYPE_DB_VALIDATE_AGE", "false")
	db := filepath.Join(cache, "vulnerability.db")
	stamp := time.Now().Add(-time.Hour)
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(name, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	write(db)
	installScanStub(t, bin, "grype", `
echo checked >> "$GRYPE_DB_CACHE_DIR/probes"
db="$GRYPE_DB_CACHE_DIR/vulnerability.db"
if test -f "$GRYPE_DB_CACHE_DIR/replace-during-probe"; then
	mv "$GRYPE_DB_CACHE_DIR/replace-during-probe" "$db"
fi
if ! test -s "$db"; then
	printf '{"valid":false,"path":"%s"}' "$db"
	exit 1
fi
printf '{"valid":true,"built":"2026-12-09T06:24:53Z","schemaVersion":"v6.1.10","path":"%s"}' "$db"
`)
	s := newTestHighServer(t, nil)
	s.cfg.ScanArtifacts = true
	check := func(wantCount int, valid bool) {
		t.Helper()
		s.pollScanDB(t.Context())
		st := s.securityStatus()
		if st.Known != valid || st.Database.Built.IsZero() == valid {
			t.Fatalf("wrong database state after probe: %+v", s.securityStatus())
		}
		calls, err := os.ReadFile(filepath.Join(cache, "probes"))
		if err != nil || strings.Count(string(calls), "checked") != wantCount {
			t.Fatalf("expected %d checks, got %q (%v)", wantCount, calls, err)
		}
	}
	check(1, true)
	check(1, true) // unchanged: no second hash
	replacement := filepath.Join(cache, "replacement")
	write(replacement) // same length and timestamps, new inode
	if err := os.Rename(replacement, db); err != nil {
		t.Fatal(err)
	}
	check(2, true)
	write(filepath.Join(cache, "import.json"))
	check(3, true)
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	check(4, false)
	check(4, false)
	write(db)
	check(5, true)
	s.security.monitor.next = time.Time{} // due periodic integrity check
	check(6, true)
	write(filepath.Join(cache, "replace-during-probe"))
	s.security.monitor.next = time.Time{}
	check(7, false) // an import crossed this validation
	check(8, true)
}

func TestScanDBMonitorSchedulesExpiry(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	status := scanSecurityStatus{Known: true, Database: scanDBBuild{Built: now.Add(-time.Hour)}}
	t.Setenv("GRYPE_DB_VALIDATE_AGE", "true")
	t.Setenv("GRYPE_DB_MAX_ALLOWED_BUILT_AGE", "90m")
	if got := nextScanDBValidation(now, status); !got.Equal(now.Add(30 * time.Minute)) {
		t.Fatalf("expected age check in 30 minutes: %s", got)
	}
	t.Setenv("GRYPE_DB_VALIDATE_AGE", "false")
	if got := nextScanDBValidation(now, status); !got.Equal(now.Add(24 * time.Hour)) {
		t.Fatalf("expected periodic integrity check: %s", got)
	}
}
