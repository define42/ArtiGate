package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecurityDashboardPages(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	s.cfg.ScanArtifacts = true
	t.Cleanup(s.closeSecurityCatalog)
	c, err := s.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Truncate(time.Second).Add(-25 * time.Hour)
	s.setScanDBStatus(scanSecurityStatus{Known: true, Database: scanDBBuild{Schema: "v6", Built: stamp}})
	digest := sha256Hex([]byte("package"))
	// Multiple imports of identical bytes must remain separately discoverable.
	for i := 1; i <= securityPageSize+1; i++ {
		id := bundleIDFor(streamGo, int64(i))
		catalogTestReports(t, s.cfg.Root, id, digest, digest, "sample", `{"matches":[],"descriptor":{"db":{"status":{"built":"`+stamp.Format(time.RFC3339)+`","schemaVersion":"v6","valid":true}}}}`)
		if err := c.indexBundle(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		page, link, absent string
		count              int
	}{
		{"1", "2", "Previous page", securityPageSize}, {"2", "1", "Next page", 1},
	} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reports/artifact?sha256="+digest+"&page="+tc.page, nil))
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, "1d old") {
			t.Errorf("page %s missing database status: HTTP %d", tc.page, w.Code)
		}
		if n := strings.Count(body, "Current for installed database"); n != tc.count {
			t.Errorf("page %s has %d current reports, want %d", tc.page, n, tc.count)
		}
		if !strings.Contains(body, "/reports/artifact?page="+tc.link+"&amp;sha256="+digest) || strings.Contains(body, tc.absent) {
			t.Errorf("page %s unexpected navigation: %s", tc.page, body[max(0, len(body)-350):])
		}
	}
}

func TestSecurityReportErrors(t *testing.T) {
	t.Parallel()
	s := newTestHighServer(t, nil)
	t.Cleanup(s.closeSecurityCatalog)
	check := func(target string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != status || strings.Contains(w.Body.String(), s.cfg.Root) {
			t.Errorf("%s: HTTP %d, want %d, body %s", target, w.Code, status, w.Body)
		}
	}
	for _, query := range []string{"?page=0", "?page=abc", "?page=16777216", "artifact?sha256=short", "artifact?bundle=go-bundle-000001", "?q=" + strings.Repeat("x", 1025)} {
		check("/reports/"+query, http.StatusBadRequest)
	}
	id, key := "go-bundle-000001", sha256Hex([]byte("missing"))
	check("/reports/artifact?bundle="+id+"&key="+key, http.StatusNotFound)
	root := filepath.Join(s.cfg.Root, "scan-reports")
	mustMkdir(t, root)
	check("/reports/"+id+"/", http.StatusNotFound)
	dir := filepath.Join(root, id, key)
	mustMkdir(t, filepath.Join(dir, "grype.json"))
	writeFile(t, filepath.Join(root, id, "index.json"), []byte("{}"))
	for _, leaf := range []string{"grype.json", "sbom.syft.json"} {
		check("/reports/"+id+"/"+key+"/"+leaf, http.StatusNotFound)
	}
	// A broken catalog must report a service failure.
	s.closeSecurityCatalog()
	db := filepath.Join(s.cfg.Root, "scan-catalog.sqlite")
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	mustMkdir(t, db)
	check("/reports/", http.StatusServiceUnavailable)
}

func TestSecurityDatabaseAge(t *testing.T) {
	for age, want := range map[time.Duration]string{-1: "future build date", 0: "0h old", 24*time.Hour - time.Second: "23h old", 24 * time.Hour: "1d old"} {
		if got := databaseAge(age); got != want {
			t.Errorf("database age %v: got %s, want %s", age, got, want)
		}
	}
}
