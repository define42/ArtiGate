package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanReportsHTTP(t *testing.T) {
	pub, _ := newTestKeys(t)
	hs := newTestHighServer(t, pub)
	request := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		hs.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	t.Cleanup(hs.closeSecurityCatalog)
	if w := request("GET", "/reports/"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "No scan reports") {
		t.Fatalf("empty report list: %d %s", w.Code, w.Body)
	}

	const id = "go-bundle-000001"
	digest := strings.Repeat("a", 64)
	dir := filepath.Join(hs.cfg.Root, "scan-reports")
	for _, name := range []string{
		id + "/index.json", id + "/" + digest + "/sbom.syft.json", id + "/" + digest + "/grype.json", id + "/" + digest + "/history/" + digest + ".json",
		"go-bundle-000002/" + digest + "/grype.json", ".tmp-scan/index.json", id + "/private.json",
	} {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(`{"report":"`+name+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w := request("GET", "/reports/")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), id) ||
		strings.Contains(w.Body.String(), ".tmp") || strings.Contains(w.Body.String(), "000002") {
		t.Fatalf("list includes incorrect bundles: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{id + "/", id + "/index.json", id + "/" + digest + "/sbom.syft.json", id + "/" + digest + "/grype.json", id + "/" + digest + "/history/" + digest + ".json"} {
		w := request("GET", "/reports/"+path)
		want := path
		if strings.HasSuffix(want, "/") {
			want += "index.json"
		}
		if w.Code != http.StatusOK || w.Body.String() != `{"report":"`+want+`"}` || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("GET %s: %d %s", path, w.Code, w.Body)
		}
		if strings.HasSuffix(path, "/grype.json") && (w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Last-Modified") != "") {
			t.Errorf("mutable Grype report cache headers: %v", w.Header())
		}
		if head := request("HEAD", "/reports/"+path); head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Errorf("HEAD %s: %d %s", path, head.Code, head.Body)
		}
	}
	for _, path := range []string{
		".tmp-scan/index.json", "go-bundle-000002/" + digest + "/grype.json", id + "/private.json", id + "/a/../index.json",
		id + "/../go-bundle-000001/index.json", id + "/" + strings.ToUpper(digest) + "/grype.json", id + "/" + digest + "/extra.json",
	} {
		if w := request("GET", "/reports/"+path); w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, w.Code)
		}
	}
	if w := request("POST", "/reports/"+id+"/index.json"); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST report: %d %v", w.Code, w.Header())
	}
	if w := request("GET", "/reports"); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/reports/" {
		t.Errorf("redirect to report list: %d %v", w.Code, w.Header())
	}
}

func TestSecurityDashboardAndArtifact(t *testing.T) {
	pub, _ := newTestKeys(t)
	hs := newTestHighServer(t, pub)
	t.Cleanup(hs.closeSecurityCatalog)
	const id = "uploads-bundle-000001"
	const subject = "uploads/team/<script>alert(1)</script>"
	key := strings.Repeat("b", 64)
	sum := strings.Repeat("a", 64)
	dir := filepath.Join(hs.cfg.Root, "scan-reports", id, key)
	if err := os.MkdirAll(filepath.Join(dir, "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := "/reports/" + id + "/" + key + "/"
	index := bundleScanIndex{BundleID: id, Completed: time.Now(), Artifacts: []artifactScanReport{{
		Artifact: subject, SHA256: sum, SBOM: base + "sbom.syft.json", Vulnerabilities: base + "grype.json",
	}}}
	if err := writeJSONAtomic(filepath.Join(filepath.Dir(dir), "index.json"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	for leaf, body := range map[string]string{
		"sbom.syft.json":           `{"artifacts":[{"name":"test-lib","version":"1.0","type":"go","purl":"pkg:golang/test-lib@1.0"}]}`,
		"grype.json":               `{"matches":[{"artifact":{"name":"test-lib","version":"1.0"},"vulnerability":{"id":"GHSA-123","severity":"High","fix":{"versions":["1.1.1"]}},"relatedVulnerabilities":[{"id":"CVE-2099-1111"}]}],"descriptor":{"timestamp":"2026-03-01T10:00:00Z","db":{"status":{"built":"2026-02-28T10:00:00Z","schemaVersion":"6.1"}}}}`,
		"history/" + sum + ".json": `{}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, leaf), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := hs.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.indexBundle(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	request := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		hs.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		body := w.Body.String()
		if strings.Contains(body, subject) || !strings.Contains(body, "</html>") {
			t.Fatalf("unescaped or incomplete dashboard at %s", path)
		}
		return body
	}
	checks := map[string][]string{
		"/reports/?q=CVE-2099-1111":       {"Scanned imports", "High 1", key, "Scanning disabled", id},
		"/reports/artifact?sha256=" + sum: {"test-lib", "1.1.1", "Grype report history", sum + ".json", "2026-03-01", "GHSA-123", base + "sbom.syft.json"},
		"/reports/artifact?bundle=" + id + "&key=" + key + "&advisory=CVE-2099-1111": {"Showing findings for", "GHSA-123", "1.1.1"},
		"/reports/artifact?subject=uploads%2Funknown":                                {"No SBOM recorded", "vulnerability status is unknown"},
	}
	for route, want := range checks {
		body := request(route)
		for _, text := range want {
			if !strings.Contains(body, text) {
				t.Errorf("%s missing %q", route, text)
			}
		}
	}
}

func TestArtifactSecurityLookupLinks(t *testing.T) {
	hs := newTestHighServer(t, nil)
	t.Cleanup(hs.closeSecurityCatalog)
	payload := []byte("archived package")
	digest := sha256Hex(payload)
	id, key := bundleIDFor(streamCrates, 1), sha256Hex([]byte("first report"))
	first := crateFileRel("first", "1.0.0")
	second := crateFileRel("second", "1.0.0")
	for _, rel := range []string{first, second} {
		covR2WriteFile(t, filepath.Join(hs.downloadDir, rel), payload)
	}
	// Only the first subject was scanned. Equal bytes under another name
	// can use a different Syft cataloger and cannot inherit those findings.
	catalogTestReports(t, hs.cfg.Root, id, key, digest, first, `{"matches":[]}`)
	c, err := hs.securityCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.indexBundle(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, subject, want string }{
		{"first", first, "Grype report history"},
		{"second", second, "No SBOM recorded for this artifact"},
	} {
		detail, err := hs.cratesDetail(tc.name + "@1.0.0")
		if err != nil || len(detail.Security) != 1 {
			t.Fatalf("crate detail %s: %+v, %v", tc.name, detail.Security, err)
		}
		link, err := url.Parse(detail.Security[0].URL)
		if err != nil || link.Query().Get("subject") != tc.subject || link.Query().Get("sha256") != digest {
			t.Fatalf("link %q: %v", detail.Security[0].URL, err)
		}
		w := httptest.NewRecorder()
		hs.ServeHTTP(w, httptest.NewRequest(http.MethodGet, link.String(), nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("crate %s: status %d, body %s", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestMavenFileSecurityLinks(t *testing.T) {
	hs := newTestHighServer(t, nil)
	const base = "maven/org/example/demo/1.0/"
	files := []string{"demo-1.0.jar", "demo-1.0.pom"}
	for _, name := range files {
		covR2WriteFile(t, filepath.Join(hs.downloadDir, base+name), []byte(name))
	}
	detail, err := hs.mavenDetail("org/example/demo@1.0")
	if err != nil || len(detail.Security) != len(files) {
		t.Fatalf("maven security: %+v, %v", detail.Security, err)
	}
	for i, entry := range detail.Security {
		name := files[i]
		link, err := url.Parse(entry.URL)
		if err != nil || entry.Label != name || link.Query().Get("subject") != base+name ||
			link.Query().Get("sha256") != sha256Hex([]byte(name)) {
			t.Fatalf("maven file %s: %+v, %v", name, entry, err)
		}
	}
}
