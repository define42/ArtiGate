package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Drive the normal signed upload, import, worker and HTTP routes. Replacing
// the upload before either scan runs must preserve both versions' provenance.
func TestImportedUploadScanReports(t *testing.T) {
	ls, priv := newAptLowServer(t)
	hs := newTestHighServer(t, priv.Public().(ed25519.PublicKey))
	hs.cfg.ScanArtifacts = true
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	syft := `#!/bin/sh
for arg do :; done
printf '{"artifacts":[],"input":"%s"}' "$(cat "./${arg#file:}")"
`
	if err := os.WriteFile(filepath.Join(bin, "syft"), []byte(syft), 0o700); err != nil {
		t.Fatal(err)
	}
	grype := filepath.Join(bin, "grype")
	if err := os.WriteFile(grype, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 2)
	for _, version := range []string{"original", "replacement"} {
		res := collectUpload(t, ls, "samples", []uploadPair{{"artifact.txt", version}, {"alias.txt", version}})
		importNextUploads(t, ls, hs, res.BundleID)
		ids = append(ids, res.BundleID)
	}
	get := func(url string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		hs.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		return w
	}
	hs.processScanQueue(t.Context())
	if w := get("/reports/" + ids[0] + "/index.json"); w.Code != http.StatusNotFound {
		t.Fatalf("unfinished report returned %d", w.Code)
	}
	// All signed subjects now have private, durable SBOMs. A worker restart
	// with no original input or Syft executable can still finish from them.
	cfg, pub := hs.cfg, hs.publicKey
	restarted, err := NewHighServer(cfg, pub)
	if err != nil {
		t.Fatal(err)
	}
	hs = restarted
	if err := os.Remove(filepath.Join(bin, "syft")); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		job := filepath.Join(hs.cfg.Root, "scan-queue", id)
		if !fileExists(filepath.Join(job, "inventory.json")) {
			t.Fatalf("inventory was not checkpointed for %s", id)
		}
		if dirExists(filepath.Join(job, "files")) {
			t.Fatal("completed inventory retained its raw input snapshot during DB outage")
		}
	}
	hs.security.status.Known = true
	hs.processScanQueue(t.Context()) // Grype still fails; keep using the saved SBOMs.
	if w := get("/reports/" + ids[0] + "/index.json"); w.Code != http.StatusNotFound {
		t.Fatalf("Grype failure published a report: %d", w.Code)
	}
	if err := os.WriteFile(grype, []byte("#!/bin/sh\necho '{\"matches\":[]}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	hs.processScanQueue(t.Context())
	for i, version := range []string{"original", "replacement"} {
		var index bundleScanIndex
		w := get("/reports/" + ids[i] + "/index.json")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &index) != nil || len(index.Artifacts) != 2 {
			t.Fatalf("bundle %s index: %d %s", ids[i], w.Code, w.Body)
		}
		if index.Artifacts[0].SBOM == index.Artifacts[1].SBOM {
			t.Fatal("same bytes under two artifact names shared a report")
		}
		for _, entry := range index.Artifacts {
			if entry.SHA256 != sha256Hex([]byte(version)) || !strings.HasPrefix(entry.Artifact, "uploads/samples/") {
				t.Fatalf("wrong subject: %+v", entry)
			}
			if w := get(entry.SBOM); w.Code != 200 || !strings.Contains(w.Body.String(), version) {
				t.Fatalf("wrong SBOM: %d %s", w.Code, w.Body)
			}
			if w := get(entry.Vulnerabilities); w.Code != 200 || !strings.Contains(w.Body.String(), "matches") {
				t.Fatalf("wrong vulnerability report: %d %s", w.Code, w.Body)
			}
		}
	}
}
