package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Scan directories are published by atomic rename. Limit discovery to finished
// bundles and only expose the scanner outputs, never a scanner work directory.
func (s *HighServer) serveScanReports(w http.ResponseWriter, r *http.Request) bool {
	name, claimed := strings.CutPrefix(r.URL.Path, "/reports/")
	if !claimed && r.URL.Path != "/reports" {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	if !claimed {
		http.Redirect(w, r, "/reports/", http.StatusMovedPermanently)
		return true
	}
	dir := filepath.Join(s.cfg.Root, "scan-reports")
	switch name {
	case "", "artifact":
		s.serveSecurityPage(w, r, name == "artifact")
	default:
		serveScanReportFile(w, r, dir, name)
	}
	return true
}

func validScanBundleID(id string) bool {
	stream, seq, ok := parseBundleName(id + ".manifest.json")
	return ok && seq > 0 && id == bundleIDFor(stream, seq)
}

func scanReportPath(name string) (bundle, file string, ok bool) {
	bundle, rest, _ := strings.Cut(name, "/")
	if !validScanBundleID(bundle) {
		return "", "", false
	}
	if rest == "" || rest == "index.json" {
		return bundle, "index.json", true
	}
	digest, leaf, _ := strings.Cut(rest, "/")
	if !recoveryValidDigest(digest) || !validScanReportLeaf(leaf) {
		return "", "", false
	}
	return bundle, filepath.Join(digest, leaf), true
}

func validScanReportLeaf(leaf string) bool {
	if leaf == "sbom.syft.json" || leaf == "grype.json" {
		return true
	}
	name, ok := strings.CutPrefix(leaf, "history/")
	hash, jsonFile := strings.CutSuffix(name, ".json")
	return ok && jsonFile && recoveryValidDigest(hash)
}

func serveScanReportFile(w http.ResponseWriter, r *http.Request, dir, name string) {
	id, leaf, ok := scanReportPath(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	bundle, err := root.OpenRoot(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer bundle.Close()
	marker, err := bundle.Lstat("index.json")
	if err != nil || !marker.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	f, err := bundle.Open(leaf)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	modified := info.ModTime()
	if filepath.Base(leaf) == "grype.json" {
		w.Header().Set("Cache-Control", "no-store")
		modified = time.Time{}
	}
	http.ServeContent(w, r, filepath.Base(leaf), modified, f)
}
