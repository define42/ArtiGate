package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
)

func TestSumDBProxySelection(t *testing.T) {
	cfg := goSumDBConfig{name: "sum.example.org", url: "https://sum.example.org"}
	mux := http.NewServeMux()
	mux.HandleFunc("/supported/sumdb/sum.example.org/supported", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	good := srv.URL + "/supported/"
	for _, tc := range []struct{ proxies, want string }{
		{"file:///cache, " + srv.URL + "/missing | " + good, good + "sumdb/" + cfg.name},
		{srv.URL + "/missing,direct," + good, cfg.url},
		{"off," + good, cfg.url},
		{"http://%", cfg.url},
	} {
		if got := chooseSumDBBase(t.Context(), srv.Client(), tc.proxies, cfg); got != tc.want {
			t.Errorf("proxy list %q: got %q, want %q", tc.proxies, got, tc.want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := chooseSumDBBase(ctx, srv.Client(), good, cfg); got != cfg.url {
		t.Errorf("canceled probe selected %q", got)
	}
}

func TestSumDBReadRemoteLimits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, sumdbMaxResponseBytes+1))
	})
	mux.HandleFunc("/partial", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "incomplete")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ops := &sumdbClientOps{ctx: t.Context(), hc: srv.Client(), base: srv.URL}
	for path, want := range map[string]string{
		"/large": "exceeds", "/partial": "unexpected EOF", "/missing": "404", "/%": "invalid URL escape",
	} {
		if b, err := ops.ReadRemote(path); b != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("read %q: got %d bytes, %v, want no bytes and %q", path, len(b), err, want)
		}
	}
}

func TestSumDBConfigConflicts(t *testing.T) {
	root := t.TempDir()
	ops := &sumdbClientOps{configDir: filepath.Join(root, "config"), cacheDir: filepath.Join(root, "cache")}
	const latest = "sum.example.org/latest"
	if err := ops.WriteConfig(latest, nil, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := ops.WriteConfig(latest, nil, []byte("second")); !errors.Is(err, sumdb.ErrWriteConflict) {
		t.Fatalf("stale writer: %v", err)
	}
	if got, err := ops.ReadConfig(latest); err != nil || string(got) != "first" {
		t.Fatalf("saved head = %q, %v", got, err)
	}

	writeFile(t, filepath.Join(root, "latest"), []byte("outside"))
	const outside = "../latest"
	if err := ops.WriteConfig(outside, []byte("outside"), []byte("bad")); err == nil {
		t.Fatal("allowed write outside the config directory")
	}
	ops.WriteCache(outside, []byte("bad"))
	if got, err := os.ReadFile(filepath.Join(root, "latest")); err != nil || string(got) != "outside" {
		t.Fatalf("unexpected change to sibling file: %q, %v", got, err)
	}
	if _, err := ops.ReadCache(outside); err == nil {
		t.Fatal("allowed read outside the cache directory")
	}
	for _, name := range []string{outside, "sum.example.org/other"} {
		if _, err := ops.ReadConfig(name); err == nil {
			t.Errorf("read invalid config %q", name)
		}
	}
}

// Two independently signed trees of size one disagree on the first record.
// Neither a valid signature nor a forced collect should override the saved head.
func TestSumDBForkStopsCapture(t *testing.T) {
	signer, key, err := note.GenerateKey(rand.Reader, "artigate.test")
	if err != nil {
		t.Fatal(err)
	}
	low, _ := newSumDBTestLow(t, key)
	capture := func(mod string) ([]ManifestFile, *GoSumDBStatus) {
		db := sumdb.NewTestServer(signer, func(path, vers string) ([]byte, error) {
			return []byte(testGoSumLines(path, vers)), nil
		})
		srv := httptest.NewServer(sumdb.NewServer(db))
		defer srv.Close()
		low.cfg.GOSUMDB = key + " " + srv.URL
		return low.captureGoSumDB(t.Context(), []RequestRecord{{Module: mod, Version: "v1.0.0"}}, true)
	}
	files, status := capture("example.com/first")
	if len(files) == 0 || status.Records != 1 {
		t.Fatalf("initial capture: %+v", status)
	}
	latest := filepath.Join(low.downloadDir, "sumdb", "artigate.test", "latest")
	before, err := os.ReadFile(latest)
	if err != nil {
		t.Fatal(err)
	}
	files, status = capture("example.com/other")
	if len(files) != 0 || !strings.Contains(status.Skipped, "forked") {
		t.Fatalf("conflicting log: %d files, status %+v", len(files), status)
	}
	if after, err := os.ReadFile(latest); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("fork replaced staged head: %v", err)
	}
}

func TestSumDBReverifyDamagedCache(t *testing.T) {
	key, _, srv := newTestSumDB(t)
	low, _ := newSumDBTestLow(t, key+" "+srv.URL)
	records := []RequestRecord{{Module: "example.com/ok", Version: "v1.0.0"}}
	files, status := low.captureGoSumDB(t.Context(), records, true)
	if len(files) == 0 || status.Records != 1 {
		t.Fatalf("initial capture: %+v", status)
	}
	again, status := low.captureGoSumDB(t.Context(), records, true)
	if len(again) != len(files) || status.Records != 1 || len(status.Failed) != 0 {
		t.Fatalf("unchanged capture: %d files, %+v", len(again), status)
	}

	dir := filepath.Join(low.downloadDir, "sumdb", "artigate.test", "lookup", "example.com")
	for _, name := range []string{"incomplete.tmp", "invalid", "bad!@v1.0.0", "broken@v1.0.0"} {
		writeFile(t, filepath.Join(dir, name), []byte("malformed"))
	}
	// A new remote record advances the tree and forces a full cache check.
	records[0].Module = "example.com/new"
	files, status = low.captureGoSumDB(t.Context(), records, true)
	if status.Records != 1 || len(status.Failed) != 1 || !strings.Contains(status.Failed[0], "broken") {
		t.Fatalf("reverification: %+v", status)
	}
	var lookups int
	for _, f := range files {
		if strings.Contains(f.Path, "/lookup/") {
			lookups++
			if !strings.HasSuffix(f.Path, "/ok@v1.0.0") && !strings.HasSuffix(f.Path, "/new@v1.0.0") {
				t.Errorf("unexpected lookup %q", f.Path)
			}
		}
	}
	if lookups != 2 {
		t.Errorf("got %d healthy lookups, want 2", lookups)
	}
}

func TestSumDBCaptureFailureLimit(t *testing.T) {
	key, _, srv := newTestSumDB(t)
	low, _ := newSumDBTestLow(t, key+" "+srv.URL)
	var records []RequestRecord
	for i := sumdbMaxReportedFailures; i >= 0; i-- {
		records = append(records, RequestRecord{Module: fmt.Sprintf("bad path/%02d", i), Version: "v1.0.0"})
	}
	records = append(records, RequestRecord{Module: "example.com/m", Version: "bad/version"})
	files, status := low.captureGoSumDB(t.Context(), records, false)
	if len(files) != 0 || status.Records != 0 || len(status.Failed) != sumdbMaxReportedFailures+1 ||
		!strings.Contains(status.Failed[sumdbMaxReportedFailures], "more failures") {
		t.Fatalf("expected a bounded failure list, got %+v", status)
	}
}
