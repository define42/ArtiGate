package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func installScanStub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func runScanTools(ctx context.Context, artifactName, source, dir string) error {
	sbom := filepath.Join(dir, "sbom.syft.json")
	if err := runSyftReport(ctx, artifactName, source, sbom); err != nil {
		return err
	}
	return runGrypeReport(ctx, sbom, filepath.Join(dir, "grype.json"))
}

func TestRunScanTools(t *testing.T) {
	bin, inputDir, output := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SYFT_ENRICH", "all")
	t.Setenv("GRYPE_DB_AUTO_UPDATE", "true")
	t.Setenv("GRYPE_REGISTRY_AUTH_PASSWORD", "private")
	t.Setenv("ARTIGATE_LOW_PRIVATE_KEY", "private")
	t.Setenv("GRYPE_DB_CACHE_DIR", "test-cache")
	for _, kind := range []string{"file", "oci-dir"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(output, kind)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			installScanStub(t, bin, "syft", `
test "$SYFT_CHECK_FOR_APP_UPDATE" = false
test "${SYFT_ENRICH-unset}" = unset
test "${ARTIGATE_LOW_PRIVATE_KEY-unset}" = unset
test "$1" = scan && test "$2" = --config && test "$(cat "$3")" = '{}'
case "$*" in *"--enrich none --source-name mirror/artifact"*" `+kind+`:input") ;; *) exit 4 ;; esac
printf '%s\n' '{"artifacts":[{"name":"library"}],"descriptor":{"name":"syft","configuration":{"home":"/private"}}}'
`)
			installScanStub(t, bin, "grype", `
test "$GRYPE_DB_AUTO_UPDATE" = false
test "$GRYPE_CHECK_FOR_APP_UPDATE" = false
test "$GRYPE_EXTERNAL_SOURCES_ENABLE" = false
case "$GRYPE_DB_CACHE_DIR" in /*/test-cache) ;; *) exit 5 ;; esac
test "${GRYPE_REGISTRY_AUTH_PASSWORD-unset}" = unset
test "$5" = sbom:sbom.syft.json
test -s sbom.syft.json
printf '%s\n' '{"descriptor":{"name":"grype","db":{"status":{"schemaVersion":"v6","built":"today","path":"/private"}}},"matches":[]}'
`)
			if err := runScanTools(t.Context(), "mirror/artifact", kind+":"+filepath.Join(inputDir, "input"), dir); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"sbom.syft.json", "grype.json"} {
				report, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || !json.Valid(report) || strings.Contains(string(report), "/private") {
					t.Fatalf("%s: %s (%v)", name, report, err)
				}
				if name == "grype.json" && !strings.Contains(string(report), `"built":"today"`) {
					t.Fatalf("missing database build: %s", report)
				}
			}
		})
	}
}

func TestScanToolsFailures(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	installScanStub(t, bin, "grype", "echo 'grype should not run' >&2; exit 4")
	for _, response := range []string{`{"artifacts":null}`, `{}`, `{"artifacts":[]} {}`, `{"artifacts":[`} {
		installScanStub(t, bin, "syft", "echo '"+response+"'")
		err := runScanTools(t.Context(), "mirror/artifact", "file:input", t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "syft output") {
			t.Fatalf("expected invalid Syft JSON for %s, got %v", response, err)
		}
	}
	installScanStub(t, bin, "syft", "echo '{\"artifacts\":[]}'")
	installScanStub(t, bin, "grype", `printf 'missing local database:%09000d\n' 0 >&2; exit 1`)
	err := runScanTools(t.Context(), "mirror/artifact", "file:input", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "missing local database") || len(err.Error()) > 4300 {
		t.Fatalf("unexpected database error: %v", err)
	}
	if err := runScanTools(t.Context(), "mirror/artifact", "registry:image", t.TempDir()); err == nil {
		t.Fatal("accepted remote Syft source")
	}
}
