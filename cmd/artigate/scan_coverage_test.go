package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanPackageVersionConventions(t *testing.T) {
	rpm := catalogPackageRecord{Name: "example", Version: "1.2-3", Type: "rpm"}
	if !matchesScanPackage("rpm", "example", "0:1.2-3", rpm) || matchesScanPackage("rpm", "example", "1:1.2-3", rpm) {
		t.Fatal("only the zero RPM epoch may be omitted")
	}
	dotnet := catalogPackageRecord{Name: "Example.Library", Version: "1.2.3", Type: "dotnet"}
	if !matchesScanPackage("dotnet", "example.library", "1.2.3", dotnet) {
		t.Fatal("NuGet package IDs are case insensitive")
	}
}

func TestCatalogCoverageUsesSignedExpectationAndSBOM(t *testing.T) {
	ctx := t.Context()
	id := bundleIDFor(streamApt, 1)
	key := strings.Repeat("a", 64)
	digest := strings.Repeat("f", 64)
	for _, tt := range []struct {
		name    string
		context scanArtifactContext
		want    string
	}{
		{"legacy", scanArtifactContext{}, "Primary package coverage unknown. Incomplete distribution context."},
		{"primary only", scanArtifactContext{PackageType: "deb", PackageName: "demo", PackageVersion: "1.0"}, "Verified primary package demo 1.0. Incomplete distribution context."},
		{"mismatch", scanArtifactContext{PackageType: "deb", PackageName: "demo", PackageVersion: "2.0", DistroID: "debian", DistroVersion: "13"}, "Incomplete inventory. SBOM is missing the expected primary package demo 2.0. Incomplete distribution context."},
		{"verified", scanArtifactContext{PackageType: "deb", PackageName: "demo", PackageVersion: "1.0", DistroID: "debian", DistroVersion: "12"}, "Verified primary package demo 1.0. Verified distribution debian 12."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			output := catalogTestReports(t, dir, id, key, digest, "apt/pool/demo.deb", `{"matches":[]}`)
			writeFile(t, filepath.Join(output, "sbom.syft.json"), []byte(`{"artifacts":[{"name":"demo","version":"1.0","type":"deb"}],"distro":{"id":"debian","versionID":"12"}}`))
			root, err := os.OpenRoot(filepath.Dir(output))
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			index, err := readCatalogIndex(ctx, root, id)
			if err != nil {
				t.Fatal(err)
			}
			index.Artifacts[0].Context = tt.context
			if err := writeJSONAtomic(filepath.Join(filepath.Dir(output), "index.json"), index, 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := openScanCatalog(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.indexBundle(ctx, id); err != nil {
				t.Fatal(err)
			}
			d, err := c.detail(ctx, id, key)
			if err != nil || d.Coverage != tt.want {
				t.Errorf("coverage = %q, err = %v", d.Coverage, err)
			}
		})
	}
}
