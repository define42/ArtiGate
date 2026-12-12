package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrimaryScanPackages(t *testing.T) {
	const sum = "1234"
	m := BundleManifest{
		Modules: []ManifestMod{
			{Module: "github.com/Org/pkg", Version: "v1.2.3", Files: map[string]ManifestFile{
				"zip": {Path: "github.com/!org/pkg/@v/v1.2.3.zip", SHA256: sum},
				"mod": {Path: "github.com/!org/pkg/@v/v1.2.3.mod", SHA256: sum},
			}},
			{Module: "example.com/other", Version: "v1.2.3", Files: map[string]ManifestFile{"zip": {Path: "uploads/pkg.zip", SHA256: sum}}},
		},
		Crates:   &CratesManifest{[]CrateVersion{{Name: "serde", Version: "1.0.228", Path: "crates/files/serde/serde-1.0.228.crate", SHA256: sum}}},
		Nuget:    &NugetManifest{[]NugetPackage{{ID: "Newtonsoft.Json", Version: "13.0.3", Path: nugetPackageRel("Newtonsoft.Json", "13.0.3"), SHA256: sum}}},
		RubyGems: &RubyGemsManifest{[]GemVersion{{Name: "rack", Version: "3.1.15", Platform: "x86_64-linux", Path: gemFileRel("rack-3.1.15-x86_64-linux.gem"), SHA256: sum}}},
	}
	packages := primaryScanPackages(m)
	if len(packages) != 4 {
		t.Fatalf("expected four signed primary archives, got %v", packages)
	}
	for rel, want := range map[string]string{
		"github.com/!org/pkg/@v/v1.2.3.zip": "pkg:golang/github.com/Org/pkg@v1.2.3",
		m.Crates.Crates[0].Path:             "pkg:cargo/serde@1.0.228",
		m.Nuget.Packages[0].Path:            "pkg:nuget/Newtonsoft.Json@13.0.3",
		m.RubyGems.Gems[0].Path:             "pkg:gem/rack@3.1.15?platform=x86_64-linux",
	} {
		if p := packages[rel]; p.PURL != want || p.SHA256 != sum {
			t.Errorf("%s: %+v", rel, p)
		}
	}
}

func TestEnrichScanPrimaryPreservesSyftInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbom.json")
	const before = `{"other":{"integer":18446744073709551615},"artifactRelationships":[],"artifacts":[{"id":"d","name":"dep","type":"go-module","version":"v1"}],"source":{"id":"subject"},"distro":{}}`
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	p := newScanPrimary("golang.org/x/crypto", "v0.57.0", "go-module", "go", "golang", strings.Repeat("a", 64))
	if err := enrichScanSBOM(t.Context(), path, p, scanDistroContext{}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Artifacts []struct {
			catalogPackageRecord

			ID, FoundBy string
		}
		ArtifactRelationships []struct{ Parent, Child, Type string }
	}
	if err := json.Unmarshal(after, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Artifacts) != 2 || doc.Artifacts[0].ID != "d" || doc.Artifacts[1].PURL != p.PURL || doc.Artifacts[1].FoundBy != "artigate-signed-manifest" || !strings.Contains(string(after), "18446744073709551615") {
		t.Fatalf("incorrect enriched inventory: %s", after)
	}
	if len(doc.ArtifactRelationships) != 1 || doc.ArtifactRelationships[0].Parent != "subject" || doc.ArtifactRelationships[0].Child != doc.Artifacts[1].ID || doc.ArtifactRelationships[0].Type != "contains" {
		t.Fatalf("incorrect source relationship: %+v", doc.ArtifactRelationships)
	}
	if err := enrichScanSBOM(t.Context(), path, p, scanDistroContext{}); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(path)
	if err != nil || string(again) != string(after) {
		t.Fatalf("non-idempotent enrichment: %s %v", again, err)
	}
}

func TestEnrichScanDistroAndExistingNuget(t *testing.T) {
	for _, distro := range []string{"", `,"distro":{"id":"wrong"}`} {
		path := filepath.Join(t.TempDir(), "report.json")
		before := `{"artifacts":[{"type":"dotnet","name":"SOME.PKG","version":"1.0"}]` + distro + `}`
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		p := newScanPrimary("some.pkg", "1.0", "dotnet", "dotnet", "nuget", "")
		context := scanDistroContext{ID: "debian", Version: "13"}
		if err := enrichScanSBOM(t.Context(), path, p, context); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Artifacts []catalogPackageRecord
			Distro    map[string]string
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Artifacts) != 1 || doc.Distro["id"] != "debian" || doc.Distro["versionID"] != "13" {
			t.Errorf("unexpected SBOM: %s", data)
		}
	}
}

func TestNpmScanVerifiesOnlyObservedPrimary(t *testing.T) {
	const subject = "npm/packages/@org/example/example-1.0.0.tgz"
	sum := sha256Hex([]byte("tarball"))
	m := BundleManifest{Npm: &NpmManifest{Packages: []NpmPackage{{Name: "@org/example", Version: "1.0.0", Path: subject, SHA256: sum}}}}
	p := primaryScanPackages(m)[subject]
	if p.SHA256 != sum || !p.VerifyOnly {
		t.Fatalf("npm scan expectation %+v", p)
	}
	for _, tc := range []struct{ name, packages, coverage string }{
		{"present", `[{"name":"@org/example","type":"npm","version":"1.0.0"}]`, "Verified primary package @org/example 1.0.0."},
		{"missing", "[]", "Incomplete inventory. SBOM is missing the expected primary package @org/example 1.0.0."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, id, key := t.TempDir(), bundleIDFor(streamNpm, 1), scanSubjectKey(subject, sum)
			output := catalogTestReports(t, dir, id, key, sum, subject, `{"matches":[]}`)
			sbom := filepath.Join(output, "sbom.syft.json")
			content := `{"artifacts":` + tc.packages + `}`
			writeFile(t, sbom, []byte(content))
			if err := enrichScanSBOM(t.Context(), sbom, p, scanDistroContext{}); err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(sbom)
			if err != nil || string(body) != content {
				t.Fatalf("Syft inventory changed: %s, %v", body, err)
			}
			root, err := os.OpenRoot(filepath.Dir(output))
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			index, err := readCatalogIndex(t.Context(), root, id)
			if err != nil {
				t.Fatal(err)
			}
			index.Artifacts[0].Context = expectedScanContext(p, scanDistroContext{})
			if err := writeJSONAtomic(filepath.Join(root.Name(), "index.json"), index, 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := openScanCatalog(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.indexBundle(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			got, err := c.detail(t.Context(), id, key)
			if err != nil || got.Coverage != tc.coverage {
				t.Fatalf("coverage = %q, err = %v", got.Coverage, err)
			}
		})
	}
}

func TestEnrichScanRejectsDamagedInventory(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "sbom.syft.json")
	pkg := newScanPrimary("widget", "1.0", "gem", "ruby", "gem", sha256Hex([]byte("widget")))
	if err := enrichScanSBOM(t.Context(), name, pkg, scanDistroContext{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing inventory: %v", err)
	}
	for _, body := range []string{
		`[]`, `{}`, `{1:2}`, `{"artifacts":[]`, `{"artifacts":[}`, `{"artifacts":[1]}`,
		`{"artifacts":null}`, `{"artifacts":[],"artifacts":[]}`, `{"artifacts":[]}{}`,
		`{"artifacts":[],"source":42}`, `{"artifacts":[],"distro":`,
	} {
		writeFile(t, name, []byte(body))
		if err := enrichScanSBOM(t.Context(), name, pkg, scanDistroContext{}); err == nil {
			t.Errorf("accepted damaged inventory %s", body)
		}
		wantScanBytes(t, name, body)
	}
}
