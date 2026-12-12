package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestScanDistroRelease(t *testing.T) {
	const uri = "https://deb.debian.org/debian"
	release := map[string]string{"Origin": "Debian", "Suite": "stable", "Codename": "trixie", "Version": "13.8"}
	if d := aptReleaseScanDistro(uri, "", release); d.ID != "debian" || d.Version != "13" {
		t.Fatalf("Debian stable Release: %+v", d)
	}
	customKey := filepath.Join(t.TempDir(), "debian-archive-keyring.gpg")
	if err := os.WriteFile(customKey, []byte("not the distro keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"http://deb.debian.org/debian", uri + ".test", "https://example.test/debian"} {
		if d := aptReleaseScanDistro(base, customKey, release); d.ID != "" {
			t.Fatalf("untrusted Release at %q: %+v", base, d)
		}
	}
	release["Origin"] = "Example"
	if d := aptReleaseScanDistro(uri, "", release); d.ID != "" {
		t.Fatal("foreign Origin identified as Debian")
	}
	if d := pinnedAptScanDistro(uri, "stable"); d.ID != "" {
		t.Fatal("moving suite without Release evidence identified as fixed")
	}
}

func TestScanDistroNativeSubjects(t *testing.T) {
	const sum = "one"
	p := AptPackage{Package: "gpgv", Version: "2.4.7", Filename: "pool/gpgv.deb", SHA256: sum, Suite: "trixie"}
	aptMirror := AptMirror{Name: "custom-name", URI: "https://deb.debian.org/debian", Suites: []AptSuite{{Name: "trixie"}}, Packages: []AptPackage{p}}
	rpm := RpmPackage{Name: "openssl", Epoch: "2", Version: "3.0-1.el9", Location: "Packages/o/openssl.rpm", SHA256: sum}
	apk := ApkPackage{Name: "openssl", Version: "3.6.1-r1", Filename: "openssl.apk", Branch: "v3.23", Repository: "main", Arch: "x86_64", SHA256: sum}
	m := BundleManifest{
		Apt: &AptManifest{Mirrors: []AptMirror{aptMirror}},
		Rpm: &RpmManifest{Mirrors: []RpmMirror{{Name: "custom", BaseURL: "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/", Packages: []RpmPackage{rpm}}}},
		Apk: &ApkManifest{Mirrors: []ApkMirror{{Name: "custom", URI: "https://dl-cdn.alpinelinux.org/alpine", Packages: []ApkPackage{apk}}}},
	}
	ds := distroScanContexts(m)
	for _, tc := range []struct{ path, id, version, kind, pkg, pkgVersion string }{
		{aptFileRel(aptMirror.Name, p.Filename), "debian", "13", "deb", "gpgv", p.Version},
		{rpmFileRel("custom", rpm.Location), "rocky", "9", "rpm", "openssl", "2:" + rpm.Version},
		{apkFileRel("custom", apk.Branch, apk.Repository, apk.Arch, apk.Filename), "alpine", "3.23", "apk", "openssl", apk.Version},
	} {
		d := ds[tc.path]
		if d.SHA256 != sum || d.ID != tc.id || d.Version != tc.version || d.PackageType != tc.kind || d.PackageName != tc.pkg || d.PackageVersion != tc.pkgVersion {
			t.Errorf("%s: %+v", tc.path, d)
		}
	}
	// The same pool file appears in two suites with different advisory feeds.
	p.Suite = "bookworm"
	m.Apt.Mirrors[0].Packages = append(m.Apt.Mirrors[0].Packages, p)
	m.Apt.Mirrors[0].Suites = append(m.Apt.Mirrors[0].Suites, AptSuite{Name: "bookworm"})
	d := distroScanContexts(m)[aptFileRel(aptMirror.Name, p.Filename)]
	if d.syftDistro() != nil || d.PackageName != "gpgv" || d.SHA256 != sum {
		t.Fatalf("ambiguous context %+v", d)
	}
}

func TestScanDistroAlpineCDN(t *testing.T) {
	d := apkScanDistro("https://cdn.alpinelinux.org", "v3.25", "main")
	if d.ID != "alpine" || d.Version != "3.25" {
		t.Fatalf("official Alpine CDN: %+v", d)
	}
}

func TestScanDistroUnknownSources(t *testing.T) {
	for _, d := range []scanDistroContext{
		apkScanDistro("https://cdn.alpinelinux.org.example.test", "v3.25", "main"),
		apkScanDistro("https://cdn.alpinelinux.org/custom", "v3.25", "main"),
		apkScanDistro("https://mirror.test/alpine", "v3.23", "main"),
		apkScanDistro("https://dl-cdn.alpinelinux.org/alpine", "edge", "main"),
		rpmScanDistro("https://dl.fedoraproject.org/pub/epel/9/Everything/x86_64/"),
		rpmScanDistro("https://dl.rockylinux.org.example.test/pub/rocky/9/BaseOS/x86_64/os/"),
		pinnedAptScanDistro("https://download.docker.com/linux/ubuntu", "noble"),
		normalizedAptDistro("other", "13"), normalizedAptDistro("debian", "testing"),
	} {
		if d.syftDistro() != nil {
			t.Fatalf("unexpected distro %+v", d)
		}
	}
}

func TestVerifiedScanAPKPrimary(t *testing.T) {
	metadata := []byte("pkgname = libcrypto3\npkgver = 3.5.4-r0\narch = x86_64\norigin = openssl\n")
	control, err := apkTarGzSegment([]apkTarFile{{name: ".PKGINFO", data: metadata}}, true)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "sample.apk")
	if err := os.WriteFile(name, control, 0o600); err != nil {
		t.Fatal(err)
	}
	d := scanDistroContext{ID: "alpine", Version: "3.23", PackageType: "apk", PackageName: "libcrypto3", PackageVersion: "3.5.4-r0", SHA256: sha256Hex(control), APKArch: "x86_64", APKOrigin: "openssl"}
	p := d.verifiedAPKPrimary(name)
	if p.Name != "libcrypto3" || p.APK == nil || p.APK.Origin != "openssl" || p.PURL != "pkg:apk/alpine/libcrypto3@3.5.4-r0?arch=x86_64" {
		t.Fatalf("incorrect package %+v", p)
	}
	// A Syft document may omit the source or relationship array. Keep the
	// origin evidence for Grype and only link a source that is present.
	for _, source := range []string{"", `,"source":{"id":"archive"}`} {
		sbom := filepath.Join(t.TempDir(), "sbom.syft.json")
		writeFile(t, sbom, []byte(`{"artifacts":[]`+source+`}`))
		if err := enrichScanSBOM(t.Context(), sbom, p, d); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(sbom)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Artifacts []struct {
				ID, MetadataType string
				Metadata         scanAPKMetadata
			}
			ArtifactRelationships []struct{ Parent, Child string }
		}
		if err := json.Unmarshal(b, &doc); err != nil || len(doc.Artifacts) != 1 {
			t.Fatalf("enriched APK inventory: %s, %v", b, err)
		}
		a := doc.Artifacts[0]
		if a.MetadataType != "apk-db-entry" || a.Metadata != *p.APK {
			t.Fatalf("missing APK origin metadata: %+v", a)
		}
		rels := doc.ArtifactRelationships
		if source == "" && len(rels) != 0 || source != "" && (len(rels) != 1 || rels[0].Parent != "archive" || rels[0].Child != a.ID) {
			t.Fatalf("unexpected relationships: %s", b)
		}
	}
	d.APKOrigin = "unrelated"
	if p := d.verifiedAPKPrimary(name); p.Name != "" {
		t.Fatalf("accepted conflicting origin: %+v", p)
	}
	d.APKOrigin = ""
	if p := d.verifiedAPKPrimary(name); p.Name != "" {
		t.Fatalf("accepted missing origin: %+v", p)
	}
}
