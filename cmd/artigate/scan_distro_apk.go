package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"io"
	"net/url"
	"os"
	"path"
	"strings"
)

// These are the fields Grype consumes from Syft's apk-db-entry metadata.
// The origin package is critical for subpackages, e.g. libcrypto3 advisories
// are recorded for the openssl source package.
type scanAPKMetadata struct {
	Name    string `json:"package"`
	Version string `json:"version"`
	Arch    string `json:"architecture"`
	Origin  string `json:"originPackage"`
}

// Only the signed manifest's exact file is eligible. Require its .PKGINFO
// to agree with the signed index before adding a missing package to the SBOM.
// Unrecognized formats and missing evidence keep their incomplete coverage.
func (d scanDistroContext) verifiedAPKPrimary(filename string) scanPrimaryPackage {
	expect := scanAPKMetadata{d.PackageName, d.PackageVersion, d.APKArch, d.APKOrigin}
	if d.PackageType != "apk" || expect.Origin == "" || expect.Arch == "" || !recoveryValidDigest(d.SHA256) {
		return scanPrimaryPackage{}
	}
	if got, ok := readAPKScanMetadata(filename); !ok || got != expect {
		return scanPrimaryPackage{}
	}
	p := newScanPrimary(expect.Name, expect.Version, "apk", "", "apk", d.SHA256)
	if d.ID == "alpine" {
		p.PURL = strings.Replace(p.PURL, "pkg:apk/", "pkg:apk/alpine/", 1)
	}
	p.PURL += "?arch=" + url.QueryEscape(expect.Arch)
	p.APK = &expect
	return p
}

func readAPKScanMetadata(filename string) (scanAPKMetadata, bool) {
	f, err := os.Open(filename)
	if err != nil {
		return scanAPKMetadata{}, false
	}
	defer f.Close()
	start, end, err := apkControlSegment(f)
	if err != nil {
		return scanAPKMetadata{}, false
	}
	gz, err := gzip.NewReader(io.NewSectionReader(f, start, end-start))
	if err != nil {
		return scanAPKMetadata{}, false
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, apkMaxControlBytes))
	h, err := tr.Next()
	if err != nil || h.Typeflag != tar.TypeReg || path.Clean(h.Name) != ".PKGINFO" || h.Size > apkMaxControlBytes {
		return scanAPKMetadata{}, false
	}
	return parseAPKScanMetadata(tr)
}

func parseAPKScanMetadata(body io.Reader) (scanAPKMetadata, bool) {
	var metadata scanAPKMetadata
	fields := map[string]*string{"pkgname": &metadata.Name, "pkgver": &metadata.Version, "arch": &metadata.Arch, "origin": &metadata.Origin}
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		key, value, _ := strings.Cut(scanner.Text(), " = ")
		if dst, ok := fields[key]; ok {
			if *dst != "" || value == "" {
				return scanAPKMetadata{}, false
			}
			*dst = value
		}
	}
	return metadata, scanner.Err() == nil && metadata.Name != "" && metadata.Version != "" && metadata.Arch != "" && metadata.Origin != ""
}
