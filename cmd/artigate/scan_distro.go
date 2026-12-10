package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// scanDistroContext is bound to the exact package bytes named by a signed
// manifest record. An empty ID/version leaves advisory coverage unknown.
type scanDistroContext struct {
	SHA256, ID, Version                      string
	PackageName, PackageVersion, PackageType string
	APKOrigin, APKArch                       string
}

func (d scanDistroContext) syftDistro() map[string]string {
	if d.ID == "" || d.Version == "" {
		return nil
	}
	return map[string]string{"id": d.ID, "versionID": d.Version}
}

type scanDistroContexts map[string]scanDistroContext

func (ds scanDistroContexts) add(file, digest, name, version, kind string, d scanDistroContext) {
	d.SHA256, d.PackageName, d.PackageVersion, d.PackageType = digest, name, version, kind
	// A shared APT pool file can appear in more than one release. There is
	// no single vendor advisory namespace if the associations disagree.
	if prior, ok := ds[file]; ok && prior != d {
		if prior.SHA256 != digest || prior.PackageName != name || prior.PackageVersion != version || prior.PackageType != kind || prior.APKOrigin != d.APKOrigin || prior.APKArch != d.APKArch {
			ds[file] = scanDistroContext{}
			return
		}
		d.ID, d.Version = "", ""
	}
	ds[file] = d
}

func distroScanContexts(m BundleManifest) map[string]scanDistroContext {
	out := make(scanDistroContexts)
	if m.Apt != nil {
		for _, mirror := range m.Apt.Mirrors {
			out.addAptMirror(mirror)
		}
	}
	if m.Rpm != nil {
		for _, mirror := range m.Rpm.Mirrors {
			distro := rpmScanDistro(mirror.BaseURL)
			for _, pkg := range mirror.Packages {
				out.add(rpmFileRel(mirror.Name, pkg.Location), pkg.SHA256, pkg.Name, rpmScanVersion(pkg), "rpm", distro)
			}
		}
	}
	if m.Apk != nil {
		for _, mirror := range m.Apk.Mirrors {
			for _, pkg := range mirror.Packages {
				rel := apkFileRel(mirror.Name, pkg.Branch, pkg.Repository, pkg.Arch, pkg.Filename)
				d := apkScanDistro(mirror.URI, pkg.Branch, pkg.Repository)
				d.APKOrigin, d.APKArch = apkStanzaField(pkg.Stanza, "o"), apkStanzaField(pkg.Stanza, "A")
				out.add(rel, pkg.SHA256, pkg.Name, pkg.Version, "apk", d)
			}
		}
	}
	return out
}

func (ds scanDistroContexts) addAptMirror(m AptMirror) {
	suites := make(map[string]scanDistroContext)
	for _, s := range m.Suites {
		d := pinnedAptScanDistro(m.URI, s.Name)
		if s.ReleaseDistro != "" || s.ReleaseVersion != "" {
			d = normalizedAptDistro(s.ReleaseDistro, s.ReleaseVersion)
		}
		suites[s.Name] = d
	}
	for _, p := range m.Packages {
		ds.add(aptFileRel(m.Name, p.Filename), p.SHA256, p.Package, p.Version, "deb", suites[p.Suite])
	}
}

// Restrict advisory identity to distribution-operated archives. A third party
// can publish a repository for Ubuntu without shipping Ubuntu's binary builds.
func officialAptDistro(uri string) string {
	switch strings.TrimSuffix(uri, "/") {
	case "https://deb.debian.org/debian", "https://deb.debian.org/debian-security", "https://security.debian.org/debian-security", "https://ftp.debian.org/debian":
		return "debian"
	case "https://archive.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu", "https://ports.ubuntu.com/ubuntu-ports":
		return "ubuntu"
	}
	return ""
}

// aptReleaseScanDistro runs on the low side after fetchAptRelease verifies the
// signature if a keyring was configured. On private mirrors only a keyring
// trusted specifically for that distribution can vouch for the Origin.
func aptReleaseScanDistro(uri, verifiedKeyring string, release map[string]string) scanDistroContext {
	id := strings.ToLower(release["Origin"])
	if id != "debian" && id != "ubuntu" {
		return scanDistroContext{}
	}
	if officialAptDistro(uri) != id && !isAptArchiveKeyring(verifiedKeyring, id) {
		return scanDistroContext{}
	}
	return normalizedAptDistro(id, release["Version"])
}

func normalizedAptDistro(id, version string) scanDistroContext {
	if !aptReleaseVersionRE.MatchString(version) {
		return scanDistroContext{}
	}
	switch id {
	case "debian":
		version, _, _ = strings.Cut(version, ".") // Debian advisories are per major release.
	case "ubuntu":
		if !strings.Contains(version, ".") {
			return scanDistroContext{}
		}
	default:
		return scanDistroContext{}
	}
	return scanDistroContext{ID: id, Version: version}
}

func isAptArchiveKeyring(path, distro string) bool {
	if path == "" {
		return false
	}
	actual, err := os.Stat(path)
	if err != nil {
		return false
	}
	expected, err := os.Stat(filepath.Join("/usr/share/keyrings", distro+"-archive-keyring.gpg"))
	return err == nil && os.SameFile(actual, expected)
}

var aptReleaseVersionRE = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,2})?$`)

func pinnedAptScanDistro(uri, suite string) scanDistroContext {
	id := officialAptDistro(uri)
	release, pocket, _ := strings.Cut(suite, "-")
	switch pocket {
	case "", "security", "updates":
	default:
		return scanDistroContext{}
	}
	version := ""
	switch id {
	case "debian":
		version = map[string]string{"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13"}[release]
	case "ubuntu":
		version = map[string]string{"bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "resolute": "26.04"}[release]
	}
	if version == "" {
		return scanDistroContext{}
	}
	return scanDistroContext{ID: id, Version: version}
}

func rpmScanVersion(p RpmPackage) string {
	if p.Epoch != "" && p.Epoch != "0" {
		return p.Epoch + ":" + p.Version
	}
	return p.Version
}

// Package release suffixes such as ".el9" identify neither an exact vendor
// nor whose backported fixes apply. Only recognize an official distribution
// repository layout with an explicit stable release.
var rockyScanRepoRE = regexp.MustCompile(`^https://dl\.rockylinux\.org/pub/rocky/([0-9]{1,2})/(?:BaseOS|AppStream|CRB|extras)/[A-Za-z0-9_]+/os/?$`)

var fedoraScanRepoRE = regexp.MustCompile(`^https://(?:download\.fedoraproject\.org/pub|dl\.fedoraproject\.org/pub)/fedora/linux/(?:releases/([0-9]{1,3})/Everything/[A-Za-z0-9_]+/os|updates/([0-9]{1,3})/Everything/[A-Za-z0-9_]+)/?$`)

func rpmScanDistro(base string) scanDistroContext {
	if match := rockyScanRepoRE.FindStringSubmatch(base); match != nil {
		return scanDistroContext{ID: "rocky", Version: match[1]}
	}
	if match := fedoraScanRepoRE.FindStringSubmatch(base); match != nil {
		return scanDistroContext{ID: "fedora", Version: match[1] + match[2]}
	}
	return scanDistroContext{}
}

var alpineScanBranchRE = regexp.MustCompile(`^v[0-9]{1,2}\.[0-9]{1,2}$`)

func apkScanDistro(uri, branch, repo string) scanDistroContext {
	switch strings.TrimSuffix(uri, "/") {
	case "https://dl-cdn.alpinelinux.org/alpine", "https://cdn.alpinelinux.org":
	default:
		return scanDistroContext{}
	}
	if !alpineScanBranchRE.MatchString(branch) {
		return scanDistroContext{}
	}
	if repo != "main" && repo != "community" {
		return scanDistroContext{}
	}
	return scanDistroContext{ID: "alpine", Version: branch[1:]}
}
