package main

import (
	"path"
	"strings"
)

// scanArtifactContext identifies the expected primary package and any
// distribution established by the verified mirror data. Older bundle scan
// indexes have none of these fields.
type scanArtifactContext struct {
	PackageType    string `json:"package_type,omitempty"`
	PackageName    string `json:"package_name,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	DistroID       string `json:"distro_id,omitempty"`
	DistroVersion  string `json:"distro_version,omitempty"`
	Image          bool   `json:"image,omitempty"`
}

type catalogDistro struct {
	ID        string `json:"id"`
	VersionID string `json:"versionID"`
}

func (c scanArtifactContext) matchesPackage(p catalogPackageRecord) bool {
	return matchesScanPackage(c.PackageType, c.PackageName, c.PackageVersion, p)
}

func matchesScanPackage(kind, name, version string, p catalogPackageRecord) bool {
	if kind == "" || name == "" || version == "" || kind != p.Type {
		return false
	}
	switch kind {
	case "dotnet":
		return strings.EqualFold(name, p.Name) && version == p.Version
	case "rpm":
		return name == p.Name && strings.TrimPrefix(version, "0:") == strings.TrimPrefix(p.Version, "0:")
	default:
		return name == p.Name && version == p.Version
	}
}

func (c scanArtifactContext) coverage(subject string, matched bool, distro catalogDistro) string {
	if c.Image {
		if distro.ID == "" || distro.VersionID == "" {
			return "Image filesystem scanned. Distribution unidentified."
		}
		return "Image filesystem scanned. Detected distribution " + distro.ID + " " + distro.VersionID + "."
	}
	primary := "Primary package coverage unknown."
	if matched {
		primary = "Verified primary package " + c.PackageName + " " + c.PackageVersion + "."
	} else if c.PackageName != "" {
		primary = "Incomplete inventory. SBOM is missing the expected primary package " + c.PackageName + " " + c.PackageVersion + "."
	}
	if c.DistroID == "" && !nativeScanSubject(subject, c.PackageType) {
		return primary
	}
	if c.DistroID == "" || c.DistroVersion == "" || c.DistroID != distro.ID || c.DistroVersion != distro.VersionID {
		return primary + " Incomplete distribution context."
	}
	return primary + " Verified distribution " + c.DistroID + " " + c.DistroVersion + "."
}

func nativeScanSubject(subject, packageType string) bool {
	switch packageType {
	case "deb", "rpm", "apk":
		return true
	}
	switch strings.ToLower(path.Ext(subject)) {
	case ".deb", ".udeb", ".rpm", ".apk":
		return true
	}
	return false
}
