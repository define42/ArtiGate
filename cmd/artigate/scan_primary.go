package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"

	"golang.org/x/mod/module"
)

// A package asserted by a signed ecosystem record, bound to its primary file.
// Package names are never inferred from uploads or other untyped filenames.
type scanPrimaryPackage struct {
	Name, Version, Type, Language, PURL, SHA256 string
	VerifyOnly                                  bool
	APK                                         *scanAPKMetadata
}

func primaryScanPackages(m BundleManifest) map[string]scanPrimaryPackage {
	result := npmScanExpectations(m.Npm)
	for _, mod := range m.Modules {
		if file, ok := primaryGoZip(mod); ok {
			result[file.Path] = newScanPrimary(mod.Module, mod.Version, "go-module", "go", "golang", file.SHA256)
		}
	}
	if m.Crates != nil {
		for _, crate := range m.Crates.Crates {
			result[crate.Path] = newScanPrimary(crate.Name, crate.Version, "rust-crate", "rust", "cargo", crate.SHA256)
		}
	}
	if m.Nuget != nil {
		for _, pkg := range m.Nuget.Packages {
			result[pkg.Path] = newScanPrimary(pkg.ID, pkg.Version, "dotnet", "dotnet", "nuget", pkg.SHA256)
		}
	}
	if m.RubyGems != nil {
		for _, gem := range m.RubyGems.Gems {
			result[gem.Path] = gemScanPrimary(gem)
		}
	}
	return result
}

// npm tarballs are cataloged by Syft. The signed identity lets the UI
// report a missed primary package without synthesizing it in the inventory.
func npmScanExpectations(m *NpmManifest) map[string]scanPrimaryPackage {
	result := make(map[string]scanPrimaryPackage)
	if m != nil {
		for _, p := range m.Packages {
			result[p.Path] = scanPrimaryPackage{Name: p.Name, Version: p.Version, Type: "npm", SHA256: p.SHA256, VerifyOnly: true}
		}
	}
	return result
}

func gemScanPrimary(gem GemVersion) scanPrimaryPackage {
	pkg := newScanPrimary(gem.Name, gem.Version, "gem", "ruby", "gem", gem.SHA256)
	if gem.Platform != "" && gem.Platform != "ruby" {
		pkg.PURL += "?platform=" + url.QueryEscape(gem.Platform)
	}
	return pkg
}

func primaryGoZip(mod ManifestMod) (ManifestFile, bool) {
	file := mod.Files["zip"]
	modulePath, pathErr := module.EscapePath(mod.Module)
	version, versionErr := module.EscapeVersion(mod.Version)
	valid := pathErr == nil && versionErr == nil && module.Check(mod.Module, mod.Version) == nil
	return file, valid && file.Path == modulePath+"/@v/"+version+".zip"
}

func newScanPrimary(name, version, kind, language, scheme, sum string) scanPrimaryPackage {
	encoded := strings.ReplaceAll(url.QueryEscape(name), "%2F", "/")
	return scanPrimaryPackage{Name: name, Version: version, Type: kind, Language: language, PURL: "pkg:" + scheme + "/" + encoded + "@" + url.QueryEscape(version), SHA256: sum}
}

// Preserve the scanner's inventory and all unrelated document fields. The
// additional evidence explicitly identifies the signed manifest as its source.
func (p scanPrimaryPackage) syftPackage() (string, []byte, error) {
	id := sha256Hex([]byte("artigate-signed-manifest\x00" + p.PURL + "\x00" + p.SHA256))
	value := map[string]any{
		"id": id, "name": p.Name, "version": p.Version, "type": p.Type, "language": p.Language,
		"purl": p.PURL, "foundBy": "artigate-signed-manifest",
		"locations": []any{}, "licenses": []any{}, "cpes": []any{},
	}
	if p.APK != nil {
		value["metadataType"] = "apk-db-entry"
		value["metadata"] = p.APK
	}
	b, err := json.Marshal(value)
	return id, b, err
}

type sbomArray struct {
	end      int64 // offset of the closing bracket
	hasItems bool
}

type sbomChange struct {
	start, end int64
	data       []byte
}

type primarySBOM struct {
	primary                  scanPrimaryPackage
	found                    bool
	sourceID                 string
	artifacts, relationships sbomArray
	distro                   sbomChange
	end                      int64 // offset of the closing brace
}

func enrichScanSBOM(ctx context.Context, sbomPath string, primary scanPrimaryPackage, distro scanDistroContext) error {
	if primary.VerifyOnly {
		primary = scanPrimaryPackage{}
	}
	osRelease := distro.syftDistro()
	if primary.Name == "" && len(osRelease) == 0 {
		return nil
	}
	f, err := os.Open(sbomPath)
	if err != nil {
		return err
	}
	defer f.Close()
	doc := primarySBOM{primary: primary}
	d := json.NewDecoder(containerIntegrityReader{ctx: ctx, reader: f})
	if err := doc.read(d); err != nil {
		return err
	}
	changes, err := doc.changes(osRelease)
	if err != nil || len(changes) == 0 {
		return err
	}
	return applySBOMChanges(ctx, f, changes)
}

func (s *primarySBOM) read(d *json.Decoder) error {
	if _, err := beginContainerIntegrityJSON(d, '{', false); err != nil {
		return err
	}
	for d.More() {
		key, err := containerIntegrityJSONKey(d)
		if err != nil {
			return err
		}
		if err := s.field(d, key); err != nil {
			return err
		}
	}
	if err := endContainerIntegrityJSON(d, '}'); err != nil {
		return err
	}
	s.end = d.InputOffset() - 1
	if s.artifacts.end == 0 {
		return errors.New("Syft inventory is missing its artifacts array")
	}
	return finishContainerIntegrityJSON(d)
}

func (s *primarySBOM) field(d *json.Decoder, key string) error {
	switch key {
	case "artifacts":
		return s.artifacts.read(d, s.checkPackage)
	case "artifactRelationships":
		return s.relationships.read(d, skipContainerIntegrityJSON)
	case "source":
		var source struct {
			ID string `json:"id"`
		}
		if err := d.Decode(&source); err != nil {
			return err
		}
		s.sourceID = source.ID
	case "distro":
		s.distro.start = d.InputOffset()
		if err := skipContainerIntegrityJSON(d); err != nil {
			return err
		}
		s.distro.end = d.InputOffset()
	default:
		return skipContainerIntegrityJSON(d)
	}
	return nil
}

func (a *sbomArray) read(d *json.Decoder, item func(*json.Decoder) error) error {
	if a.end != 0 {
		return errors.New("duplicate Syft inventory array")
	}
	if _, err := beginContainerIntegrityJSON(d, '[', false); err != nil {
		return err
	}
	a.hasItems = d.More()
	for d.More() {
		if err := item(d); err != nil {
			return err
		}
	}
	if err := endContainerIntegrityJSON(d, ']'); err != nil {
		return err
	}
	a.end = d.InputOffset() - 1
	return nil
}

func (s *primarySBOM) checkPackage(d *json.Decoder) error {
	var p catalogPackageRecord
	if err := d.Decode(&p); err != nil {
		return err
	}
	if matchesScanPackage(s.primary.Type, s.primary.Name, s.primary.Version, p) {
		s.found = true
	}
	return nil
}

func (a *sbomArray) appendItem(value []byte) sbomChange {
	if a.hasItems {
		value = append([]byte{','}, value...)
	}
	return sbomChange{a.end, a.end, value}
}

func (s *primarySBOM) changes(distro map[string]string) ([]sbomChange, error) {
	changes, err := s.packageChanges()
	if err != nil || len(distro) == 0 {
		return changes, err
	}
	data, err := json.Marshal(distro)
	if err != nil {
		return nil, err
	}
	release := s.distro
	if release.end == 0 {
		release = sbomChange{s.end, s.end, []byte(`,"distro":`)}
	} else {
		release.data = []byte{':'}
	}
	release.data = append(release.data, data...)
	return append(changes, release), nil
}

func (s *primarySBOM) packageChanges() ([]sbomChange, error) {
	if s.primary.Name == "" || s.found {
		return nil, nil
	}
	id, b, err := s.primary.syftPackage()
	if err != nil {
		return nil, err
	}
	changes := []sbomChange{s.artifacts.appendItem(b)}
	if s.sourceID == "" {
		return changes, nil
	}
	rel, err := json.Marshal(map[string]string{"parent": s.sourceID, "child": id, "type": "contains"})
	if err != nil {
		return nil, err
	}
	if s.relationships.end != 0 {
		return append(changes, s.relationships.appendItem(rel)), nil
	}
	data := append([]byte(`,"artifactRelationships":[`), rel...)
	return append(changes, sbomChange{s.end, s.end, append(data, ']')}), nil
}

// Only small insertions/replacements are buffered; native Syft inventories
// can contain very large inventories of archived files.
func applySBOMChanges(ctx context.Context, f *os.File, changes []sbomChange) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].start < changes[j].start })
	var readers []io.Reader
	offset := int64(0)
	size := info.Size()
	for _, change := range changes {
		readers = append(readers, io.NewSectionReader(f, offset, change.start-offset), bytes.NewReader(change.data))
		offset = change.end
		size += int64(len(change.data)) - (change.end - change.start)
	}
	readers = append(readers, io.NewSectionReader(f, offset, info.Size()-offset))
	_, err = writeStreamAtomicLimit(f.Name(), containerIntegrityReader{ctx: ctx, reader: io.MultiReader(readers...)}, size)
	return err
}
