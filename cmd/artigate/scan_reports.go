package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errScanAwaitingDB = errors.New("waiting for a usable Grype database")

type artifactScanReport struct {
	Context         scanArtifactContext `json:"context,omitzero"`
	Artifact        string              `json:"artifact"`
	SHA256          string              `json:"sha256"`
	SBOM            string              `json:"sbom"`
	Vulnerabilities string              `json:"vulnerabilities"`
}

type bundleScanIndex struct {
	BundleID  string               `json:"bundle_id"`
	Completed time.Time            `json:"completed"`
	Artifacts []artifactScanReport `json:"artifacts"`
}

// Work lives beside the queued snapshot until every subject has a report.
// A failed job retains completed subjects privately for its next attempt.
type bundleScanner struct {
	id, files, work, scratch  string
	entries                   []artifactScanReport
	imageFiles, rawImageFiles map[string]bool
}

func (s *HighServer) generateScanReports(ctx context.Context, manifest BundleManifest, files string) error {
	root := filepath.Join(s.cfg.Root, "scan-reports")
	final := filepath.Join(root, manifest.BundleID)
	if fileExists(filepath.Join(final, "index.json")) {
		// A crash can leave a completed report with its queue entry.
		return syncDirectories(fsyncDir, root)
	}
	job := filepath.Dir(files)
	b := bundleScanner{
		id: manifest.BundleID, files: files, work: filepath.Join(job, "reports"),
		scratch: filepath.Join(job, "scan-tmp"), imageFiles: make(map[string]bool), rawImageFiles: make(map[string]bool),
		entries: []artifactScanReport{},
	}
	if err := os.MkdirAll(b.work, 0o700); err != nil {
		return err
	}
	if err := b.inventory(ctx, manifest); err != nil {
		return err
	}
	if err := purgeScanInputs(filepath.Join(job, "files")); err != nil {
		return err
	}
	if len(b.entries) != 0 && !s.securityStatus().Known {
		return errScanAwaitingDB
	}
	if err := b.matchReports(ctx); err != nil {
		return err
	}
	index := bundleScanIndex{BundleID: b.id, Completed: time.Now().UTC(), Artifacts: b.entries}
	if err := writeJSONAtomic(filepath.Join(b.work, "index.json"), index, 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if err := os.Rename(b.work, final); err != nil {
		return err
	}
	return syncDirectories(fsyncDir, root)
}

func (b *bundleScanner) scanImages(ctx context.Context, containers *ContainerManifest) error {
	if containers == nil {
		return nil
	}
	for _, repo := range containers.Repos {
		for _, img := range repo.Images {
			if err := b.scanImage(ctx, repo, img); err != nil {
				return err
			}
		}
	}
	return nil
}

func containerScanSubject(repo ContainerRepo, img ContainerImage) string {
	name := repo.Registry + "/" + repo.Repository
	if img.Tag != "" {
		name += ":" + img.Tag
	}
	return name + "@" + img.Digest
}

func (b *bundleScanner) scanImage(ctx context.Context, repo ContainerRepo, img ContainerImage) error {
	prepare := func() (string, error) {
		if err := resetScanDir(b.scratch); err != nil {
			return "", err
		}
		return prepareImageScan(ctx, b.files, b.scratch, img)
	}
	defer os.RemoveAll(b.scratch)
	name := containerScanSubject(repo, img)
	err := b.scanWithSource(ctx, name, strings.TrimPrefix(img.Digest, "sha256:"), prepare)
	opaque := errors.Is(err, errScanNotImage)
	if err != nil && !opaque {
		return err
	}
	containerRawScanSubjects(img, opaque, func(_, digest string) {
		b.rawImageFiles[containerBlobRel(digest)] = true
	})
	if !opaque {
		b.entries[len(b.entries)-1].Context.Image = true
		b.imageFiles[containerBlobRel(img.Digest)] = true
		for _, blob := range img.Blobs {
			b.imageFiles[containerBlobRel(blob.Digest)] = true
		}
	}
	return nil
}

// The committed inventory marks the end of Syft work for this bundle. Resume
// matching from saved SBOMs even if the source archive or image is unavailable.
func (b *bundleScanner) inventory(ctx context.Context, manifest BundleManifest) error {
	list := filepath.Join(filepath.Dir(b.work), "inventory.json")
	f, err := os.Open(list)
	if err == nil {
		defer f.Close()
		return json.NewDecoder(containerIntegrityReader{ctx: ctx, reader: f}).Decode(&b.entries)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := b.catalogManifest(ctx, manifest); err != nil {
		return err
	}
	if len(b.entries) == 0 {
		return nil
	}
	// A prior attempt may have renamed a subject checkpoint but failed to
	// sync its parent. Persist all visible checkpoints before the manifest
	// snapshot becomes disposable. Pre-checkpoint jobs can have final pairs
	// in work and no separate sboms directory.
	dirs := []string{b.work}
	if sboms := filepath.Join(filepath.Dir(b.work), "sboms"); dirExists(sboms) {
		dirs = append(dirs, sboms)
	}
	if err := syncDirectories(fsyncDir, dirs...); err != nil {
		return err
	}
	return writeJSONAtomic(list, b.entries, 0o600)
}

func (b *bundleScanner) scanWithSource(ctx context.Context, name, digest string, prepare func() (string, error)) error {
	return b.catalogSubject(ctx, name, digest, prepare, scanPrimaryPackage{}, scanDistroContext{})
}

func (b *bundleScanner) scanPrimary(ctx context.Context, name, digest, source string, primary scanPrimaryPackage, distro scanDistroContext) error {
	return b.catalogSubject(ctx, name, digest, func() (string, error) { return source, nil }, primary, distro)
}

func scanSubjectKey(name, digest string) string {
	// Equal bytes under different names can select different catalogers.
	return sha256Hex([]byte(name + "\x00" + digest))
}

func (b *bundleScanner) catalogSubject(ctx context.Context, name, digest string, prepare func() (string, error), primary scanPrimaryPackage, distro scanDistroContext) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !recoveryValidDigest(digest) {
		return fmt.Errorf("invalid artifact SHA-256 for %q", name)
	}
	key := scanSubjectKey(name, digest)
	saved := filepath.Join(filepath.Dir(b.work), "sboms", key)
	if !fileExists(filepath.Join(b.work, key, "grype.json")) && !fileExists(filepath.Join(saved, "sbom.syft.json")) {
		if err := b.saveSBOM(ctx, saved, name, prepare, primary, distro); err != nil {
			return fmt.Errorf("inventory %q: %w", name, err)
		}
	}
	base := "/reports/" + b.id + "/" + key + "/"
	b.entries = append(b.entries, artifactScanReport{
		Artifact: name, SHA256: digest, SBOM: base + "sbom.syft.json", Vulnerabilities: base + "grype.json",
		Context: expectedScanContext(primary, distro),
	})
	return nil
}

func expectedScanContext(primary scanPrimaryPackage, distro scanDistroContext) scanArtifactContext {
	coverage := scanArtifactContext{PackageName: primary.Name, PackageType: primary.Type, PackageVersion: primary.Version, DistroID: distro.ID, DistroVersion: distro.Version}
	if distro.PackageName != "" {
		coverage.PackageName, coverage.PackageType, coverage.PackageVersion = distro.PackageName, distro.PackageType, distro.PackageVersion
	}
	return coverage
}

func (b *bundleScanner) saveSBOM(ctx context.Context, saved, name string, prepare func() (string, error), primary scanPrimaryPackage, distro scanDistroContext) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	source, err := prepare()
	if err != nil {
		return err
	}
	if filename, local := strings.CutPrefix(source, "file:"); local && distro.PackageType == "apk" {
		primary = distro.verifiedAPKPrimary(filename)
	}
	tmp := filepath.Join(filepath.Dir(b.work), "report-tmp")
	if err := resetScanDir(tmp); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	sbom := filepath.Join(tmp, "sbom.syft.json")
	if err := runSyftReport(ctx, name, source, sbom); err != nil {
		return err
	}
	if err := enrichScanSBOM(ctx, sbom, primary, distro); err != nil {
		return err
	}
	return publishScanDir(tmp, saved)
}

func (b *bundleScanner) matchReports(ctx context.Context) error {
	for _, entry := range b.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := scanSubjectKey(entry.Artifact, entry.SHA256)
		dir := filepath.Join(b.work, key)
		if fileExists(filepath.Join(dir, "grype.json")) {
			continue
		}
		sbom := filepath.Join(filepath.Dir(b.work), "sboms", key, "sbom.syft.json")
		if err := b.matchSBOM(ctx, sbom, dir); err != nil {
			return fmt.Errorf("match %q: %w", entry.Artifact, err)
		}
	}
	return nil
}

func (b *bundleScanner) matchSBOM(ctx context.Context, sbom, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	tmp := filepath.Join(filepath.Dir(b.work), "report-tmp")
	if err := resetScanDir(tmp); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	link := filepath.Join(tmp, "sbom.syft.json")
	if err := os.Link(sbom, link); err != nil {
		if err := copyFileAtomicContent(sbom, link, 0o600); err != nil {
			return err
		}
	}
	report := filepath.Join(tmp, "grype.json")
	if err := runGrypeReport(ctx, link, report); err != nil {
		return err
	}
	if err := archiveScanReport(ctx, tmp, report); err != nil {
		return err
	}
	return publishScanDir(tmp, dir)
}

func resetScanDir(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Mkdir(dir, 0o700)
}

func publishScanDir(tmp, dst string) error {
	if err := fsyncDir(tmp); err != nil {
		return err
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	return syncDirectories(fsyncDir, parent)
}
