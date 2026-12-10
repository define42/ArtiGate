package main

import (
	"context"
	"os"
	"path"
	"path/filepath"
)

func (b *bundleScanner) catalogManifest(ctx context.Context, manifest BundleManifest) error {
	if err := b.scanImages(ctx, manifest.Containers); err != nil {
		return err
	}
	hfFiles, err := b.scanHFRepos(ctx, manifest.HuggingFace)
	if err != nil {
		return err
	}
	goFiles := goBundleFilePaths(manifest)
	primaries := primaryScanPackages(manifest)
	distros := distroScanContexts(manifest)
	for _, f := range manifest.Files {
		if hfFiles[f.Path] || (b.imageFiles[f.Path] && !b.rawImageFiles[f.Path]) {
			continue
		}
		rel := scanFileRel(f, goFiles)
		source := "file:" + filepath.Join(b.files, filepath.FromSlash(rel))
		primary := primaries[f.Path]
		if primary.SHA256 != f.SHA256 {
			primary = scanPrimaryPackage{}
		}
		distro := distros[f.Path]
		if distro.SHA256 != f.SHA256 {
			distro = scanDistroContext{}
		}
		if err := b.scanPrimary(ctx, rel, f.SHA256, source, primary, distro); err != nil {
			return err
		}
	}
	return nil
}

func hfScanFileSubject(repo, revision, filePath string) string {
	return "hf/repos/" + repo + "@" + revision + "/" + filePath
}

// The signed snapshot gives each blob a filename and a pinned repository
// identity. Both matter when the same bytes appear under different names.
func (b *bundleScanner) scanHFRepos(ctx context.Context, hf *HFManifest) (map[string]bool, error) {
	if hf == nil || len(hf.Repos) == 0 {
		return nil, nil
	}
	files := make(map[string]bool)
	seen := make(map[[2]string]bool)
	for _, repo := range hf.Repos {
		for _, file := range repo.Files {
			name := hfScanFileSubject(repo.Org+"/"+repo.Name, repo.Revision, file.Path)
			key := [2]string{name, file.SHA256}
			if seen[key] {
				continue
			}
			if err := b.scanHFFile(ctx, name, file); err != nil {
				return nil, err
			}
			seen[key] = true
			files[hfBlobRel(file.SHA256)] = true
		}
	}
	keepHFVariantScans(files, hf.Models)
	return files, nil
}

// GGUF variants have blob-level dashboard links. If a snapshot and a
// variant share a blob, retain its independent blob-level report.
func keepHFVariantScans(snapshotOnly map[string]bool, models []HFModel) {
	for _, model := range models {
		for _, v := range model.Variants {
			delete(snapshotOnly, hfBlobRel(v.Digest))
			for _, blob := range v.Blobs {
				delete(snapshotOnly, hfBlobRel(blob.Digest))
			}
		}
	}
}

func (b *bundleScanner) scanHFFile(ctx context.Context, name string, file HFRepoFile) error {
	stage := filepath.Join(filepath.Dir(b.work), "hf-input")
	defer os.RemoveAll(stage)
	return b.scanWithSource(ctx, name, file.SHA256, func() (string, error) {
		if err := validateRelPath(file.Path); err != nil {
			return "", err
		}
		if err := os.RemoveAll(stage); err != nil {
			return "", err
		}
		if err := os.Mkdir(stage, 0o700); err != nil {
			return "", err
		}
		named := filepath.Join(stage, path.Base(file.Path))
		source := filepath.Join(b.files, filepath.FromSlash(hfBlobRel(file.SHA256)))
		if err := linkOrCopyFileWithSync(source, named, fsyncDir); err != nil {
			return "", err
		}
		return "file:" + named, nil
	})
}
