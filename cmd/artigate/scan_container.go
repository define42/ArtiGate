package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var errScanNotImage = errors.New("container manifest describes an opaque artifact")

// prepareImageScan builds a private OCI image layout from the installed store.
// Only the selected platform is present locally. Its config and layers may
// have arrived in earlier bundles. The caller owns tempDir and its cleanup.
func prepareImageScan(ctx context.Context, downloadDir, tempDir string, img ContainerImage) (string, error) {
	if !isContainerDocumentType(img.MediaType) || img.Size <= 0 || img.Size > maxServedManifestBytes {
		return "", errors.New("invalid image manifest media type or size")
	}
	store, err := os.OpenRoot(downloadDir)
	if err != nil {
		return "", err
	}
	defer store.Close()
	layout, err := os.MkdirTemp(tempDir, "oci-")
	if err != nil {
		return "", err
	}
	blobs := filepath.Join(layout, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		return "", err
	}
	record := ContainerBlob{Digest: img.Digest, Size: img.Size}
	if err := copyScanBlob(ctx, store, blobs, record); err != nil {
		return "", err
	}
	body, err := os.ReadFile(filepath.Join(blobs, strings.TrimPrefix(img.Digest, "sha256:")))
	if err != nil {
		return "", err
	}
	if err := stageScanImageContents(ctx, store, blobs, img, body); err != nil {
		return "", err
	}
	index := ociReferrersIndex{SchemaVersion: 2, MediaType: mtOCIIndex, Manifests: []ociDescriptor{
		{Digest: img.Digest, Size: img.Size, MediaType: img.MediaType, Platform: &ociPlatform{OS: "linux", Architecture: "amd64"}},
	}}
	if err := writeJSONAtomic(filepath.Join(layout, "index.json"), index, 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(layout, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		return "", err
	}
	absolute, err := filepath.Abs(layout)
	if err != nil {
		return "", err
	}
	return "oci-dir:" + absolute, nil
}

func stageScanImageContents(ctx context.Context, store *os.Root, blobs string, img ContainerImage, body []byte) error {
	var manifest struct {
		ociManifest

		SchemaVersion int `json:"schemaVersion"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return err
	}
	if manifest.SchemaVersion != 2 || (manifest.MediaType != "" && manifest.MediaType != img.MediaType) {
		return errors.New("image manifest schema or media type mismatch")
	}
	if isContainerIndexType(img.MediaType) || isContainerArtifactDocument(manifest.ociManifest, img.MediaType) {
		return errScanNotImage
	}
	// The store is shared across repositories. Copy only descriptors present
	// in both the exact image manifest and its authorized bundle metadata.
	authorized := make(map[ContainerBlob]bool, len(img.Blobs))
	for _, blob := range img.Blobs {
		authorized[blob] = true
	}
	staged := make(map[ContainerBlob]bool)
	for _, desc := range append([]ociDescriptor{manifest.Config}, manifest.Layers...) {
		blob := ContainerBlob{Digest: desc.Digest, Size: desc.Size}
		if !authorized[blob] {
			return fmt.Errorf("unrecorded scan blob %q", blob.Digest)
		}
		if staged[blob] {
			continue
		}
		if err := copyScanBlob(ctx, store, blobs, blob); err != nil {
			return err
		}
		staged[blob] = true
	}
	return nil
}

func copyScanBlob(ctx context.Context, store *os.Root, blobs string, blob ContainerBlob) error {
	if !containerDigestRE.MatchString(blob.Digest) || blob.Size < 0 {
		return fmt.Errorf("invalid scan blob descriptor %q", blob.Digest)
	}
	rel := containerBlobRel(blob.Digest)
	st, err := store.Stat(rel)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != blob.Size {
		return fmt.Errorf("scan blob %s is not a regular file of size %d", blob.Digest, blob.Size)
	}
	in, err := store.Open(rel)
	if err != nil {
		return err
	}
	defer in.Close()
	name := strings.TrimPrefix(blob.Digest, "sha256:")
	out, err := os.OpenFile(filepath.Join(blobs, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, copyErr := io.CopyN(io.MultiWriter(out, hash), containerIntegrityReader{ctx: ctx, reader: in}, blob.Size)
	if err := errors.Join(copyErr, out.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != name {
		return fmt.Errorf("scan blob %s SHA-256 mismatch", blob.Digest)
	}
	return nil
}
