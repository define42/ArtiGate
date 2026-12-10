package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareImageScanLayout(t *testing.T) {
	hs := &HighServer{downloadDir: t.TempDir()}
	fix := makeFakeImage("installed layer")
	img := artifactStoreStageImage(t, hs, fix, "stable")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := prepareImageScan(canceled, hs.downloadDir, t.TempDir(), img); !errors.Is(err, context.Canceled) {
		t.Fatalf("image assembly ignored cancellation: %v", err)
	}
	// The multi-platform index and its other children need not be present
	// to scan the linux/amd64 image selected during collection.
	img.Index = &ContainerIndex{Digest: containerSHA(fix.index), Size: int64(len(fix.index)), MediaType: mtDockerList}
	source, err := prepareImageScan(t.Context(), hs.downloadDir, t.TempDir(), img)
	if err != nil {
		t.Fatal(err)
	}
	layout, ok := strings.CutPrefix(source, "oci-dir:")
	if !ok || !filepath.IsAbs(layout) {
		t.Fatalf("unexpected Syft source %q", source)
	}
	body, err := os.ReadFile(filepath.Join(layout, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index ociReferrersIndex
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatal(err)
	}
	if index.SchemaVersion != 2 || index.MediaType != mtOCIIndex || len(index.Manifests) != 1 {
		t.Fatalf("unexpected OCI index %+v", index)
	}
	desc := index.Manifests[0]
	if desc.Digest != img.Digest || desc.Size != img.Size || desc.MediaType != img.MediaType {
		t.Fatalf("index selected %+v", desc)
	}
	for _, want := range [][]byte{fix.manifest, fix.config, fix.layer} {
		got, err := os.ReadFile(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(containerSHA(want), "sha256:")))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("blob %s differs from installed content: %v", containerSHA(want), err)
		}
	}
	marker, err := os.ReadFile(filepath.Join(layout, "oci-layout"))
	if err != nil || string(marker) != `{"imageLayoutVersion":"1.0.0"}` {
		t.Fatalf("layout marker %q, err %v", marker, err)
	}
}

func TestPrepareImageScanOpaque(t *testing.T) {
	hs := &HighServer{downloadDir: t.TempDir()}
	for _, body := range []string{
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json"},"artifactType":"application/example"}`,
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
	} {
		var m ociManifest
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		img := ContainerImage{Digest: containerSHA([]byte(body)), MediaType: m.MediaType, Size: int64(len(body))}
		covR2WriteFile(t, hs.containerBlobPath(img.Digest), []byte(body))
		if _, err := prepareImageScan(t.Context(), hs.downloadDir, t.TempDir(), img); !errors.Is(err, errScanNotImage) {
			t.Fatalf("expected opaque artifact, got %v", err)
		}
	}
}

func TestPrepareImageScanRejectsBadContent(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*testing.T, *HighServer, *ContainerImage)
	}{
		{"unrecorded layer", func(_ *testing.T, _ *HighServer, img *ContainerImage) { img.Blobs = img.Blobs[:1] }},
		{"unsafe digest", func(_ *testing.T, _ *HighServer, img *ContainerImage) { img.Digest = "../../outside" }},
		{"corrupt layer", func(t *testing.T, hs *HighServer, img *ContainerImage) {
			writeFile(t, hs.containerBlobPath(img.Blobs[1].Digest), []byte("wrong"))
		}},
		{"escaped symlink", func(t *testing.T, hs *HighServer, img *ContainerImage) {
			layer := hs.containerBlobPath(img.Blobs[1].Digest)
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.Rename(layer, outside); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, layer); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hs := &HighServer{downloadDir: t.TempDir()}
			img := artifactStoreStageImage(t, hs, makeFakeImage("layer"), "v1")
			tt.mutate(t, hs, &img)
			if source, err := prepareImageScan(t.Context(), hs.downloadDir, t.TempDir(), img); err == nil || errors.Is(err, errScanNotImage) || source != "" {
				t.Fatalf("malformed image returned source %q, err %v", source, err)
			}
		})
	}
}

// A job can stop after its first image, before the whole manifest has a saved
// inventory. Rewalking the manifest must reuse that image's durable SBOM.
func TestScanImageResumesCheckpointWithoutBlobs(t *testing.T) {
	hs := &HighServer{downloadDir: t.TempDir()}
	img := artifactStoreStageImage(t, hs, makeFakeImage("layer"), "stable")
	repo := ContainerRepo{Registry: "registry.test", Repository: "app"}
	bin, job := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	installScanStub(t, bin, "syft", `echo '{"artifacts":[]}'`)
	attempt := func() *bundleScanner {
		return &bundleScanner{
			id: "containers-bundle-000001", files: hs.downloadDir, work: filepath.Join(job, "reports"),
			scratch: filepath.Join(job, "scratch"), imageFiles: make(map[string]bool), rawImageFiles: make(map[string]bool),
		}
	}
	first := attempt()
	if err := first.scanImage(t.Context(), repo, img); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(hs.downloadDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(bin, "syft")); err != nil {
		t.Fatal(err)
	}
	restart := attempt()
	if err := restart.scanImage(t.Context(), repo, img); err != nil {
		t.Fatal(err)
	}
	if len(restart.entries) != 1 || !restart.entries[0].Context.Image || restart.entries[0] != first.entries[0] {
		t.Fatalf("lost checkpointed image identity: %+v", restart.entries)
	}
}
