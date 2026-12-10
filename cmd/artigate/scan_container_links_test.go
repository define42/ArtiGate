package main

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestContainerSecurityLinks(t *testing.T) {
	s := newTestHighServer(t, nil)
	repo := ContainerRepo{Registry: "example.com", Repository: "team/demo"}
	digest := func(label string) string { return containerSHA([]byte(label)) }
	layer := ContainerBlob{Digest: digest("payload")}
	config := ContainerBlob{Digest: digest("config")}
	attachment := ContainerArtifact{
		Digest: digest("sig"), Blobs: []ContainerBlob{config, layer},
		Manifests: []ContainerIndex{{Digest: digest("child")}},
	}
	for _, tt := range []struct {
		name        string
		configMedia string
		opaque      bool
	}{
		{"image", "application/vnd.oci.image.config.v1+json", false},
		{"opaque", "application/example.config.v1+json", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := []byte(`{"schemaVersion":2,"config":{"mediaType":"` + tt.configMedia + `"}}`)
			img := ContainerImage{
				Digest: containerSHA(body), MediaType: mtOCIManifest,
				Index: &ContainerIndex{Digest: digest("index")}, Blobs: []ContainerBlob{config, layer},
				Artifacts: []ContainerArtifact{attachment},
			}
			file := s.containerBlobPath(img.Digest)
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, file, body)
			links := s.containerSecurityLinks(repo, img)
			want := map[string]string{}
			for _, sum := range []string{config.Digest, layer.Digest, img.Index.Digest, attachment.Digest, digest("child")} {
				want[sum] = containerBlobRel(sum)
			}
			want[img.Digest] = containerScanSubject(repo, img)
			if tt.opaque {
				want[img.Digest] = containerBlobRel(img.Digest)
			}
			for _, link := range links {
				u, err := url.Parse(link.URL)
				if err != nil {
					t.Fatal(err)
				}
				sum := "sha256:" + u.Query().Get("sha256")
				if u.Path != "/reports/artifact" || u.Query().Get("subject") != want[sum] {
					t.Errorf("unexpected link %s", link.URL)
				}
				delete(want, sum)
			}
			if len(want) != 0 {
				t.Errorf("missing reports %v", want)
			}
		})
	}
}
