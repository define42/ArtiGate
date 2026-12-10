package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCatalogGrypeProvenance(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const valid = `"descriptor":{"timestamp":"2020-01-03T00:00:00Z","db":{"status":{"built":"2020-01-02T00:00:00Z","schemaVersion":"v6.1","valid":true}}}`
	for _, tc := range []struct {
		name, json         string
		wantBuild, badJSON bool
	}{
		{"current", `{"matches":[],"ignored":[{"metadata":null}],` + valid + `}`, true, false},
		{"legacy", `{"matches":[]}`, false, false},
		{"invalid-db", `{"matches":[],"descriptor":{"db":{"status":{"built":"2020-01-02T00:00:00Z","schemaVersion":"v6.1","valid":false}}}}`, false, false},
		{"missing-array", `{` + valid + `}`, false, true},
		{"duplicate", `{"matches":[],` + valid + `,` + valid + `}`, false, true},
		{"truncated", `{"matches":[{}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(root.Name(), tc.name), []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			p, err := readCatalogGrypeProvenance(context.Background(), root, tc.name)
			if (err != nil) != tc.badJSON {
				t.Fatalf("read provenance: %v", err)
			}
			if err == nil && (p.DBTime() > 0) != tc.wantBuild {
				t.Fatalf("unexpected provenance %+v", p)
			}
		})
	}
}
