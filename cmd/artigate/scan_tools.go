package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// runSyftReport inventories a local source and validates its SBOM in private staging.
func runSyftReport(ctx context.Context, artifactName, source, outputPath string) error {
	kind, path, ok := strings.Cut(source, ":")
	if !ok || path == "" || (kind != "file" && kind != "oci-dir") {
		return errors.New("scanner requires a local file: or oci-dir: source")
	}
	sourcePath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	output, err := filepath.Abs(outputPath)
	if err != nil {
		return err
	}
	// An explicit config prevents either tool discovering configuration next to
	// an imported artifact or enabling online services from a user config.
	config, err := privateScanConfig(filepath.Dir(output))
	if err != nil {
		return err
	}
	defer os.Remove(config)

	name := filepath.Base(sourcePath)
	args := []string{"scan", "--config", config, "--enrich", "none", "--source-name", artifactName, "-o", "syft-json"}
	if kind == "file" {
		// Directory defaults skip installed-package manifests in npm tarballs.
		args = append(args, "--select-catalogers", "+javascript-package-cataloger")
	}
	syft := exec.CommandContext(ctx, "syft", append(args, kind+":"+name)...)
	syft.Dir = filepath.Dir(sourcePath)
	return writeScanOutput(ctx, syft, output, "artifacts")
}

// runGrypeReport rematches an existing Syft inventory against the local DB.
func runGrypeReport(ctx context.Context, sbomPath, outputPath string) error {
	output, err := filepath.Abs(outputPath)
	if err != nil {
		return err
	}
	config, err := privateScanConfig(filepath.Dir(output))
	if err != nil {
		return err
	}
	defer os.Remove(config)
	cmd := exec.CommandContext(ctx, "grype", "--config", config, "-o", "json", "sbom:"+filepath.Base(sbomPath))
	cmd.Dir = filepath.Dir(sbomPath)
	return writeScanOutput(ctx, cmd, output, "matches")
}

func privateScanConfig(dir string) (string, error) {
	file, err := os.CreateTemp(dir, ".artigate-scan-*.yaml")
	if err != nil {
		return "", err
	}
	_, err = file.WriteString("{}\n")
	if err = errors.Join(err, file.Close()); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// Keep cache locations and the operator's database freshness policy. Other
// scanner settings can enable remote enrichment, suppress findings or redirect output.
func offlineScanEnv() []string {
	env := []string{
		"SYFT_CHECK_FOR_APP_UPDATE=false", "SYFT_GOLANG_USE_PACKAGES_LIB=false",
		"GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_AUTO_UPDATE=false",
		"GRYPE_DB_REQUIRE_UPDATE_CHECK=false", "GRYPE_EXTERNAL_SOURCES_ENABLE=false",
		"GOPROXY=off",
	}
	for _, key := range []string{
		"PATH", "HOME", "USERPROFILE", "SystemRoot", "TMP", "TEMP", "TMPDIR", "XDG_CACHE_HOME",
		"SYFT_CACHE_DIR", "SYFT_CACHE_TTL", "GRYPE_DB_CACHE_DIR", "GRYPE_DB_VALIDATE_AGE",
		"GRYPE_DB_MAX_ALLOWED_BUILT_AGE", "GRYPE_DB_VALIDATE_BY_HASH_ON_START",
	} {
		if value, ok := os.LookupEnv(key); ok {
			// Both tools change directory to hide private source paths.
			// Resolve relative cache settings against ArtiGate's working directory.
			if (key == "GRYPE_DB_CACHE_DIR" || key == "SYFT_CACHE_DIR") && value != "" && !strings.HasPrefix(value, "~") {
				if path, err := filepath.Abs(value); err == nil {
					value = path
				}
			}
			env = append(env, key+"="+value)
		}
	}
	return env
}

func writeScanOutput(ctx context.Context, cmd *exec.Cmd, path, arrayKey string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".scan-output-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := runOfflineScanCommand(ctx, cmd, f); err != nil {
		return err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	decoder := json.NewDecoder(containerIntegrityReader{ctx: ctx, reader: f})
	decoder.UseNumber()
	var descriptor scanDescriptorSection
	if err := validateScanOutput(decoder, arrayKey, &descriptor); err != nil {
		return fmt.Errorf("%s output: %w", cmd.Args[0], err)
	}
	return descriptor.writeReport(ctx, f, path)
}

func runOfflineScanCommand(ctx context.Context, cmd *exec.Cmd, output io.Writer) error {
	var diagnostic scanDiagnostic
	cmd.Env = offlineScanEnv()
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = output
	cmd.Stderr = &diagnostic
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s: %w: %s", cmd.Args[0], err, strings.TrimSpace(diagnostic.String()))
	}
	return nil
}

// Validate even large SBOMs and reports one JSON token at a time.
func validateScanOutput(decoder *json.Decoder, arrayKey string, descriptor *scanDescriptorSection) error {
	if _, err := beginContainerIntegrityJSON(decoder, '{', false); err != nil {
		return err
	}
	found := false
	for decoder.More() {
		key, err := containerIntegrityJSONKey(decoder)
		if err != nil {
			return err
		}
		switch key {
		case arrayKey:
			found = true
			err = skipScanArray(decoder)
		case "descriptor":
			err = descriptor.read(decoder)
		default:
			err = skipContainerIntegrityJSON(decoder)
		}
		if err != nil {
			return err
		}
	}
	if !found {
		return fmt.Errorf("missing %s array", arrayKey)
	}
	if err := endContainerIntegrityJSON(decoder, '}'); err != nil {
		return err
	}
	return finishContainerIntegrityJSON(decoder)
}

func skipScanArray(decoder *json.Decoder) error {
	if _, err := beginContainerIntegrityJSON(decoder, '[', false); err != nil {
		return err
	}
	for decoder.More() {
		if err := skipContainerIntegrityJSON(decoder); err != nil {
			return err
		}
	}
	return endContainerIntegrityJSON(decoder, ']')
}

// Scanner descriptors include effective configuration, cache paths and database
// URLs. Retain the tool identity and database version/build time for audit.
type scanDescriptorSection struct {
	start, end int64
	data       []byte
}

func (s *scanDescriptorSection) read(decoder *json.Decoder) error {
	if s.data != nil {
		return errors.New("duplicate scanner descriptor")
	}
	var public struct {
		Name      string `json:"name,omitempty"`
		Version   string `json:"version,omitempty"`
		Timestamp string `json:"timestamp,omitempty"`
		DB        *struct {
			Status scanDBStatus `json:"status"`
		} `json:"db,omitempty"`
	}
	s.start = decoder.InputOffset() // just after the "descriptor" key, before its colon
	if err := decoder.Decode(&public); err != nil {
		return err
	}
	s.end = decoder.InputOffset()
	data, err := json.Marshal(public)
	s.data = append([]byte{':'}, data...)
	return err
}

func (s *scanDescriptorSection) writeReport(ctx context.Context, raw *os.File, path string) error {
	if _, err := raw.Seek(s.end, io.SeekStart); err != nil {
		return err
	}
	reader := io.MultiReader(io.NewSectionReader(raw, 0, s.start), bytes.NewReader(s.data), raw)
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, containerIntegrityReader{ctx: ctx, reader: reader})
	return errors.Join(err, out.Sync(), out.Close())
}

// Keep a short error message even if a failing scan logs once per package.
type scanDiagnostic struct{ strings.Builder }

func (d *scanDiagnostic) Write(p []byte) (int, error) {
	const limit = 4096
	_, err := d.Builder.Write(p[:min(len(p), limit-d.Len())])
	return len(p), err
}
