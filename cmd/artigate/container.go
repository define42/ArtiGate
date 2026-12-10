package main

// Container (OCI/Docker image) ecosystem adapter — mirrors images for
// linux/amd64 only.
//
// Low side: resolve each image reference against its upstream registry using
// the OCI Distribution HTTP API (anonymous Bearer-token auth by default;
// private registries authenticate via a per-pull login on the collect request
// or standing per-registry credentials in ARTIGATE_CONTAINER_AUTH), pick the
// linux/amd64 manifest out of a multi-platform index, download the config and
// every layer blob (streamed to disk, SHA-256 verified against the manifest's
// digests), and pack everything into the standard signed ArtiGate bundle.
// Blobs are stored content-addressed, so layers shared between images are
// bundled once.
//
// Attached artifacts cross the diode with each image: cosign/sigstore
// signatures, in-toto/SLSA attestations, and SBOMs are discovered via the
// OCI 1.1 referrers API (with its sha256-<hex> tag fallback), cosign's tag
// scheme (sha256-<hex>.sig/.att/.sbom), and buildkit's attestation-manifest
// index entries, then bundled like any other manifest and blobs. When a
// reference resolves through a multi-platform index, the index document
// itself is preserved and served for the tag, so the digest a client
// resolves — and any signature over it — is exactly upstream's.
//
// High side: images from different upstream registries are kept in separate
// namespaces — the served repository name is "<registry>/<repository>"
// (e.g. docker.io/library/alpine), so docker.io and ghcr.io content never
// mixes. The high side serves a read-only OCI Distribution registry under
// /v2/, enough for docker/podman/containerd to pull:
//
//	docker pull <high-host>/docker.io/library/alpine:3.20
//
// It also answers GET /v2/<name>/referrers/<digest> (OCI 1.1) and serves the
// mirrored cosign tags, so air-gapped policy engines (Kyverno, Ratify) and
// cosign verify signatures and attestations against the mirror.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	goversion "github.com/hashicorp/go-version"
)

// containersEcosystem is the container image stream's registry entry (see
// ecosystems in ecosystem.go).
func containersEcosystem() ecosystem {
	return ecosystem{
		stream:       streamContainers,
		label:        "Containers",
		title:        "Container images",
		collect:      (*LowServer).HandleContainerCollect,
		watchCollect: watchAdapter((*LowServer).CollectContainers),
		flags: func(fs *flag.FlagSet, cfg *LowConfig) {
			fs.StringVar(&cfg.ContainerRegistries, "container-registry", "", "comma-separated host=baseURL overrides for container registries (e.g. docker.io=https://mirror.example.com); ARTIGATE_CONTAINER_AUTH optionally holds host=user:password logins for private registries")
		},
		manifestContent: func(m BundleManifest) bool { return m.Containers != nil && len(m.Containers.Repos) > 0 },
		validateContent: func(m BundleManifest, seen map[string]bool) error {
			return validateContainerRepos(m.Containers.Repos, seen, m.Files)
		},
		contentDesc: "container repos",
		publish:     func(s *HighServer, m BundleManifest) error { return s.publishContainers(m.Containers) },
		serve:       (*HighServer).serveContainers,
		scanTree:    segmentTreeScan((*HighServer).listContainerRepos),
		detail:      (*HighServer).containerDetail,
		repoList:    (*HighServer).containerRepoList,
	}
}

// -----------------------------------------------------------------------------
// Manifest types
// -----------------------------------------------------------------------------

type ContainerManifest struct {
	Repos []ContainerRepo `json:"repos"`
}

// ContainerRepo is one repository on one upstream registry. Registry and
// Repository stay separate so the high side can namespace by origin.
type ContainerRepo struct {
	Registry   string           `json:"registry"`   // e.g. docker.io
	Repository string           `json:"repository"` // e.g. library/alpine
	Images     []ContainerImage `json:"images"`
	// artifactIndex is local high-side state, never part of a signed bundle.
	artifactIndex *containerArtifactIndex
}

// ContainerImage is one resolved linux/amd64 image or opaque OCI artifact. Digest is the
// SHA-256 of the stored manifest blob; Blobs lists the config and layers it
// references (all stored content-addressed under containers/blobs/).
type ContainerImage struct {
	Discovery *ContainerDiscoveryStatus `json:"discovery,omitempty"`
	Tag       string                    `json:"tag,omitempty"`
	Digest    string                    `json:"digest"`
	MediaType string                    `json:"media_type"`
	Size      int64                     `json:"size"`
	Blobs     []ContainerBlob           `json:"blobs"`
	// Index preserves the multi-platform index the reference resolved
	// through, when there was one. The high side serves these exact bytes for
	// the tag, so the digest a client resolves — and any cosign signature
	// over it — matches upstream byte for byte.
	Index *ContainerIndex `json:"index,omitempty"`
	// Artifacts are the attached signatures, attestations, and SBOMs
	// mirrored with this image.
	Artifacts []ContainerArtifact `json:"artifacts,omitempty"`
}

// ContainerIndex references a stored multi-platform index document.
type ContainerIndex struct {
	Digest    string `json:"digest"`
	MediaType string `json:"media_type"`
	Size      int64  `json:"size"`
}

// ContainerArtifact is one attached artifact mirrored alongside an image: a
// cosign/sigstore signature, an in-toto/SLSA attestation, or an SBOM. It is
// an OCI manifest or index stored by digest with its referenced content.
// In bundle metadata Subject records the discovery
// association, including legacy cosign tags and BuildKit entries. The high
// side derives native OCI subject relationships from the stored manifest.
type ContainerArtifact struct {
	Subject string `json:"subject"`
	// Tag is cosign's tag-scheme name (sha256-<hex>.sig / .att / .sbom) when
	// the artifact was discovered — and is served back — under one; artifacts
	// found through the referrers API have none.
	Tag       string `json:"tag,omitempty"`
	Digest    string `json:"digest"`
	MediaType string `json:"media_type"`
	// ArtifactType is what the referrers response advertises for filtering:
	// the manifest's own artifactType, else its config media type.
	ArtifactType string            `json:"artifact_type,omitempty"`
	Size         int64             `json:"size"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	Blobs        []ContainerBlob   `json:"blobs,omitempty"`
	// Manifests records the required children of an artifact index. Every
	// child is also an artifact record, so its manifest remains pullable.
	Manifests []ContainerIndex `json:"manifests,omitempty"`
}

type ContainerBlob struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// containerBlobShardHex returns a blob's sharding subdirectory: the first three
// characters of its hex digest, which spreads blobs across 16^3 = 4096
// directories so no single directory holds the entire store. Docker's own
// registry and git use the same first-N-hex-character scheme. Digests are
// validated to 64 hex chars before they reach here; the guard only avoids a
// panic on malformed input.
func containerBlobShardHex(hex string) string {
	if len(hex) < 3 {
		return hex
	}
	return hex[:3]
}

// shortDigest abbreviates a "sha256:<hex>" digest to its first 12 hex
// characters for progress lines, matching how docker displays layer IDs.
func shortDigest(digest string) string {
	hex := strings.TrimPrefix(digest, "sha256:")
	if len(hex) > 12 {
		return hex[:12]
	}
	return hex
}

// containerBlobRel returns the bundle/repository-relative path of a blob,
// e.g. containers/blobs/sha256/ab1/ab12... The store is content-addressed and
// shared across repositories, so identical layers are kept once; blobs are
// sharded by digest prefix (see containerBlobShardHex) to keep any one
// directory small.
func containerBlobRel(digest string) string {
	hex := strings.TrimPrefix(digest, "sha256:")
	return path.Join("containers", "blobs", "sha256", containerBlobShardHex(hex), hex)
}

// -----------------------------------------------------------------------------
// Image references and OCI protocol constants
// -----------------------------------------------------------------------------

const (
	containerDefaultRegistry = "docker.io"
	// Docker Hub's API endpoint differs from its logical registry name.
	containerDockerHubAPI = "https://registry-1.docker.io"

	// containerAuthEnv holds standing per-registry pull credentials as
	// comma-separated host=user:password entries. It is read at collect time
	// (like ARTIGATE_HF_TOKEN) so rotated credentials apply without a restart,
	// and it is the only credential source scheduled watches can use — watch
	// specs must never carry logins (they are stored and echoed in plaintext).
	containerAuthEnv = "ARTIGATE_CONTAINER_AUTH"

	mtDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	mtDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	mtOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mtOCIIndex       = "application/vnd.oci.image.index.v1+json"
)

// containerManifestAccept is the Accept header for manifest requests: both
// single-image manifests and multi-platform indexes, Docker and OCI flavors.
const containerManifestAccept = mtDockerManifest + ", " + mtOCIManifest + ", " + mtDockerList + ", " + mtOCIIndex

var (
	// containerRepoComponentRE matches one repository path component per the
	// distribution spec (lowercase alphanumerics with ., _, __, or - separators).
	containerRepoComponentRE = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$`)
	containerTagRE           = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	containerDigestRE        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	containerRegistryRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

// imageRef is a parsed image reference: registry host, repository path, and a
// tag, digest, or version constraint in the tag position.
type imageRef struct {
	Registry   string
	Repository string
	Tag        string
	Digest     string
	// Constraint is a version constraint written where a tag would be
	// ("golang:1.26.x", "golang:<2.0.0"); the collector resolves it to the
	// newest matching numeric tag at collect time.
	Constraint string
}

// String renders the reference back in its familiar form, for messages.
func (r imageRef) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Constraint != "" {
		s += ":" + r.Constraint
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// parseImageRef parses a docker-style image reference such as "alpine:3.20",
// "ghcr.io/org/app:v1", or "registry.access.redhat.com/ubi9/ubi@sha256:...".
// Docker Hub short names are normalized ("alpine" -> docker.io/library/alpine)
// and a missing tag defaults to "latest".
func parseImageRef(spec string) (imageRef, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return imageRef{}, errors.New("empty image reference")
	}
	var ref imageRef
	rest := spec
	if i := strings.Index(rest, "@"); i >= 0 {
		ref.Digest = rest[i+1:]
		rest = rest[:i]
		if !containerDigestRE.MatchString(ref.Digest) {
			return imageRef{}, fmt.Errorf("invalid digest in %q (need sha256:<64 hex>)", spec)
		}
	}
	// The tag is after the last ':' that follows the last '/'; a ':' before a
	// '/' belongs to a registry port, which is not supported (see below).
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		ref.Tag = strings.TrimSpace(rest[i+1:])
		rest = rest[:i]
	}
	// A version constraint may stand where a tag would ("1.26.x", "<2.0.0");
	// it is resolved to the newest matching numeric tag at collect time.
	if looksLikeVersionConstraint(ref.Tag) {
		if ref.Digest != "" {
			return imageRef{}, fmt.Errorf("%q pins a digest and cannot also carry the version constraint %q", spec, ref.Tag)
		}
		ref.Constraint = ref.Tag
		ref.Tag = ""
		if _, err := parseVersionConstraint(ref.Constraint); err != nil {
			return imageRef{}, fmt.Errorf("invalid version constraint %q in %q: %w", ref.Constraint, spec, err)
		}
	}
	ref.Registry, ref.Repository = splitRegistryRepo(rest)
	if ref.Tag == "" && ref.Digest == "" && ref.Constraint == "" {
		ref.Tag = "latest"
	}
	return ref, validateImageRef(spec, ref)
}

// splitRegistryRepo splits "host/path" per docker's rule: the first component
// is a registry only if it looks like a host (contains '.' or ':', or is
// "localhost"); otherwise the whole string is a Docker Hub repository, with
// single-component names moved under library/.
func splitRegistryRepo(s string) (registry, repository string) {
	first, rest, ok := strings.Cut(s, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return normalizeContainerRegistry(first), rest
	}
	if !strings.Contains(s, "/") {
		s = "library/" + s
	}
	return containerDefaultRegistry, s
}

// normalizeContainerRegistry folds Docker Hub's aliases into "docker.io".
func normalizeContainerRegistry(host string) string {
	switch strings.ToLower(host) {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return containerDefaultRegistry
	default:
		return strings.ToLower(host)
	}
}

func validateImageRef(spec string, ref imageRef) error {
	if strings.Contains(ref.Registry, ":") {
		return fmt.Errorf("registry %q in %q has a port; registries on non-standard ports cannot be mirrored (the port cannot appear in the high-side pull name)", ref.Registry, spec)
	}
	if !containerRegistryRE.MatchString(ref.Registry) {
		return fmt.Errorf("invalid registry host %q in %q", ref.Registry, spec)
	}
	if err := validateContainerRepository(ref.Repository); err != nil {
		return fmt.Errorf("%w in %q", err, spec)
	}
	if ref.Tag != "" && !containerTagRE.MatchString(ref.Tag) {
		return fmt.Errorf("invalid tag %q in %q", ref.Tag, spec)
	}
	return nil
}

func validateContainerRepository(repository string) error {
	if repository == "" {
		return errors.New("empty repository")
	}
	for _, comp := range strings.Split(repository, "/") {
		if !containerRepoComponentRE.MatchString(comp) {
			return fmt.Errorf("invalid repository %q", repository)
		}
	}
	return nil
}

// -----------------------------------------------------------------------------
// Version constraints in the tag position ("golang:1.26.x", "golang:<2.0.0")
// -----------------------------------------------------------------------------

var (
	// containerWildcardRE matches wildcard version patterns such as "1.26.x",
	// "1.x", "2.x.x", or "1.26.*".
	containerWildcardRE = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*(\.[x*])+$`)
	// containerNumericTagRE matches the plain numeric tags ("1.26.3", "v2.0",
	// "17") that constraint resolution considers; variant tags such as
	// "1.26.3-alpine" are ignored so a variant never outranks the plain image.
	containerNumericTagRE = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,3}$`)
	// containerWildcardPartRE rewrites ".x"/".*" components inside an operator
	// expression ("< 2.x.x" -> "< 2.0.0").
	containerWildcardPartRE = regexp.MustCompile(`([0-9])\.[x*]`)
)

// looksLikeVersionConstraint reports whether the tag position holds a version
// constraint rather than an exact tag: an operator expression ("<2.0.0",
// ">= 1.24, < 2.0", "~> 1.26") or a wildcard pattern ("1.26.x"). Plain
// versions like "3.20" remain exact tags. (A repository could in principle
// publish a literal tag named "1.26.x"; such a tag cannot be pulled through
// ArtiGate — pin its digest instead.)
func looksLikeVersionConstraint(tag string) bool {
	if tag == "" {
		return false
	}
	if tag == "x" || tag == "*" {
		return true
	}
	return strings.ContainsAny(tag, "<>=~!, ") || containerWildcardRE.MatchString(tag)
}

// parseVersionConstraint turns the accepted constraint syntaxes into a
// hashicorp/go-version constraint set.
func parseVersionConstraint(spec string) (goversion.Constraints, error) {
	return goversion.NewConstraint(normalizeVersionConstraint(spec))
}

// normalizeVersionConstraint rewrites the user-facing syntaxes into what
// go-version understands: "1.26.x" becomes ">= 1.26.0, < 1.27.0", wildcard
// components inside operators become zeros ("< 2.x.x" -> "< 2.0.0"), and a
// bare "x"/"*" matches everything.
func normalizeVersionConstraint(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "x" || spec == "*" {
		return ">= 0"
	}
	if containerWildcardRE.MatchString(spec) {
		return wildcardToRange(spec)
	}
	// Operator expression: collapse any wildcard components to .0 repeatedly
	// (each pass rewrites one level: "2.x.x" -> "2.0.x" -> "2.0.0").
	for strings.ContainsAny(spec, "x*") {
		rewritten := containerWildcardPartRE.ReplaceAllString(spec, "${1}.0")
		if rewritten == spec {
			break
		}
		spec = rewritten
	}
	return spec
}

// wildcardToRange converts "1.26.x" style patterns into the half-open range
// they mean: ">= 1.26.0, < 1.27.0" (and "1.x" into ">= 1.0.0, < 2.0.0").
func wildcardToRange(pattern string) string {
	parts := strings.Split(strings.TrimPrefix(pattern, "v"), ".")
	var fixed []string
	for _, p := range parts {
		if p == "x" || p == "*" {
			break
		}
		fixed = append(fixed, p)
	}
	if len(fixed) == 0 {
		return ">= 0"
	}
	lower := make([]string, 3)
	upper := make([]string, 3)
	for i := 0; i < 3; i++ {
		lower[i], upper[i] = "0", "0"
		if i < len(fixed) {
			lower[i], upper[i] = fixed[i], fixed[i]
		}
	}
	// Increment the last fixed component for the exclusive upper bound.
	last := len(fixed) - 1
	if last > 2 {
		last = 2
	}
	n, err := strconv.Atoi(upper[last])
	if err != nil {
		return pattern // unreachable given the wildcard RE; fail in NewConstraint
	}
	upper[last] = strconv.Itoa(n + 1)
	for i := last + 1; i < 3; i++ {
		upper[i] = "0"
	}
	return fmt.Sprintf(">= %s, < %s", strings.Join(lower, "."), strings.Join(upper, "."))
}

// -----------------------------------------------------------------------------
// OCI descriptor / manifest JSON shapes
// -----------------------------------------------------------------------------

type ociPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

type ociDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	Platform     *ociPlatform      `json:"platform,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// ociManifest covers both an image manifest (Config/Layers) and an index
// (Manifests); the media type says which fields are meaningful.
type ociManifest struct {
	MediaType    string            `json:"mediaType"`
	ArtifactType string            `json:"artifactType"`
	Config       ociDescriptor     `json:"config"`
	Layers       []ociDescriptor   `json:"layers"`
	Manifests    []ociDescriptor   `json:"manifests"`
	Subject      *ociDescriptor    `json:"subject,omitempty"`
	Annotations  map[string]string `json:"annotations"`
}

func isContainerIndexType(mt string) bool {
	return mt == mtDockerList || mt == mtOCIIndex
}

func isContainerManifestType(mt string) bool {
	return mt == mtDockerManifest || mt == mtOCIManifest
}

// pickAmd64Manifest returns the linux/amd64 entry of a multi-platform index.
// Attestation entries (platform "unknown/unknown") never match here; the ones
// referencing the picked manifest are mirrored separately as attached
// artifacts (see indexAttestationEntries).
func pickAmd64Manifest(entries []ociDescriptor) (ociDescriptor, error) {
	for _, d := range entries {
		if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == "amd64" {
			return d, nil
		}
	}
	return ociDescriptor{}, errors.New("image has no linux/amd64 manifest")
}

// indexAttestationEntries returns an index's buildkit-style attestation
// manifests — entries annotated "vnd.docker.reference.type":
// "attestation-manifest" — that reference the mirrored linux/amd64 manifest.
// Attestations for platforms ArtiGate does not mirror are left behind.
func indexAttestationEntries(entries []ociDescriptor, amd64Digest string) []ociDescriptor {
	var out []ociDescriptor
	for _, d := range entries {
		if d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" &&
			d.Annotations["vnd.docker.reference.digest"] == amd64Digest {
			out = append(out, d)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// Low side: registry client (stdlib only; anonymous Bearer-token auth, with
// optional per-registry credentials for private pulls)
// -----------------------------------------------------------------------------

// containerAPIBase returns the HTTPS API endpoint for a registry, honoring any
// configured override (used for private mirrors and tests).
func (s *LowServer) containerAPIBase(registry string) string {
	if base, ok := s.containerRegistryBases[registry]; ok {
		return base
	}
	if registry == containerDefaultRegistry {
		return containerDockerHubAPI
	}
	return "https://" + registry
}

// parseContainerRegistryOverrides parses the --container-registry flag value:
// comma-separated host=baseURL pairs mapping a registry name to the endpoint
// its API is actually fetched from.
func parseContainerRegistryOverrides(spec string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		host, base, ok := strings.Cut(pair, "=")
		if !ok || host == "" || base == "" {
			return nil, fmt.Errorf("invalid --container-registry entry %q (need host=baseURL)", pair)
		}
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("invalid --container-registry base URL %q (need http/https)", base)
		}
		out[normalizeContainerRegistry(host)] = strings.TrimRight(base, "/")
	}
	return out, nil
}

// registryCredential is one registry login, used as HTTP Basic auth on the
// token endpoint named in a Bearer challenge (the docker login flow) or
// directly on registries that challenge with Basic.
type registryCredential struct {
	Username string
	Password string
}

// parseContainerAuthEnv parses ARTIGATE_CONTAINER_AUTH (see parseAuthEnv for
// the syntax and secret-hygiene rules; keys fold through
// normalizeContainerRegistry so Docker Hub aliases share one entry).
func parseContainerAuthEnv(spec string) (map[string]registryCredential, error) {
	return parseAuthEnv(containerAuthEnv, spec, normalizeContainerRegistry)
}

// containerClient talks to upstream registries for one collect run, caching
// one Authorization header value ("Bearer <token>" or "Basic <login>") per
// repository. Pulls are anonymous unless creds holds a login for the registry.
type containerClient struct {
	ls    *LowServer
	auths map[string]string // "<registry>/<repository>" -> Authorization header value
	// creds maps a registry to the login used when it demands authentication:
	// the pull's own auth overlaid on any standing ARTIGATE_CONTAINER_AUTH
	// entries. Nil or a missing key means anonymous.
	creds map[string]registryCredential
	// prior reports whether a blob (bundle path + sha256) was already
	// forwarded on the containers stream, letting the collector skip the
	// download and emit a prior manifest reference. Nil means never skip.
	prior func(path, sha256 string) bool
}

func (s *LowServer) newContainerClient() *containerClient {
	return &containerClient{ls: s, auths: map[string]string{}}
}

// credentialFor returns the login configured for a registry, or nil for
// anonymous pulls.
func (c *containerClient) credentialFor(registry string) *registryCredential {
	if cred, ok := c.creds[registry]; ok {
		return &cred
	}
	return nil
}

// get performs one registry API request (urlPath is relative to /v2/),
// answering a 401 challenge (Bearer token dance, or HTTP Basic when a login is
// configured) and retrying once. The caller must close the returned body.
func (c *containerClient) get(ctx context.Context, ref imageRef, urlPath, accept string) (*http.Response, error) {
	full := c.ls.containerAPIBase(ref.Registry) + "/v2/" + ref.Repository + "/" + urlPath
	key := ref.Registry + "/" + ref.Repository
	resp, sameOrigin, err := c.doContainerGet(ctx, full, accept, c.auths[key])
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	if !sameOrigin {
		_ = resp.Body.Close()
		return nil, errors.New("refusing registry authentication after an origin-changing redirect")
	}
	challenge := strings.Join(resp.Header.Values("Www-Authenticate"), ",")
	_ = resp.Body.Close()
	authorization, err := c.authorizeChallenge(ctx, challenge, ref)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref.Registry, err)
	}
	c.auths[key] = authorization
	resp, sameOrigin, err = c.doContainerGet(ctx, full, accept, authorization)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		if !sameOrigin {
			return nil, errors.New("refusing registry authentication after an origin-changing redirect")
		}
		return nil, c.unauthorizedPullError(ref.Registry)
	}
	return resp, nil
}

// authorizeChallenge answers a 401 challenge with a ready-to-cache
// Authorization header value: a Bearer challenge runs the token dance
// (authenticated with the registry's login when one is configured), a Basic
// challenge answers with the login directly.
func (c *containerClient) authorizeChallenge(ctx context.Context, challenge string, ref imageRef) (string, error) {
	challenges, err := parseContainerAuthChallenges(challenge)
	if err != nil {
		return "", err
	}
	cred := c.credentialFor(ref.Registry)
	hasBasic := false
	for _, candidate := range challenges {
		if strings.EqualFold(candidate.scheme, "Bearer") {
			// Prefer Bearer regardless of header order. A failed token exchange
			// must not silently downgrade to sending Basic credentials instead.
			token, err := c.fetchToken(ctx, "Bearer "+strings.Join(candidate.fields, ","), ref.Repository, cred)
			if err != nil {
				return "", err
			}
			return "Bearer " + token, nil
		}
		hasBasic = hasBasic || strings.EqualFold(candidate.scheme, "Basic")
	}
	if hasBasic && cred != nil {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password)), nil
	}
	if hasBasic {
		return "", fmt.Errorf("registry requires a login — supply one on the pull (auth field) or set %s", containerAuthEnv)
	}
	return "", errors.New("registry offers no supported authentication challenge (Bearer and Basic are supported)")
}

// unauthorizedPullError renders the final 401 after an answered challenge:
// with a login configured the registry rejected it; anonymously the image
// needs one.
func (c *containerClient) unauthorizedPullError(registry string) error {
	if c.credentialFor(registry) != nil {
		return fmt.Errorf("registry unauthorized — the credentials for %s were not accepted", registry)
	}
	return fmt.Errorf("registry unauthorized — the image may be private; supply a login on the pull (auth field) or set %s", containerAuthEnv)
}

func (c *containerClient) doContainerGet(
	ctx context.Context,
	rawURL, accept, authorization string,
) (*http.Response, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, &containerAuthError{message: "invalid registry request", cause: err}
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	return doContainerRequest(req)
}

// fetchToken obtains a pull token from the endpoint named in a Bearer
// WWW-Authenticate challenge — anonymously by default, or authenticated with
// cred (the docker login flow: HTTP Basic against the token endpoint named by
// the registry, never the registry URL itself).
func (c *containerClient) fetchToken(ctx context.Context, challenge, repository string, cred *registryCredential) (string, error) {
	realm, params, err := parseBearerChallenge(challenge)
	if err != nil {
		return "", err
	}
	tokenEndpoint, err := url.Parse(realm)
	if err != nil {
		return "", &containerAuthError{message: "invalid token endpoint", cause: err}
	}
	q := tokenEndpoint.Query()
	if svc := params["service"]; svc != "" {
		q.Set("service", svc)
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + repository + ":pull"
	}
	q.Set("scope", scope)
	tokenEndpoint.RawQuery = q.Encode()

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenEndpoint.String(), nil)
	if err != nil {
		return "", &containerAuthError{message: "create token endpoint request failed", cause: err}
	}
	if cred != nil {
		req.SetBasicAuth(cred.Username, cred.Password)
	}
	resp, _, err := doContainerRequest(req)
	if err != nil {
		return "", &containerAuthError{message: "token endpoint request failed", cause: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", &containerAuthError{message: "read token endpoint response failed", cause: err}
	}
	if resp.StatusCode != http.StatusOK {
		if cred != nil {
			// Registries with token auth reject bad logins here, not on the
			// retried registry request.
			return "", fmt.Errorf("token endpoint: HTTP %d — the configured credentials were not accepted", resp.StatusCode)
		}
		return "", fmt.Errorf("token endpoint: HTTP %d", resp.StatusCode)
	}
	token, err := parseTokenResponse(body)
	if err != nil {
		return "", &containerAuthError{message: "invalid token endpoint response", cause: err}
	}
	return token, nil
}

// parseTokenResponse extracts the bearer token from a token endpoint reply,
// accepting both the "token" and OAuth2-style "access_token" field names.
func parseTokenResponse(body []byte) (string, error) {
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", fmt.Errorf("parse token response: %w", err)
	}
	if tok.Token == "" {
		tok.Token = tok.AccessToken
	}
	if tok.Token == "" {
		return "", errors.New("token endpoint returned no token")
	}
	return tok.Token, nil
}

// resolvedImage is fetchContainerManifest's result: the linux/amd64 image
// manifest plus, when the reference named a multi-platform index, the index
// document it was picked from — preserved so the high side can serve the
// exact bytes (and digest) the upstream tag resolves to.
type resolvedImage struct {
	Manifest  []byte
	MediaType string
	Digest    string
	// Index* are zero when the reference resolved straight to an image
	// manifest; Entries holds the index's manifest list (platform images and
	// buildkit attestation entries alike).
	Index          []byte
	IndexMediaType string
	IndexDigest    string
	Entries        []ociDescriptor
}

// fetchContainerManifest downloads a manifest by tag or digest, verifies its
// digest, and — when it is a multi-platform index — follows it down to the
// linux/amd64 image manifest, keeping the index document too.
func (c *containerClient) fetchContainerManifest(ctx context.Context, ref imageRef) (resolvedImage, error) {
	reference := ref.Digest
	if reference == "" {
		reference = ref.Tag
	}
	body, mediaType, digest, err := c.fetchManifestRaw(ctx, ref, reference)
	if err != nil {
		return resolvedImage{}, err
	}
	if !isContainerIndexType(mediaType) {
		return resolvedImage{Manifest: body, MediaType: mediaType, Digest: digest}, nil
	}
	var index ociManifest
	if err := json.Unmarshal(body, &index); err != nil {
		return resolvedImage{}, fmt.Errorf("%s: parse manifest index: %w", ref, err)
	}
	if isContainerArtifactDocument(index, mediaType) {
		return resolvedImage{Manifest: body, MediaType: mediaType, Digest: digest}, nil
	}
	desc, err := pickAmd64Manifest(index.Manifests)
	if err != nil {
		return resolvedImage{}, fmt.Errorf("%s: %w", ref, err)
	}
	sub := ref
	sub.Digest, sub.Tag = desc.Digest, ""
	mBody, mType, mDigest, err := c.fetchManifestRaw(ctx, sub, desc.Digest)
	if err != nil {
		return resolvedImage{}, err
	}
	return resolvedImage{
		Manifest: mBody, MediaType: mType, Digest: mDigest,
		Index: body, IndexMediaType: mediaType, IndexDigest: digest, Entries: index.Manifests,
	}, nil
}

// fetchManifestRaw fetches one manifest document and verifies its content
// digest (against the requested digest, when fetching by digest).
func (c *containerClient) fetchManifestRaw(ctx context.Context, ref imageRef, reference string) (body []byte, mediaType, digest string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp, err := c.get(ctx, ref, "manifests/"+reference, containerManifestAccept)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxServedManifestBytes+1))
	if err != nil {
		return nil, "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("%s: manifest %s: HTTP %d", ref, reference, resp.StatusCode)
	}
	if len(body) > maxServedManifestBytes {
		return nil, "", "", fmt.Errorf("%s: manifest %s exceeds %d bytes", ref, reference, maxServedManifestBytes)
	}
	mediaType, digest, err = containerManifestIdentity(body, ref, reference, resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, "", "", err
	}
	return body, mediaType, digest, nil
}

// containerManifestIdentity computes a fetched manifest's digest — verified
// against the reference when fetching by digest — and resolves its media type
// from the Content-Type header, falling back to the document's own mediaType
// field for registries that omit or mangle the header.
func containerManifestIdentity(body []byte, ref imageRef, reference, contentType string) (mediaType, digest string, err error) {
	sum := sha256.Sum256(body)
	digest = "sha256:" + hex.EncodeToString(sum[:])
	if containerDigestRE.MatchString(reference) && digest != reference {
		return "", "", fmt.Errorf("%s: manifest digest mismatch: got %s want %s", ref, digest, reference)
	}
	mediaType = contentType
	if i := strings.IndexByte(mediaType, ';'); i >= 0 {
		mediaType = strings.TrimSpace(mediaType[:i])
	}
	if isContainerManifestType(mediaType) || isContainerIndexType(mediaType) {
		return mediaType, digest, nil
	}
	var m ociManifest
	if json.Unmarshal(body, &m) == nil && (isContainerManifestType(m.MediaType) || isContainerIndexType(m.MediaType)) {
		return m.MediaType, digest, nil
	}
	return "", "", fmt.Errorf("%s: unsupported manifest media type %q", ref, mediaType)
}

// fetchArtifactManifest fetches one manifest by tag or digest for attached-
// artifact discovery. found=false with a nil error reports a clean 404 —
// absent cosign tags are the normal case, not a fault. The read is capped at
// maxServedManifestBytes so every mirrored artifact stays servable by the
// high side's manifest handler.
func (c *containerClient) fetchArtifactManifest(ctx context.Context, ref imageRef, reference string) (body []byte, mediaType, digest string, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp, err := c.get(ctx, ref, "manifests/"+reference, containerManifestAccept)
	if err != nil {
		return nil, "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", "", false, nil
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxServedManifestBytes+1))
	if err != nil {
		return nil, "", "", false, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", false, fmt.Errorf("manifest %s: HTTP %d", reference, resp.StatusCode)
	}
	if len(body) > maxServedManifestBytes {
		return nil, "", "", false, fmt.Errorf("manifest %s exceeds %d bytes", reference, maxServedManifestBytes)
	}
	mediaType, digest, err = containerManifestIdentity(body, ref, reference, resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, "", "", false, err
	}
	return body, mediaType, digest, true, nil
}

// cosignArtifactTag renders cosign's tag-scheme name for a subject digest:
// "sha256-<hex>" plus a kind suffix (".sig", ".att", ".sbom" — or none for
// the OCI referrers fallback tag).
func cosignArtifactTag(subject, suffix string) string {
	return strings.Replace(subject, ":", "-", 1) + suffix
}

// resolveConstraintTag resolves a version-constraint reference to the newest
// upstream tag satisfying it. Only plain numeric tags (1.26.3, v2.0, 17) are
// considered, so variant tags like "1.26.3-alpine" never outrank the plain
// image; when two tags name the same version ("1.26" and "1.26.0"), the more
// specific one wins.
func (c *containerClient) resolveConstraintTag(ctx context.Context, ref imageRef) (string, error) {
	constraints, err := parseVersionConstraint(ref.Constraint)
	if err != nil {
		return "", err
	}
	tags, err := c.listUpstreamTags(ctx, ref)
	if err != nil {
		return "", err
	}
	var bestTag string
	var bestVer *goversion.Version
	for _, tag := range tags {
		if !containerNumericTagRE.MatchString(tag) {
			continue
		}
		v, err := goversion.NewVersion(tag)
		if err != nil || !constraints.Check(v) {
			continue
		}
		if bestVer == nil || v.GreaterThan(bestVer) || (v.Equal(bestVer) && len(tag) > len(bestTag)) {
			bestVer, bestTag = v, tag
		}
	}
	if bestTag == "" {
		return "", fmt.Errorf("%s/%s: no numeric tag matches %q (%d tags upstream; variant tags like 1.2.3-alpine are not considered)",
			ref.Registry, ref.Repository, ref.Constraint, len(tags))
	}
	return bestTag, nil
}

// listUpstreamTags fetches a repository's full tag list, following the
// distribution API's Link-header pagination.
func (c *containerClient) listUpstreamTags(ctx context.Context, ref imageRef) ([]string, error) {
	var all []string
	next := "tags/list?n=1000"
	// The page cap is a runaway guard; 100 pages is a million tags.
	for page := 0; page < 100 && next != ""; page++ {
		tags, link, err := c.fetchTagPage(ctx, ref, next)
		if err != nil {
			return nil, err
		}
		all = append(all, tags...)
		next = link
	}
	return all, nil
}

// fetchTagPage fetches one page of tags/list and returns the next page's
// query (rebuilt from the Link header), or "" on the last page.
func (c *containerClient) fetchTagPage(ctx context.Context, ref imageRef, urlPath string) (tags []string, next string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp, err := c.get(ctx, ref, urlPath, "application/json")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%s/%s: tags/list: HTTP %d", ref.Registry, ref.Repository, resp.StatusCode)
	}
	var list struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, "", fmt.Errorf("%s/%s: parse tags/list: %w", ref.Registry, ref.Repository, err)
	}
	return list.Tags, nextTagPage(resp.Header.Get("Link")), nil
}

// nextTagPage extracts the follow-up tags/list query from a pagination Link
// header like `</v2/library/golang/tags/list?last=1.20&n=1000>; rel="next"`.
// The path always names the same endpoint, so only the query is kept.
func nextTagPage(link string) string {
	if link == "" || !strings.Contains(link, `rel="next"`) {
		return ""
	}
	start := strings.IndexByte(link, '<')
	end := strings.IndexByte(link, '>')
	if start < 0 || end <= start {
		return ""
	}
	u, err := url.Parse(link[start+1 : end])
	if err != nil || u.RawQuery == "" {
		return ""
	}
	return "tags/list?" + u.RawQuery
}

// downloadContainerBlob streams one blob into the staging blob store,
// verifying its size and SHA-256 against the manifest's descriptor. Blobs
// already staged (shared layers) are skipped. When allowPrior is set, a blob
// whose digest this stream has already forwarded is not downloaded at all —
// it becomes a prior manifest reference (blobs are content-addressed, so the
// descriptor supplies everything the manifest entry needs) — and a dry run
// accounts for new blobs from the descriptor the same way. The staged map
// records only successfully written files under stageRoot, so a later image
// can still fetch a skipped blob when it needs its bytes for validation.
func (c *containerClient) downloadContainerBlob(ctx context.Context, ref imageRef, desc ociDescriptor, stageRoot string, staged map[string]bool, allowPrior bool) (ManifestFile, error) {
	if !containerDigestRE.MatchString(desc.Digest) {
		return ManifestFile{}, fmt.Errorf("%s: unsupported blob digest %q (only sha256 is supported)", ref, desc.Digest)
	}
	if desc.Size < 0 {
		return ManifestFile{}, fmt.Errorf("%s: blob %s has a negative size in the manifest", ref, desc.Digest)
	}
	rel := containerBlobRel(desc.Digest)
	mf := ManifestFile{Path: rel, SHA256: strings.TrimPrefix(desc.Digest, "sha256:"), Size: desc.Size}
	if staged[rel] {
		return mf, nil
	}
	if allowPrior && c.prior != nil && c.prior(rel, mf.SHA256) {
		emitProgress(ctx, "    ≡ blob %s already forwarded (download skipped)", shortDigest(desc.Digest))
		mf.Prior = true
		return mf, nil
	}
	// allowPrior also gates the dry-run skip: the config blob is read back
	// from staging for the platform check, so it must be fetched regardless.
	if allowPrior && skipDownloadForDryRun(ctx, mf.SHA256, desc.Size) {
		emitProgress(ctx, "    ~ blob %s (%s)", shortDigest(desc.Digest), formatBytes(desc.Size))
		return mf, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	resp, err := c.get(ctx, ref, "blobs/"+desc.Digest, "")
	if err != nil {
		return ManifestFile{}, &containerArtifactFetchError{cause: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ManifestFile{}, &containerArtifactFetchError{cause: fmt.Errorf("%s: blob %s: HTTP %d", ref, desc.Digest, resp.StatusCode)}
	}
	abs := filepath.Join(stageRoot, filepath.FromSlash(rel))
	body := newProgressReader(ctx, resp.Body, "blob "+shortDigest(desc.Digest), desc.Size)
	if err := writeVerifiedBlob(abs, body, desc.Size, mf.SHA256); err != nil {
		return ManifestFile{}, fmt.Errorf("%s: blob %s: %w", ref, desc.Digest, err)
	}
	emitProgress(ctx, "    ↓ blob %s (%s)", shortDigest(desc.Digest), formatBytes(desc.Size))
	staged[rel] = true
	return mf, nil
}

// writeVerifiedBlob streams r to abs while hashing, and fails (removing the
// file) unless exactly wantSize bytes arrived with SHA-256 wantSHA. Layers can
// be gigabytes, so this never buffers the blob in memory.
func writeVerifiedBlob(abs string, r io.Reader, wantSize int64, wantSHA string) error {
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, wantSize+1))
	closeErr := f.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(abs)
		return err
	}
	if n != wantSize {
		_ = os.Remove(abs)
		return fmt.Errorf("size mismatch: got %d want %d", n, wantSize)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSHA {
		_ = os.Remove(abs)
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, wantSHA)
	}
	return nil
}

// -----------------------------------------------------------------------------
// Low side: collector
// -----------------------------------------------------------------------------

// ContainerCollectRequest is the body of POST /admin/containers/collect:
// docker-style OCI references, e.g. "alpine:3.20" or
// "ghcr.io/org/app@sha256:...". Runnable images select linux/amd64;
// opaque artifacts retain their required manifest and blob graph.
type ContainerCollectRequest struct {
	Images []string `json:"images"`
	// Auth optionally authenticates this pull against one private registry.
	// It is used for this collect only and never stored; standing credentials
	// belong in ARTIGATE_CONTAINER_AUTH (watch specs must never carry logins —
	// they are persisted and echoed in plaintext).
	Auth *ContainerCollectAuth `json:"auth,omitempty"`
	// Force bypasses content dedup and exports every selected file at the
	// next sequence, splitting when needed. It does not reset sequencing
	// or replace a missing earlier bundle.
	Force bool `json:"force,omitempty"`
}

// ContainerCollectAuth is a pull's registry login.
type ContainerCollectAuth struct {
	// Registry names the registry the login is for. It may be left empty when
	// every image in the pull comes from the same registry.
	Registry string `json:"registry,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *LowServer) HandleContainerCollect(ctx context.Context, r *http.Request) (ExportResult, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return ExportResult{}, err
	}
	var req ContainerCollectRequest
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return ExportResult{}, fmt.Errorf("parse container collect request: %w", err)
		}
	}
	return s.CollectContainers(ctx, req)
}

// CollectContainers mirrors the requested images (linux/amd64) into a signed
// bundle on the containers stream. An image that cannot be fetched is skipped
// and reported, so one broken reference never blocks the rest of the batch.
func (s *LowServer) CollectContainers(ctx context.Context, req ContainerCollectRequest) (ExportResult, error) {
	refs, err := parseContainerCollectRefs(req.Images)
	if err != nil {
		return ExportResult{}, err
	}
	creds, err := containerCollectCredentials(refs, req.Auth)
	if err != nil {
		return ExportResult{}, err
	}

	mu := s.streamLock(streamContainers)
	mu.Lock()
	defer mu.Unlock()

	stagingBase := filepath.Join(s.cfg.Root, "containers", "staging")
	if err := os.MkdirAll(stagingBase, 0o755); err != nil {
		return ExportResult{}, err
	}
	stageRoot, err := os.MkdirTemp(stagingBase, "collect-")
	if err != nil {
		return ExportResult{}, err
	}
	defer os.RemoveAll(stageRoot)

	emitProgress(ctx, "Resolving %d OCI reference(s) (images: linux/amd64)…", len(refs))
	repos, files, failed := s.mirrorContainerImages(ctx, refs, stageRoot, req.Force, creds)
	if len(repos) == 0 {
		return ExportResult{}, fmt.Errorf("no images could be fetched: %s", summarizeFailures(failed))
	}
	discovery, err := s.updateContainerDiscovery(ctx, repos)
	if err != nil {
		return ExportResult{}, err
	}
	metadata, err := containerExportMetadata(repos)
	if err != nil {
		return ExportResult{}, err
	}

	emitProgress(ctx, "Packing %d file(s) into a signed bundle…", len(files))
	res, err := s.exportIfNew(ctx, streamContainers, stageRoot, files, req.Force, func(seq int64) (ExportResult, error) {
		return s.writeContainerBundle(ctx, seq, stageRoot, files, repos)
	}, metadata...)
	if err != nil {
		return ExportResult{}, err
	}
	res.SkippedModules = failed
	res.ContainerDiscovery = discovery
	return res, nil
}

// containerExportMetadata tracks each repository's current tag or digest
// record separately from its globally shared immutable blobs. Hash the full
// image record so index and attached-artifact metadata changes also export.
func containerExportMetadata(repos []ContainerRepo) ([]ExportMetadata, error) {
	var metadata []ExportMetadata
	for _, repo := range repos {
		for _, img := range repo.Images {
			// Refresh timestamps remain current in the low snapshot, while only
			// changes in coverage make an otherwise identical collect export.
			if img.Discovery != nil {
				status := *img.Discovery
				if status.estimatedState != "" {
					status.State = status.estimatedState
				}
				status.CheckedAt, status.LastSuccessAt = "", ""
				img.Discovery = &status
			}
			// Referrers may arrive in a different order without any change.
			img.Artifacts = slices.Clone(img.Artifacts)
			sort.Slice(img.Artifacts, func(i, j int) bool { return img.Artifacts[i].Digest < img.Artifacts[j].Digest })
			body, err := json.Marshal(img)
			if err != nil {
				return nil, fmt.Errorf("encode container export metadata: %w", err)
			}
			sum := sha256.Sum256(body)
			metadata = append(metadata, ExportMetadata{
				Key:    repo.Registry + "/" + repo.Repository + ":" + containerImageKey(img),
				SHA256: hex.EncodeToString(sum[:]),
			})
		}
	}
	return metadata, nil
}

// parseContainerCollectRefs parses and de-duplicates the requested references.
func parseContainerCollectRefs(images []string) ([]imageRef, error) {
	if len(images) == 0 {
		return nil, errors.New("no images provided")
	}
	var refs []imageRef
	seen := map[string]bool{}
	for _, spec := range images {
		if strings.TrimSpace(spec) == "" {
			continue
		}
		ref, err := parseImageRef(spec)
		if err != nil {
			return nil, err
		}
		if key := ref.String(); !seen[key] {
			seen[key] = true
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 {
		return nil, errors.New("no images provided")
	}
	return refs, nil
}

// containerCollectCredentials resolves the per-registry logins for one
// collect: any standing ARTIGATE_CONTAINER_AUTH entries, overlaid with the
// request's own auth (the request wins for its registry). The env var is
// re-read on every collect so rotated credentials apply without a restart.
func containerCollectCredentials(refs []imageRef, auth *ContainerCollectAuth) (map[string]registryCredential, error) {
	creds, err := parseContainerAuthEnv(os.Getenv(containerAuthEnv))
	if err != nil {
		return nil, err
	}
	if auth == nil {
		return creds, nil
	}
	if auth.Username == "" || auth.Password == "" {
		return nil, errors.New("auth needs both username and password")
	}
	registry, err := requestAuthRegistry(refs, auth.Registry)
	if err != nil {
		return nil, err
	}
	creds[registry] = registryCredential{Username: auth.Username, Password: auth.Password}
	return creds, nil
}

// requestAuthRegistry decides which registry a pull's auth applies to: the
// named one, which must match an image in the pull (a typo would otherwise
// silently leave the pull anonymous), or the single registry every image
// resolves to when left empty — a login is never presented to a registry the
// user didn't mean it for.
func requestAuthRegistry(refs []imageRef, registry string) (string, error) {
	registries := map[string]bool{}
	for _, ref := range refs {
		registries[ref.Registry] = true
	}
	if registry != "" {
		norm := normalizeContainerRegistry(registry)
		if !registries[norm] {
			return "", fmt.Errorf("auth registry %q matches none of the pull's images", registry)
		}
		return norm, nil
	}
	if len(registries) > 1 {
		return "", errors.New("the pull spans multiple registries — set auth.registry to name the one the login is for")
	}
	for r := range registries {
		return r, nil
	}
	return "", errors.New("no images provided")
}

// mirrorContainerImages fetches every requested image into stageRoot, grouping
// the results by repository. Per-image failures are collected, not fatal.
func (s *LowServer) mirrorContainerImages(ctx context.Context, refs []imageRef, stageRoot string, force bool, creds map[string]registryCredential) ([]ContainerRepo, []ManifestFile, []FailedModule) {
	client := s.newContainerClient()
	client.prior = s.priorFileCheck(streamContainers, force)
	client.creds = creds
	byRepo := map[string]*ContainerRepo{}
	var order []string
	var files []ManifestFile
	// staged marks blobs already downloaded; listed dedupes the manifest file
	// list separately, because an image reports every blob it references even
	// when a previous image already staged it (shared base layers, configs).
	staged := map[string]bool{}
	listed := map[string]bool{}
	var failed []FailedModule

	for _, ref := range refs {
		emitProgress(ctx, "→ %s", ref)
		imageContext, tracker := withContainerDiscovery(ctx)
		img, mf, err := client.resolveAndMirrorImage(imageContext, ref, stageRoot, staged)
		if err != nil {
			emitProgress(ctx, "  ✗ %s: %s", ref, err)
			failed = append(failed, FailedModule{Module: ref.Registry + "/" + ref.Repository, Version: refVersionLabel(ref), Error: err.Error()})
			continue
		}
		img.Discovery = tracker.finish(imageContext, img)
		emitProgress(ctx, "  ✓ %s (%d blob(s))", ref, len(mf))
		for _, f := range mf {
			if !listed[f.Path] {
				listed[f.Path] = true
				files = append(files, f)
			}
		}
		key := ref.Registry + "/" + ref.Repository
		repo, ok := byRepo[key]
		if !ok {
			repo = &ContainerRepo{Registry: ref.Registry, Repository: ref.Repository}
			byRepo[key] = repo
			order = append(order, key)
		}
		repo.Images = append(repo.Images, img)
	}

	repos := make([]ContainerRepo, 0, len(order))
	for _, key := range order {
		repos = append(repos, *byRepo[key])
	}
	return repos, files, failed
}

// refVersionLabel is the reference's tag, constraint, or digest — whichever
// identifies the requested version in reports.
func refVersionLabel(ref imageRef) string {
	switch {
	case ref.Tag != "":
		return ref.Tag
	case ref.Constraint != "":
		return ref.Constraint
	default:
		return ref.Digest
	}
}

// resolveAndMirrorImage resolves a version-constraint reference to a concrete
// tag (a plain tag or digest passes through) and mirrors that image. The
// resolved tag — not the constraint — is what the bundle records, so the high
// side serves e.g. golang:1.26.3 for a "golang:1.26.x" collect.
func (c *containerClient) resolveAndMirrorImage(ctx context.Context, ref imageRef, stageRoot string, staged map[string]bool) (ContainerImage, []ManifestFile, error) {
	if ref.Constraint != "" {
		tag, err := c.resolveConstraintTag(ctx, ref)
		if err != nil {
			return ContainerImage{}, nil, err
		}
		log.Printf("containers: %s resolved to tag %s", ref, tag)
		emitProgress(ctx, "  %s resolved to tag %s", ref, tag)
		ref.Tag, ref.Constraint = tag, ""
	}
	return c.mirrorContainerImage(ctx, ref, stageRoot, staged)
}

// mirrorContainerImage resolves one reference to its linux/amd64 manifest and
// downloads the manifest, config, and layer blobs into the staging store —
// plus the multi-platform index it resolved through and any attached
// signatures, attestations, and SBOMs. It returns the image record plus the
// manifest files it references.
func (c *containerClient) mirrorContainerImage(ctx context.Context, ref imageRef, stageRoot string, staged map[string]bool) (ContainerImage, []ManifestFile, error) {
	resolved, err := c.fetchContainerManifest(ctx, ref)
	if err != nil {
		return ContainerImage{}, nil, err
	}
	var m ociManifest
	if err := json.Unmarshal(resolved.Manifest, &m); err != nil {
		return ContainerImage{}, nil, fmt.Errorf("%s: parse image manifest: %w", ref, err)
	}
	if isContainerArtifactDocument(m, resolved.MediaType) {
		return c.mirrorContainerArtifact(ctx, ref, resolved, stageRoot, staged)
	}
	if m.Config.Digest == "" || len(m.Layers) == 0 {
		return ContainerImage{}, nil, fmt.Errorf("%s: image manifest has no config or layers", ref)
	}

	img := ContainerImage{Tag: ref.Tag, Digest: resolved.Digest, MediaType: resolved.MediaType, Size: int64(len(resolved.Manifest))}
	blobs, files, err := c.downloadImageBlobs(ctx, ref, m, stageRoot, staged)
	if err != nil {
		return ContainerImage{}, nil, err
	}
	img.Blobs = blobs
	if err := verifyContainerConfigPlatform(stageRoot, ref, m.Config.Digest); err != nil {
		return ContainerImage{}, nil, err
	}
	manifestFile, err := stageContainerManifestBlob(stageRoot, resolved.Digest, resolved.Manifest, staged)
	if err != nil {
		return ContainerImage{}, nil, err
	}
	files = append(files, manifestFile)
	files, err = stageResolvedIndex(&img, resolved, stageRoot, staged, files)
	if err != nil {
		return ContainerImage{}, nil, err
	}
	arts, artFiles := c.collectImageArtifacts(ctx, ref, resolved, stageRoot, staged)
	img.Artifacts = arts
	return img, append(files, artFiles...), nil
}

// stageResolvedIndex stores the multi-platform index a reference resolved
// through as a content-addressed blob and records it on the image, so the
// high side can serve the tag under its upstream digest. A reference that
// named an image manifest directly stages nothing.
func stageResolvedIndex(img *ContainerImage, resolved resolvedImage, stageRoot string, staged map[string]bool, files []ManifestFile) ([]ManifestFile, error) {
	if resolved.IndexDigest == "" {
		return files, nil
	}
	indexFile, err := stageContainerManifestBlob(stageRoot, resolved.IndexDigest, resolved.Index, staged)
	if err != nil {
		return nil, err
	}
	img.Index = &ContainerIndex{Digest: resolved.IndexDigest, MediaType: resolved.IndexMediaType, Size: int64(len(resolved.Index))}
	return append(files, indexFile), nil
}

// downloadImageBlobs stages an image's config and layer blobs, returning the
// blob records for the bundle manifest.
func (c *containerClient) downloadImageBlobs(ctx context.Context, ref imageRef, m ociManifest, stageRoot string, staged map[string]bool) ([]ContainerBlob, []ManifestFile, error) {
	var blobs []ContainerBlob
	var files []ManifestFile
	inImage := map[string]bool{}
	for i, desc := range append([]ociDescriptor{m.Config}, m.Layers...) {
		if strings.Contains(desc.MediaType, "foreign") {
			return nil, nil, fmt.Errorf("%s: layer %s is a foreign (non-distributable) layer", ref, desc.Digest)
		}
		// The config blob (index 0) is read back from staging for the platform
		// check, so only layers may skip their download as prior content.
		mf, err := c.downloadContainerBlob(ctx, ref, desc, stageRoot, staged, i > 0)
		if err != nil {
			return nil, nil, err
		}
		if !inImage[mf.Path] {
			inImage[mf.Path] = true
			files = append(files, mf)
		}
		blobs = append(blobs, ContainerBlob{Digest: desc.Digest, Size: desc.Size})
	}
	return blobs, files, nil
}

// stageContainerManifestBlob stores the image manifest itself as a
// content-addressed blob in the staging store.
func stageContainerManifestBlob(stageRoot, digest string, manifestBytes []byte, staged map[string]bool) (ManifestFile, error) {
	rel := containerBlobRel(digest)
	mf := ManifestFile{Path: rel, SHA256: strings.TrimPrefix(digest, "sha256:"), Size: int64(len(manifestBytes))}
	if staged[rel] {
		return mf, nil
	}
	abs := filepath.Join(stageRoot, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ManifestFile{}, err
	}
	if err := os.WriteFile(abs, manifestBytes, 0o644); err != nil {
		return ManifestFile{}, err
	}
	staged[rel] = true
	return mf, nil
}

// verifyContainerConfigPlatform reads the staged config blob and rejects the
// image unless it declares linux/amd64 — the only platform ArtiGate mirrors.
func verifyContainerConfigPlatform(stageRoot string, ref imageRef, configDigest string) error {
	b, err := os.ReadFile(filepath.Join(stageRoot, filepath.FromSlash(containerBlobRel(configDigest))))
	if err != nil {
		return err
	}
	var cfg ociPlatform
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("%s: parse image config: %w", ref, err)
	}
	if (cfg.OS != "" && cfg.OS != "linux") || (cfg.Architecture != "" && cfg.Architecture != "amd64") {
		return fmt.Errorf("%s: image is %s/%s; only linux/amd64 is mirrored", ref, cfg.OS, cfg.Architecture)
	}
	return nil
}

// -----------------------------------------------------------------------------
// Low side: attached artifacts (signatures, attestations, SBOMs)
// -----------------------------------------------------------------------------

// containerMaxImageArtifacts bounds how many attached artifacts one image
// mirrors; past it the rest are skipped with a warning. Real images carry a
// handful; the cap only stops a hostile upstream from turning one collect
// into thousands of fetches.
const containerMaxImageArtifacts = 64

// containerMaxArtifactFetches bounds how many artifact-manifest fetches the
// discovery schemes may attempt for one image, recorded or not. The
// found-count cap alone cannot bound the work: a referrer that 404s (or
// errors) records nothing, so a hostile or stale registry listing thousands
// of dangling referrers would otherwise still drive one upstream GET per
// listed digest. Generous headroom over the artifact cap so a few dangling
// entries never crowd out real artifacts.
const containerMaxArtifactFetches = containerMaxImageArtifacts * 4

// collectImageArtifacts discovers and mirrors the artifacts attached to a
// resolved image: buildkit attestation-manifest index entries, cosign's tag
// scheme, and the OCI referrers API — for both the digest a tag pull serves
// (the index, when there is one) and the linux/amd64 manifest.
func (c *containerClient) collectImageArtifacts(ctx context.Context, ref imageRef, resolved resolvedImage, stageRoot string, staged map[string]bool) ([]ContainerArtifact, []ManifestFile) {
	col := &artifactCollector{
		c: c, ref: ref, stageRoot: stageRoot, staged: staged,
		skip:  map[string]bool{resolved.Digest: true},
		found: map[string]*ContainerArtifact{},
	}
	if resolved.IndexDigest != "" {
		col.skip[resolved.IndexDigest] = true
	}
	col.seedImageSubject(ctx, resolved)
	for _, entry := range indexAttestationEntries(resolved.Entries, resolved.Digest) {
		col.addBuildkitAttestation(ctx, resolved.Digest, entry)
	}
	col.discover(ctx, artifactSubjects(resolved))
	return col.list(), col.files
}

// artifactSubjects lists the digests whose attached artifacts matter for a
// resolved image: the digest a tag pull resolves (the index, when there is
// one — what cosign signs for a multi-platform image) and the linux/amd64
// manifest digest buildkit attestations reference.
func artifactSubjects(resolved resolvedImage) []string {
	if resolved.IndexDigest != "" {
		return []string{resolved.IndexDigest, resolved.Digest}
	}
	return []string{resolved.Digest}
}

// artifactCollector accumulates one image's attached artifacts across the
// discovery schemes, de-duplicated by artifact digest. Per-artifact trouble
// becomes a progress warning, never a collect failure: an image whose
// signature cannot be fetched still mirrors, and verification on the high
// side fails closed.
type artifactCollector struct {
	c         *containerClient
	ref       imageRef
	stageRoot string
	staged    map[string]bool
	skip      map[string]bool // the image and index digests themselves
	found     map[string]*ContainerArtifact
	order     []string
	files     []ManifestFile
	attempts  int // manifest fetches attempted, recorded or not
	capped    bool
}

// list returns the collected artifacts in discovery order.
func (a *artifactCollector) list() []ContainerArtifact {
	out := make([]ContainerArtifact, 0, len(a.order))
	for _, digest := range a.order {
		out = append(out, *a.found[digest])
	}
	return out
}

// capReached reports whether artifact discovery for this image must stop —
// the per-image artifact cap or the fetch-attempt budget is exhausted —
// warning once. Every discovery path checks it before fetching anything and
// counts each fetch attempt, so the guard bounds the upstream requests, not
// just the records: a referrer that 404s records nothing but still spends
// its attempt, so a list of dangling digests runs out of budget instead of
// driving one GET per entry.
func (a *artifactCollector) capReached(ctx context.Context) bool {
	if len(a.found) < containerMaxImageArtifacts && a.attempts < containerMaxArtifactFetches {
		return false
	}
	a.warnCapped(ctx)
	return true
}

// foundCapReached reports whether the mirrored-artifact cap alone is hit,
// warning once. record checks this instead of capReached: a manifest whose
// fetch was admitted spent the budget's final attempt getting the bytes in
// hand, and dropping them then would save no upstream request — the attempt
// budget bounds discovery GETs, so it gates the next fetch, never what may
// be kept of a response already fetched. (The artifact's blob downloads are
// the same cost every recorded artifact pays, bounded by the found cap.)
func (a *artifactCollector) foundCapReached(ctx context.Context) bool {
	if len(a.found) < containerMaxImageArtifacts {
		return false
	}
	a.warnCapped(ctx)
	return true
}

// addByTag mirrors the artifact at one cosign tag-scheme tag. A missing tag
// is the normal case and silent.
func (a *artifactCollector) addByTag(ctx context.Context, subject, tag string) {
	if a.capReached(ctx) {
		return
	}
	a.attempts++
	body, mediaType, digest, found, err := a.c.fetchArtifactManifest(ctx, a.ref, tag)
	if err != nil {
		noteContainerDiscoveryIssue(ctx, "legacy_fetch", subject)
		emitProgress(ctx, "    ⚠ artifact %s: %v", tag, err)
		return
	}
	if !found {
		return
	}
	a.record(
		ctx,
		subject,
		tag,
		body,
		mediaType,
		digest,
		nil,
		false,
	)
}

// addReferrer mirrors one descriptor from the referrers API or its fallback
// tag, fetching its manifest by digest. Native referrers must
// declare the queried subject in their immutable manifest bytes.
func (a *artifactCollector) addReferrer(ctx context.Context, subject string, desc ociDescriptor) {
	a.addDescriptor(ctx, subject, desc, true)
}

// addBuildkitAttestation retains the index annotation's legacy association.
// BuildKit attestations do not need an OCI subject field.
func (a *artifactCollector) addBuildkitAttestation(ctx context.Context, subject string, desc ociDescriptor) {
	a.addDescriptor(ctx, subject, desc, false)
}

func (a *artifactCollector) addDescriptor(
	ctx context.Context,
	subject string,
	desc ociDescriptor,
	requireSubject bool,
) {
	if !containerDigestRE.MatchString(desc.Digest) {
		noteContainerDiscoveryIssue(ctx, "artifact_invalid", subject)
		return
	}
	if a.skip[desc.Digest] || a.found[desc.Digest] != nil {
		return
	}
	if a.capReached(ctx) {
		return
	}
	a.attempts++
	body, mediaType, digest, found, err := a.c.fetchArtifactManifest(ctx, a.ref, desc.Digest)
	if err != nil || !found {
		noteContainerDiscoveryIssue(ctx, "artifact_fetch", subject)
		if err == nil {
			err = errors.New("listed as a referrer but missing upstream")
		}
		emitProgress(ctx, "    ⚠ artifact %s: %v", shortDigest(desc.Digest), err)
		return
	}
	a.record(
		ctx,
		subject,
		"",
		body,
		mediaType,
		digest,
		&desc,
		requireSubject,
	)
}

// record stages a fetched artifact manifest with its blobs and appends the
// artifact record; a digest already mirrored only backfills its cosign tag.
func (a *artifactCollector) record(
	ctx context.Context,
	subject, tag string,
	body []byte,
	mediaType, digest string,
	desc *ociDescriptor,
	requireSubject bool,
) {
	if a.skip[digest] {
		return
	}
	if prev := a.found[digest]; prev != nil {
		if prev.Tag == "" {
			prev.Tag = tag
		}
		return
	}
	if a.foundCapReached(ctx) {
		return
	}
	err := a.collectGraph(ctx, subject, tag, body, mediaType, digest, desc, requireSubject)
	if err != nil {
		noteContainerDiscoveryIssue(ctx, containerArtifactIssueCode(err), subject)
		emitProgress(ctx, "    ⚠ artifact %s: %v", artifactLabel(tag, digest), err)
		return
	}
	art := a.found[digest]
	emitProgress(ctx, "    ⊕ %s %s (%d blob(s))", containerArtifactKind(*art), artifactLabel(tag, digest), len(art.Blobs))
}

// stageArtifact parses one fetched artifact manifest and stages it with its
// config and layer blobs, returning the record and the staged files.
func (a *artifactCollector) stageArtifact(
	ctx context.Context,
	subject, tag string,
	body []byte,
	mediaType, digest string,
	desc *ociDescriptor,
	requireSubject bool,
) (ContainerArtifact, []ManifestFile, error) {
	if !isContainerManifestType(mediaType) && !isContainerIndexType(mediaType) {
		return ContainerArtifact{}, nil, fmt.Errorf("unsupported artifact media type %q", mediaType)
	}
	var m ociManifest
	if err := json.Unmarshal(body, &m); err != nil {
		return ContainerArtifact{}, nil, fmt.Errorf("parse artifact manifest: %w", err)
	}
	if m.Subject != nil && !containerDigestRE.MatchString(m.Subject.Digest) {
		return ContainerArtifact{}, nil, fmt.Errorf("invalid artifact subject %q", m.Subject.Digest)
	}
	if m.Subject == nil {
		if requireSubject {
			return ContainerArtifact{}, nil, errors.New("referrer manifest has no subject")
		}
	} else if subject != "" && m.Subject.Digest != subject {
		return ContainerArtifact{}, nil, fmt.Errorf("artifact subject %q does not match queried subject %q", m.Subject.Digest, subject)
	}
	blobs, children, files, err := a.stageArtifactContent(ctx, m, mediaType)
	if err != nil {
		return ContainerArtifact{}, nil, err
	}
	manifestFile, err := stageContainerManifestBlob(a.stageRoot, digest, body, a.staged)
	if err != nil {
		return ContainerArtifact{}, nil, err
	}
	annotations := m.Annotations
	artifactType := containerArtifactType(m, nil)
	if m.Subject == nil {
		// BuildKit's legacy relationship markers live in the image index.
		// Native OCI metadata comes only from the immutable manifest.
		annotations = containerArtifactAnnotations(m, desc)
		artifactType = containerArtifactType(m, desc)
	} else if subject == "" {
		subject = m.Subject.Digest
	}
	if isContainerIndexType(mediaType) {
		artifactType = m.ArtifactType
	}
	return ContainerArtifact{
		Subject: subject, Tag: tag, Digest: digest, MediaType: mediaType,
		ArtifactType: artifactType, Size: int64(len(body)),
		Annotations: annotations, Blobs: blobs, Manifests: children,
	}, append(files, manifestFile), nil
}

// warnCapped reports once that further attached artifacts are being skipped.
func (a *artifactCollector) warnCapped(ctx context.Context) {
	noteContainerDiscoveryIssue(ctx, "discovery_limit", "")
	if !a.capped {
		a.capped = true
		emitProgress(ctx, "    ⚠ artifact discovery cap reached (%d mirrored, %d fetches); skipping the rest",
			len(a.found), a.attempts)
	}
}

// artifactLabel names an artifact in progress lines: its cosign tag when it
// has one, else its abbreviated digest.
func artifactLabel(tag, digest string) string {
	if tag != "" {
		return tag
	}
	return shortDigest(digest)
}

// downloadArtifactBlobs stages an artifact manifest's config and layer
// blobs. Unlike an image's, an artifact's config is opaque (no platform
// check — cosign configs are empty JSON) and its layer list may be empty.
func (c *containerClient) downloadArtifactBlobs(ctx context.Context, ref imageRef, m ociManifest, stageRoot string, staged map[string]bool) ([]ContainerBlob, []ManifestFile, error) {
	descs := m.Layers
	if m.Config.Digest != "" {
		descs = append([]ociDescriptor{m.Config}, m.Layers...)
	}
	var blobs []ContainerBlob
	var files []ManifestFile
	inArtifact := map[string]bool{}
	for _, desc := range descs {
		mf, err := c.downloadContainerBlob(ctx, ref, desc, stageRoot, staged, true)
		if err != nil {
			return nil, nil, err
		}
		if !inArtifact[mf.Path] {
			inArtifact[mf.Path] = true
			files = append(files, mf)
		}
		blobs = append(blobs, ContainerBlob{Digest: desc.Digest, Size: desc.Size})
	}
	return blobs, files, nil
}

// containerArtifactType resolves the artifact type the referrers response
// advertises, per the OCI spec: the manifest's own artifactType, else its
// config media type, else whatever the discovering descriptor claimed.
func containerArtifactType(m ociManifest, desc *ociDescriptor) string {
	if m.ArtifactType != "" {
		return m.ArtifactType
	}
	if m.Config.MediaType != "" {
		return m.Config.MediaType
	}
	if desc != nil {
		return desc.ArtifactType
	}
	return ""
}

// containerArtifactAnnotations merges the annotations the referrers response
// carries: the manifest's own, overlaid with the discovering descriptor's
// (buildkit's vnd.docker.reference.* markers live on the index entry, not in
// the attestation manifest itself).
func containerArtifactAnnotations(m ociManifest, desc *ociDescriptor) map[string]string {
	if desc == nil || len(desc.Annotations) == 0 {
		return m.Annotations
	}
	out := make(map[string]string, len(m.Annotations)+len(desc.Annotations))
	maps.Copy(out, m.Annotations)
	maps.Copy(out, desc.Annotations)
	return out
}

// containerArtifactKind classifies an artifact for progress lines and the
// dashboard summary: "signature", "attestation", "sbom", or the generic
// "artifact".
func containerArtifactKind(a ContainerArtifact) string {
	if kind, ok := cosignTagKind(a.Tag); ok {
		return kind
	}
	if a.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
		return "attestation"
	}
	t := strings.ToLower(a.ArtifactType)
	for _, k := range []struct{ needle, kind string }{
		{"in-toto", "attestation"},
		{"dsse", "attestation"},
		{"spdx", "sbom"},
		{"cyclonedx", "sbom"},
		{"sbom", "sbom"},
		{"cosign", "signature"},
		{"signature", "signature"},
		{"sigstore", "signature"},
	} {
		if strings.Contains(t, k.needle) {
			return k.kind
		}
	}
	return "artifact"
}

// cosignTagKind maps a cosign tag-scheme suffix to its artifact kind.
func cosignTagKind(tag string) (string, bool) {
	switch {
	case strings.HasSuffix(tag, ".sig"):
		return "signature", true
	case strings.HasSuffix(tag, ".att"):
		return "attestation", true
	case strings.HasSuffix(tag, ".sbom"):
		return "sbom", true
	}
	return "", false
}

func (s *LowServer) writeContainerBundle(ctx context.Context, seq int64, stageRoot string, files []ManifestFile, repos []ContainerRepo) (ExportResult, error) {
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	id := bundleIDFor(streamContainers, seq)
	manifest := BundleManifest{
		Type:             manifestType,
		Stream:           streamContainers,
		Sequence:         seq,
		PreviousSequence: seq - 1,
		Created:          time.Now().UTC(),
		Generator:        hostnameOrDefault(),
		BundleID:         id,
		Ecosystems:       []string{"containers"},
		Containers:       &ContainerManifest{Repos: repos},
		Files:            files,
	}
	manifestBytes, err := marshalManifest(manifest)
	if err != nil {
		return ExportResult{}, err
	}
	if err := s.writeBundleArtifacts(ctx, id, stageRoot, manifestBytes, files); err != nil {
		return ExportResult{}, err
	}
	total := 0
	for _, r := range repos {
		total += len(r.Images)
	}
	return ExportResult{Stream: streamContainers, Sequence: seq, ExportedModules: total, BundleID: id}, nil
}

// -----------------------------------------------------------------------------
// Import-side validation
// -----------------------------------------------------------------------------

// validateContainerRepos checks each repo's identity and that every referenced
// blob (manifest, config, layers) appears in the manifest file set with a
// SHA-256 matching its content-addressed path — the digest a client will pull
// by is exactly the hash the import verifies.
func validateContainerRepos(repos []ContainerRepo, seen map[string]bool, files []ManifestFile) error {
	shaByPath := map[string]string{}
	for _, f := range files {
		shaByPath[f.Path] = f.SHA256
	}
	for _, repo := range repos {
		if err := validateContainerRepo(repo, seen, shaByPath); err != nil {
			return err
		}
	}
	return nil
}

func validateContainerRepo(repo ContainerRepo, seen map[string]bool, shaByPath map[string]string) error {
	if !containerRegistryRE.MatchString(repo.Registry) {
		return fmt.Errorf("invalid container registry %q", repo.Registry)
	}
	if err := validateContainerRepository(repo.Repository); err != nil {
		return err
	}
	if len(repo.Images) == 0 {
		return fmt.Errorf("container repo %s/%s has no images", repo.Registry, repo.Repository)
	}
	for _, img := range repo.Images {
		if err := validateContainerImage(img, seen, shaByPath); err != nil {
			return err
		}
	}
	return nil
}

func validateContainerImage(img ContainerImage, seen map[string]bool, shaByPath map[string]string) error {
	if err := validateContainerDiscovery(img.Discovery); err != nil {
		return err
	}
	if img.Tag != "" && !containerTagRE.MatchString(img.Tag) {
		return fmt.Errorf("invalid container tag %q", img.Tag)
	}
	if err := requireContainerBlobListed(img.Digest, seen, shaByPath); err != nil {
		return err
	}
	for _, b := range img.Blobs {
		if err := requireContainerBlobListed(b.Digest, seen, shaByPath); err != nil {
			return err
		}
	}
	if err := validateContainerIndexRef(img.Index, seen, shaByPath); err != nil {
		return err
	}
	for _, a := range img.Artifacts {
		if err := validateContainerArtifact(a, seen, shaByPath); err != nil {
			return err
		}
	}
	return nil
}

// validateContainerIndexRef checks a preserved multi-platform index record:
// an index media type, and a stored blob whose hash matches its digest.
func validateContainerIndexRef(idx *ContainerIndex, seen map[string]bool, shaByPath map[string]string) error {
	if idx == nil {
		return nil
	}
	if !isContainerIndexType(idx.MediaType) {
		return fmt.Errorf("invalid container index media type %q", idx.MediaType)
	}
	return requireContainerBlobListed(idx.Digest, seen, shaByPath)
}

// validateContainerArtifact checks an attached artifact exactly as strictly
// as an image: identity shapes, and every referenced blob present in the
// verified file set. These manifests are served back verbatim (by cosign tag
// and through the referrers endpoint), so nothing unverified may slip in.
func validateContainerArtifact(a ContainerArtifact, seen map[string]bool, shaByPath map[string]string) error {
	if a.Tag != "" && !containerTagRE.MatchString(a.Tag) {
		return fmt.Errorf("invalid container artifact tag %q", a.Tag)
	}
	if a.Subject != "" && !containerDigestRE.MatchString(a.Subject) {
		return fmt.Errorf("invalid container artifact subject %q", a.Subject)
	}
	if !isContainerDocumentType(a.MediaType) {
		return fmt.Errorf("invalid container artifact media type %q", a.MediaType)
	}
	if err := requireContainerBlobListed(a.Digest, seen, shaByPath); err != nil {
		return err
	}
	for _, b := range a.Blobs {
		if err := requireContainerBlobListed(b.Digest, seen, shaByPath); err != nil {
			return err
		}
	}
	for _, child := range a.Manifests {
		if !isContainerManifestType(child.MediaType) && !isContainerIndexType(child.MediaType) {
			return fmt.Errorf("invalid artifact child media type %q", child.MediaType)
		}
		if err := requireContainerBlobListed(child.Digest, seen, shaByPath); err != nil {
			return err
		}
	}
	return nil
}

// requireContainerBlobListed checks that a digest's content-addressed file is
// listed in the manifest with a matching SHA-256.
func requireContainerBlobListed(digest string, seen map[string]bool, shaByPath map[string]string) error {
	if !containerDigestRE.MatchString(digest) {
		return fmt.Errorf("invalid container blob digest %q", digest)
	}
	rel := containerBlobRel(digest)
	if !seen[rel] {
		return fmt.Errorf("container image references file not listed in manifest.files: %s", rel)
	}
	if shaByPath[rel] != strings.TrimPrefix(digest, "sha256:") {
		return fmt.Errorf("container blob %s has mismatched manifest sha256", rel)
	}
	return nil
}

// -----------------------------------------------------------------------------
// High side: per-repo index, merged on import
// -----------------------------------------------------------------------------

func (s *HighServer) containersDir() string {
	return filepath.Join(s.downloadDir, "containers")
}

func (s *HighServer) containerBlobPath(digest string) string {
	hex := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(s.containersDir(), "blobs", "sha256", containerBlobShardHex(hex), hex)
}

// containerRepoIndexPath is where a repository's accumulated tag index lives.
// The "_index.json" name cannot collide with real registry content: an image
// repository component may not start with "_".
func (s *HighServer) containerRepoIndexPath(name string) string {
	return filepath.Join(s.containersDir(), "repos", filepath.FromSlash(name), "_index.json")
}

// publishContainers merges each imported repo into its persistent index. It is
// called after the bundle's blobs are installed.
func (s *HighServer) publishContainers(m *ContainerManifest) error {
	if m == nil {
		return nil
	}
	for _, repo := range m.Repos {
		if err := s.mergeContainerRepo(repo); err != nil {
			return fmt.Errorf("publish container repo %s/%s: %w", repo.Registry, repo.Repository, err)
		}
	}
	return nil
}

// containerImageServedDigest is the digest a client resolves for an image:
// the preserved index digest when the mirrored reference was one, else the
// manifest digest. It is the identity of an untagged (digest-pinned) record —
// two pins of different indexes stay distinct even when they share one
// linux/amd64 manifest.
func containerImageServedDigest(img ContainerImage) string {
	if img.Index != nil {
		return img.Index.Digest
	}
	return img.Digest
}

func containerImageKey(img ContainerImage) string {
	if img.Tag != "" {
		return "tag:" + img.Tag
	}
	return "digest:" + containerImageServedDigest(img)
}

// mergeContainerRepo merges newly imported images into the repo's index: a
// re-imported tag moves to its new digest while its old image remains available
// by digest. Digest-pinned images accumulate.
func (s *HighServer) mergeContainerRepo(repo ContainerRepo) error {
	s.containerIndexMu.Lock()
	defer s.containerIndexMu.Unlock()
	name := repo.Registry + "/" + repo.Repository
	merged, err := s.loadContainerRepoIndexLocked(name)
	var pathErr *os.PathError
	if errors.Is(err, os.ErrNotExist) && errors.As(err, &pathErr) && pathErr.Path == s.containerRepoIndexPath(name) {
		// A missing artifact during migration is an error, not an empty repo.
		merged = ContainerRepo{Registry: repo.Registry, Repository: repo.Repository, artifactIndex: newContainerArtifactIndex()}
	} else if err != nil {
		return err
	}
	for _, img := range repo.Images {
		// Image and artifact tags share the same registry namespace. A newly
		// collected image tag supersedes any older artifact-tag observation.
		delete(merged.artifactIndex.Tags, img.Tag)
	}
	if err := s.mergeContainerArtifacts(merged.artifactIndex, repo.Images, false); err != nil {
		return err
	}
	merged.Images = mergeContainerImages(merged.Images, repo.Images)
	return s.writeContainerRepoIndex(name, merged)
}

func mergeContainerImages(previous, incoming []ContainerImage) []ContainerImage {
	byKey := map[string]int{}
	for i, img := range previous {
		byKey[containerImageKey(img)] = i
	}
	for _, img := range incoming {
		if i, ok := byKey[containerImageKey(img)]; ok {
			previous = preserveMovedContainerImage(previous, byKey, previous[i], img)
			if containerImageServedDigest(previous[i]) == containerImageServedDigest(img) {
				img.Artifacts = retainContainerArtifacts(previous[i].Artifacts, img.Artifacts)
			}
			previous[i] = img
		} else {
			byKey[containerImageKey(img)] = len(previous)
			previous = append(previous, img)
		}
	}
	sort.Slice(previous, func(i, j int) bool {
		if previous[i].Tag != previous[j].Tag {
			return previous[i].Tag < previous[j].Tag
		}
		if previous[i].Digest != previous[j].Digest {
			return previous[i].Digest < previous[j].Digest
		}
		// Distinct index pins can share one amd64 manifest digest.
		return containerImageServedDigest(previous[i]) < containerImageServedDigest(previous[j])
	})
	return previous
}

// preserveMovedContainerImage keeps a tag's previous image reachable when the
// tag moves. The full record retains its index, blobs, and attached artifacts;
// an existing digest pin already supplies that image's repository reference.
func preserveMovedContainerImage(images []ContainerImage, byKey map[string]int, previous, next ContainerImage) []ContainerImage {
	if next.Tag == "" || containerImageServedDigest(previous) == containerImageServedDigest(next) {
		return images
	}
	previous.Tag = ""
	key := "digest:" + containerImageServedDigest(previous)
	if _, pinned := byKey[key]; pinned {
		return images
	}
	byKey[key] = len(images)
	return append(images, previous)
}

func (s *HighServer) loadContainerRepoIndex(name string) (ContainerRepo, error) {
	s.containerIndexMu.Lock()
	defer s.containerIndexMu.Unlock()
	return s.loadContainerRepoIndexLocked(name)
}

// listContainerRepoNames walks the repos tree and returns every repository's
// "<registry>/<repository>" name, sorted.
func (s *HighServer) listContainerRepoNames() ([]string, error) {
	root := filepath.Join(s.containersDir(), "repos")
	var names []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || d.Name() != "_index.json" {
			return nil
		}
		rel, relErr := filepath.Rel(root, filepath.Dir(p))
		if relErr != nil {
			return nil
		}
		names = append(names, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// -----------------------------------------------------------------------------
// High side: read-only OCI Distribution registry under /v2/
// -----------------------------------------------------------------------------

// registryError writes an OCI-distribution JSON error, the format docker and
// podman expect from a registry.
func registryError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{"code": code, "message": message}},
	})
}

// serveContainers handles the OCI Distribution routes. Repository names embed
// their upstream registry (docker.io/library/alpine), so clients pull
// <high-host>/docker.io/library/alpine:3.20 and origins never mix. It reports
// whether it wrote a response.
func (s *HighServer) serveContainers(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	if p != "/v2" && p != "/v2/" && !strings.HasPrefix(p, "/v2/") {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		registryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "read-only registry")
		return true
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(p, "/v2"), "/")
	switch {
	case rest == "":
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		writeJSON(w, map[string]string{})
	case rest == "_catalog":
		s.handleContainerCatalog(w)
	default:
		s.handleContainerResource(w, r, rest)
	}
	return true
}

func (s *HighServer) handleContainerCatalog(w http.ResponseWriter) {
	names, err := s.listContainerRepoNames()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, map[string][]string{"repositories": names})
}

// handleContainerResource routes
// /v2/<name>/{tags/list,manifests/<ref>,blobs/<digest>,referrers/<digest>}.
// The repository name itself contains slashes, so the route keyword is found
// from the right.
func (s *HighServer) handleContainerResource(w http.ResponseWriter, r *http.Request, rest string) {
	if name, ok := strings.CutSuffix(rest, "/tags/list"); ok {
		if !validContainerName(name) {
			registryError(w, http.StatusNotFound, "NAME_INVALID", "invalid repository name")
			return
		}
		s.handleContainerTags(w, r, name)
		return
	}
	if i := strings.LastIndex(rest, "/"); i > 0 {
		for _, route := range []string{"/manifests/", "/blobs/", "/referrers/"} {
			name, ok := strings.CutSuffix(rest[:i+1], route)
			if !ok {
				continue
			}
			if !validContainerName(name) {
				registryError(w, http.StatusNotFound, "NAME_INVALID", "invalid repository name")
				return
			}
			s.serveContainerRepoResource(w, r, route, name, rest[i+1:])
			return
		}
	}
	registryError(w, http.StatusNotFound, "UNSUPPORTED", "unknown registry path")
}

// serveContainerRepoResource dispatches one repository-scoped registry route.
func (s *HighServer) serveContainerRepoResource(w http.ResponseWriter, r *http.Request, route, name, ref string) {
	switch route {
	case "/manifests/":
		s.handleContainerManifest(w, r, name, ref)
	case "/blobs/":
		s.handleContainerBlob(w, r, name, ref)
	default:
		s.handleContainerReferrers(w, r, name, ref)
	}
}

// validContainerName accepts "<registry>/<repository>" names: at least two
// path-safe lowercase segments.
func validContainerName(name string) bool {
	if validateRelPath(name) != nil {
		return false
	}
	segs := strings.Split(name, "/")
	if len(segs) < 2 {
		return false
	}
	for _, seg := range segs {
		if !containerRepoComponentRE.MatchString(seg) {
			return false
		}
	}
	return true
}

func (s *HighServer) handleContainerTags(w http.ResponseWriter, r *http.Request, name string) {
	page, err := parseContainerPagination(r.URL.RawQuery, false)
	if err != nil {
		registryError(w, http.StatusBadRequest, "UNSUPPORTED", err.Error())
		return
	}
	repo, err := s.loadContainerRepoIndex(name)
	if err != nil {
		registryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository not found")
		return
	}
	tags, last := paginateContainerTags(containerRepositoryTags(repo), page)
	body, err := json.Marshal(map[string]any{"name": name, "tags": tags})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeContainerPage(w, r, page, last, "application/json; charset=utf-8", body)
}

// maxServedManifestBytes bounds both collection and serving of container and
// HF model manifests. Collectors reject larger documents before export so
// every collected manifest can be served within the same memory bound. The
// serving check also protects against oversized manifests in older bundles.
const maxServedManifestBytes = 4 << 20

// handleContainerManifest serves a manifest by tag or digest. Only manifests
// recorded in this repository's index are served, so one repository can never
// expose another's content even though the blob store is shared.
func (s *HighServer) handleContainerManifest(w http.ResponseWriter, r *http.Request, name, ref string) {
	repo, err := s.loadContainerRepoIndex(name)
	if err != nil {
		registryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository not found")
		return
	}
	doc, ok := findContainerManifestDoc(repo, ref)
	if !ok {
		registryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest not found")
		return
	}
	b, err := readFileLimit(s.containerBlobPath(doc.Digest), maxServedManifestBytes)
	if err != nil {
		registryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest blob missing or oversized")
		return
	}
	w.Header().Set("Content-Type", doc.MediaType)
	w.Header().Set("Docker-Content-Digest", doc.Digest)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(b)
}

// containerManifestDoc names one servable manifest document: the blob digest
// holding its bytes and the media type to serve it under.
type containerManifestDoc struct {
	Digest    string
	MediaType string
}

// findContainerManifestDoc resolves a manifests/<reference> request against a
// repo's index: image tags and digests, the preserved multi-platform index by
// digest, and attached artifacts by digest or cosign tag (sha256-*.sig and
// friends).
func findContainerManifestDoc(repo ContainerRepo, ref string) (containerManifestDoc, bool) {
	byDigest := containerDigestRE.MatchString(ref)
	if repo.artifactIndex != nil {
		digest := ref
		if !byDigest {
			digest = repo.artifactIndex.Tags[ref]
		}
		if a, ok := repo.artifactIndex.Artifacts[digest]; ok {
			return containerManifestDoc{Digest: a.Digest, MediaType: a.MediaType}, true
		}
	}
	for _, img := range repo.Images {
		if doc, ok := containerImageManifestDoc(img, ref, byDigest); ok {
			return doc, true
		}
	}
	return containerManifestDoc{}, false
}

// containerImageManifestDoc resolves a reference against one image record.
func containerImageManifestDoc(img ContainerImage, ref string, byDigest bool) (containerManifestDoc, bool) {
	switch {
	case byDigest && img.Digest == ref:
		return containerManifestDoc{Digest: img.Digest, MediaType: img.MediaType}, true
	case byDigest && img.Index != nil && img.Index.Digest == ref:
		return containerManifestDoc{Digest: img.Index.Digest, MediaType: img.Index.MediaType}, true
	case !byDigest && img.Tag == ref:
		return containerImageDoc(img), true
	}
	return containerManifestDoc{}, false
}

// containerImageDoc is the document a tag pull serves: the preserved
// multi-platform index when the mirrored reference was one — so the digest a
// client resolves, and any cosign signature over it, matches upstream — else
// the image manifest itself.
func containerImageDoc(img ContainerImage) containerManifestDoc {
	if img.Index != nil {
		return containerManifestDoc{Digest: img.Index.Digest, MediaType: img.Index.MediaType}
	}
	return containerManifestDoc{Digest: img.Digest, MediaType: img.MediaType}
}

// findContainerImage resolves a tag or digest against a repo's index — for a
// digest, the linux/amd64 manifest or the preserved index digest a pin
// resolves through. The dashboard's detail view keys on the image record;
// registry serving resolves through findContainerManifestDoc instead.
func findContainerImage(repo ContainerRepo, ref string) (ContainerImage, bool) {
	byDigest := containerDigestRE.MatchString(ref)
	for _, img := range repo.Images {
		if byDigest && (img.Digest == ref || (img.Index != nil && img.Index.Digest == ref)) {
			return img, true
		}
		if !byDigest && img.Tag == ref {
			return img, true
		}
	}
	return ContainerImage{}, false
}

// ociReferrersIndex is the referrers API response: an OCI image index whose
// manifests are the subject's referrer descriptors.
type ociReferrersIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     []ociDescriptor `json:"manifests"`
}

// handleContainerReferrers answers the OCI 1.1 referrers API from genuine
// subject relationships in stored manifests. Legacy cosign tags remain
// separately pullable. A subject with no native referrers gets an empty
// index, and ?artifactType= filters the descriptors.
func (s *HighServer) handleContainerReferrers(w http.ResponseWriter, r *http.Request, name, digest string) {
	if !containerDigestRE.MatchString(digest) {
		registryError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
		return
	}
	page, err := parseContainerPagination(r.URL.RawQuery, true)
	if err != nil {
		registryError(w, http.StatusBadRequest, "UNSUPPORTED", err.Error())
		return
	}
	repo, err := s.loadContainerRepoIndex(name)
	if err != nil {
		registryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository not found")
		return
	}
	b, last, err := paginateContainerReferrers(containerReferrerDescriptors(repo, digest, page.ArtifactType), page)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if page.ArtifactType != "" {
		w.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	writeContainerPage(w, r, page, last, mtOCIIndex, b)
}

// containerReferrerDescriptors lists the repository's native referrers for a
// subject digest, optionally filtered by artifact type, in stable digest order.
func containerReferrerDescriptors(repo ContainerRepo, subject, filter string) []ociDescriptor {
	descs := []ociDescriptor{}
	if repo.artifactIndex == nil {
		return descs
	}
	for _, a := range repo.artifactIndex.Artifacts {
		if a.Subject == "" || a.Subject != subject || (filter != "" && a.ArtifactType != filter) {
			continue
		}
		descs = append(descs, ociDescriptor{
			MediaType: a.MediaType, Digest: a.Digest, Size: a.Size,
			ArtifactType: a.ArtifactType, Annotations: a.Annotations,
		})
	}
	sort.Slice(descs, func(i, j int) bool { return descs[i].Digest < descs[j].Digest })
	return descs
}

// handleContainerBlob serves a config/layer blob, but only when the requesting
// repository's index references it (per-repo isolation over the shared store).
func (s *HighServer) handleContainerBlob(w http.ResponseWriter, r *http.Request, name, digest string) {
	if !containerDigestRE.MatchString(digest) {
		registryError(w, http.StatusNotFound, "DIGEST_INVALID", "invalid digest")
		return
	}
	repo, err := s.loadContainerRepoIndex(name)
	if err != nil {
		registryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository not found")
		return
	}
	if !containerRepoReferencesBlob(repo, digest) {
		registryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob not found")
		return
	}
	abs := s.containerBlobPath(digest)
	if !fileExists(abs) {
		registryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	http.ServeFile(w, r, abs)
}

func containerRepoReferencesBlob(repo ContainerRepo, digest string) bool {
	if repo.artifactIndex != nil {
		for _, a := range repo.artifactIndex.Artifacts {
			if a.Digest == digest || containerBlobsInclude(a.Blobs, digest) {
				return true
			}
		}
	}
	for _, img := range repo.Images {
		if containerImageReferencesBlob(img, digest) {
			return true
		}
	}
	return false
}

// containerImageReferencesBlob reports whether one image record references a
// digest: its manifest, preserved index, or config/layer blobs. Attached
// artifacts are referenced by the repository's independent artifact index.
func containerImageReferencesBlob(img ContainerImage, digest string) bool {
	if img.Digest == digest || (img.Index != nil && img.Index.Digest == digest) {
		return true
	}
	if containerBlobsInclude(img.Blobs, digest) {
		return true
	}
	return false
}

func containerBlobsInclude(blobs []ContainerBlob, digest string) bool {
	for _, b := range blobs {
		if b.Digest == digest {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// High side: dashboard tree/detail/repos
// -----------------------------------------------------------------------------

// listContainerRepos returns UIModule entries keyed "<registry>/<repository>"
// with the tags (or digests, for untagged pins) as versions; the generic
// segment-tree builder then groups them registry-first, so each upstream
// (docker.io, ghcr.io, ...) is its own top-level branch.
func (s *HighServer) listContainerRepos() ([]UIModule, error) {
	names, err := s.listContainerRepoNames()
	if err != nil {
		return nil, err
	}
	mods := make([]UIModule, 0, len(names))
	for _, name := range names {
		repo, err := s.loadContainerRepoIndex(name)
		if err != nil {
			continue
		}
		var versions []string
		for _, img := range repo.Images {
			if img.Tag != "" {
				versions = append(versions, img.Tag)
			} else {
				// The digest the pin was collected by (and pulls resolve).
				versions = append(versions, containerImageServedDigest(img))
			}
		}
		sort.Strings(versions)
		mods = append(mods, UIModule{Module: name, Versions: versions})
	}
	return mods, nil
}

// containerRepoList lists the mirrored repositories (with their tags) for the
// "Set me up" guide.
func (s *HighServer) containerRepoList() ([]UIRepo, error) {
	names, err := s.listContainerRepoNames()
	if err != nil {
		return nil, err
	}
	repos := make([]UIRepo, 0, len(names))
	for _, name := range names {
		repo, err := s.loadContainerRepoIndex(name)
		if err != nil {
			continue
		}
		var tags []string
		for _, img := range repo.Images {
			if img.Tag != "" {
				tags = append(tags, img.Tag)
			}
		}
		sort.Strings(tags)
		repos = append(repos, UIRepo{Name: name, Tags: tags})
	}
	return repos, nil
}

// containerDetail describes one image for the dashboard. spec is
// "<registry>/<repository>@<tag-or-digest>".
func (s *HighServer) containerDetail(spec string) (UIDetail, error) {
	i := strings.LastIndex(spec, "@")
	if i <= 0 || i == len(spec)-1 {
		return UIDetail{}, errors.New("invalid image spec")
	}
	name, ref := spec[:i], spec[i+1:]
	if !validContainerName(name) {
		return UIDetail{}, errors.New("invalid repository name")
	}
	repo, err := s.loadContainerRepoIndex(name)
	if err != nil {
		return UIDetail{}, errors.New("repository not found")
	}
	img, ok := findContainerImage(repo, ref)
	if !ok {
		return UIDetail{}, errors.New("image not found")
	}
	subtitle := img.Tag
	if subtitle == "" {
		subtitle = containerImageServedDigest(img)
	}
	// CopyRef is the host-relative pull reference (<registry>/<repository>:<tag>);
	// the dashboard prepends its own host and renders it as a prominent
	// click-to-copy button, so the operator copies exactly what `docker pull`
	// needs for this ArtiGate.
	discovery := containerImageDiscovery(img)
	return UIDetail{
		Title:              name,
		Subtitle:           subtitle,
		Fields:             append(containerDetailFields(repo, img), containerDiscoveryDetailFields(discovery)...),
		CopyRef:            name + refSuffix(img),
		Layers:             s.containerImageLayers(img),
		ContainerDiscovery: &discovery,
		Security:           s.containerSecurityLinks(repo, img),
	}, nil
}

func (s *HighServer) containerSecurityLinks(repo ContainerRepo, img ContainerImage) []UIDownload {
	opaque := isContainerIndexType(img.MediaType)
	if !opaque {
		body, err := readFileLimit(s.containerBlobPath(img.Digest), maxServedManifestBytes)
		var manifest ociManifest
		if err == nil && json.Unmarshal(body, &manifest) == nil {
			opaque = isContainerArtifactDocument(manifest, img.MediaType)
		}
	}
	var links []UIDownload
	if !opaque {
		links = append(links, securityLink("Image", containerScanSubject(repo, img), img.Digest))
	}
	seen := map[string]bool{}
	containerRawScanSubjects(img, opaque, func(label, digest string) {
		if !seen[digest] {
			links = append(links, securityLink(label+" "+shortDigest(digest), containerBlobRel(digest), digest))
			seen[digest] = true
		}
	})
	return links
}

// A layer can also be the payload of an opaque artifact. Keep its file
// report discoverable alongside the report for the assembled image.
func containerRawScanSubjects(img ContainerImage, opaque bool, visit func(label, digest string)) {
	if opaque {
		visit("Manifest", img.Digest)
		visitScanPayloads(img.Blobs, visit)
	}
	if img.Index != nil {
		visit("Index", img.Index.Digest)
	}
	for _, artifact := range img.Artifacts {
		if artifact.Digest != img.Digest {
			visit("Attachment", artifact.Digest)
			visitScanPayloads(artifact.Blobs, visit)
		}
		for _, child := range artifact.Manifests {
			visit("Child manifest", child.Digest)
		}
	}
}

func visitScanPayloads(blobs []ContainerBlob, visit func(label, digest string)) {
	// Opaque artifacts may omit their config; the flattened list alone does
	// not distinguish it from the first layer.
	for _, blob := range blobs {
		visit("Blob", blob.Digest)
	}
}

// containerDetailFields builds the detail panel's field list for one image.
func containerDetailFields(repo ContainerRepo, img ContainerImage) []UIDetailField {
	var total int64
	for _, b := range img.Blobs {
		total += b.Size
	}
	fields := []UIDetailField{
		{Label: "Registry", Value: repo.Registry, Mono: true},
		{Label: "Repository", Value: repo.Repository, Mono: true},
	}
	if img.Tag != "" {
		fields = append(fields, UIDetailField{Label: "Tag", Value: img.Tag, Mono: true})
	}
	fields = append(fields,
		UIDetailField{Label: "Manifest digest", Value: img.Digest, Mono: true},
		UIDetailField{Label: "Platform", Value: "linux/amd64"},
		// The first blob is the config; the rest are layers.
		UIDetailField{Label: "Layers", Value: fmt.Sprint(max(0, len(img.Blobs)-1))},
		UIDetailField{Label: "Total blob size", Value: formatBytes(total)},
	)
	if img.Index != nil {
		// The digest a tag pull actually resolves: the preserved upstream index.
		fields = append(fields, UIDetailField{Label: "Index digest", Value: img.Index.Digest, Mono: true})
	}
	if summary := summarizeContainerArtifacts(img.Artifacts); summary != "" {
		fields = append(fields, UIDetailField{Label: "Attached artifacts", Value: summary})
	}
	return fields
}

// summarizeContainerArtifacts renders "1 signature, 2 attestations" for the
// dashboard; empty when nothing is attached.
func summarizeContainerArtifacts(arts []ContainerArtifact) string {
	if len(arts) == 0 {
		return ""
	}
	counts := map[string]int{}
	var order []string
	for _, a := range arts {
		kind := containerArtifactKind(a)
		if counts[kind] == 0 {
			order = append(order, kind)
		}
		counts[kind]++
	}
	parts := make([]string, 0, len(order))
	for _, kind := range order {
		label := kind
		if counts[kind] != 1 {
			label += "s"
		}
		parts = append(parts, fmt.Sprintf("%d %s", counts[kind], label))
	}
	return strings.Join(parts, ", ")
}

// refSuffix renders how a client appends the reference: ":tag" or "@digest"
// (the digest the pin resolves — the index digest when one was preserved).
func refSuffix(img ContainerImage) string {
	if img.Tag != "" {
		return ":" + img.Tag
	}
	return "@" + containerImageServedDigest(img)
}

// ociHistory is one entry of an image config's build history.
type ociHistory struct {
	CreatedBy  string `json:"created_by"`
	EmptyLayer bool   `json:"empty_layer"`
}

// ociImageConfig is the part of an image config blob ArtiGate reads: the build
// history that names the command each step ran.
type ociImageConfig struct {
	History []ociHistory `json:"history"`
}

// containerImageLayers reads an image's config blob and returns its build
// history as layer entries: the command each step ran and, for steps that
// produced a filesystem layer, the matching stored layer's size and digest.
// The config's non-empty history entries are in the same order as the
// manifest's layers, which are stored as img.Blobs[1:] (img.Blobs[0] is the
// config). Returns nil if the config is missing or unreadable, so the panel
// simply omits the layers box.
func (s *HighServer) containerImageLayers(img ContainerImage) []UIImageLayer {
	if len(img.Blobs) == 0 {
		return nil
	}
	layerBlobs := img.Blobs[1:] // Blobs[0] is the config; the rest are layers.
	b, err := readFileLimit(s.containerBlobPath(img.Blobs[0].Digest), maxRenderedBlobBytes)
	if err != nil {
		return nil
	}
	var cfg ociImageConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil
	}
	// Some minimal images ship no history; fall back to the raw layer list.
	if len(cfg.History) == 0 {
		return rawContainerLayers(layerBlobs)
	}
	out := make([]UIImageLayer, 0, len(cfg.History))
	li := 0
	for _, h := range cfg.History {
		entry := UIImageLayer{Command: cleanDockerfileCommand(h.CreatedBy), Empty: h.EmptyLayer}
		if !h.EmptyLayer && li < len(layerBlobs) {
			entry.Size = formatBytes(layerBlobs[li].Size)
			entry.Digest = layerBlobs[li].Digest
			li++
		}
		out = append(out, entry)
	}
	return out
}

// rawContainerLayers lists layer blobs without commands, for images whose
// config carries no build history.
func rawContainerLayers(layerBlobs []ContainerBlob) []UIImageLayer {
	out := make([]UIImageLayer, 0, len(layerBlobs))
	for _, lb := range layerBlobs {
		out = append(out, UIImageLayer{Command: "(no build history recorded)", Size: formatBytes(lb.Size), Digest: lb.Digest})
	}
	return out
}

// cleanDockerfileCommand turns a config history "created_by" into a readable
// build step, mirroring `docker history`: a "/bin/sh -c #(nop)  CMD ..." meta
// step becomes "CMD ...", and a plain "/bin/sh -c <cmd>" becomes "RUN <cmd>".
// Buildkit steps (already prefixed "RUN"/"COPY"/…) pass through unchanged.
func cleanDockerfileCommand(createdBy string) string {
	s := strings.TrimSpace(createdBy)
	if s == "" {
		return "(metadata)"
	}
	const nop = "/bin/sh -c #(nop)"
	if rest, ok := strings.CutPrefix(s, nop); ok {
		return strings.TrimSpace(rest)
	}
	if rest, ok := strings.CutPrefix(s, "/bin/sh -c "); ok {
		return "RUN " + strings.TrimSpace(rest)
	}
	return s
}
