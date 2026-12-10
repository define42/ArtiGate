# Deployment

This page covers running ArtiGate in production: the Docker image and the fetch tooling it bundles, the Docker Compose demo stack, `systemd` units for the two sides, how the real one-way diode transfer works, and how state, volumes, and backups are laid out.

ArtiGate is a single static binary with four subcommands (`keygen`, `low`, `high`, `hashpw`). The low side and high side are separate processes, usually on physically separated hosts, connected only by a one-way transfer that carries signed bundle files. For the exhaustive flag and environment-variable reference see [Configuration](configuration.md); for HTTPS see [TLS / HTTPS](tls.md).

## The Docker image

The `Dockerfile` uses `golang:1.27.5-alpine` for the build and runtime stages. It copies pinned Syft and Grype executables from Anchore's images into the runtime image.

**Build stage.** `go.mod`/`go.sum` are copied first so the module-download layer caches independently of source changes (ArtiGate's runtime deps are pure-Go: `certmagic` for ACME/TLS, `gorilla/securecookie`, `hashicorp/go-version`, `golang.org/x/crypto`, `klauspost/reedsolomon` for the UDP diode's forward error correction, and `modernc.org` SQLite). The binary is compiled fully static with CGO disabled, so it runs on any base:

```dockerfile
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/artigate ./cmd/artigate
```

**Runtime stage.** A single `apk add` installs the fetch toolchain that the **low side** shells out to. The Go toolchain itself is already present from the `golang:1.27.5-alpine` base and is not re-installed via apk:

```dockerfile
RUN apk add --no-cache git ca-certificates openssh-client python3 py3-pip \
    maven openjdk17-jre-headless nodejs npm gnupg xz
```

Each tool maps to a low-side ecosystem:

| Tool (package) | Used by the low side for |
|---|---|
| `go` (from the base image) + `git` | Go modules — fetching and VCS resolution |
| `pip` (`python3`, `py3-pip`) | Python wheels |
| `mvn` (`maven` + `openjdk17-jre-headless`) | Java / Maven artifacts |
| `npm` (`nodejs`, `npm`) | NPM dependency-graph resolution |
| `gpgv` (`gnupg`) | Verifying upstream APT / RPM repository signatures |
| `xz` | Decompressing some RPM indexes |

APT, RPM, NPM, container, and Hugging Face files themselves are fetched **over HTTP with the Go standard library**, not with external CLIs — only the tools above are shelled out to. See [Low side](low-side.md) for how each collector works.

!!! tip "A prebuilt image is published on every merge"
    CI builds and pushes this image to **`ghcr.io/define42/artigate`** on every push to `main`, tagged `latest`, with the commit SHA, and with an automatically bumped semver tag.

!!! note "High-side tools"
    A high-only deployment needs the ArtiGate binary, GnuPG when signing regenerated APT/RPM repositories, and Syft and Grype when artifact scanning is enabled.

The image creates a system user/group `artigate`, installs the binary at `/usr/local/bin/artigate`, sets the Go cache environment, pre-creates the working directories, and drops privileges:

```dockerfile
ENV HOME=/home/artigate \
    GOCACHE=/home/artigate/.cache/go-build \
    GOMODCACHE=/home/artigate/go/pkg/mod
RUN mkdir -p /var/lib/artigate /var/spool/diode-out /var/spool/diode-in /keys ...
USER artigate
WORKDIR /home/artigate
EXPOSE 8080
ENTRYPOINT ["artigate"]
CMD ["--help"]
```

Because the entrypoint is the binary itself, `docker run <image>` prints usage. Override `CMD` with `low …` or `high …` (and their flags) to run a side.

## Docker Compose demo stack

The bundled `docker-compose.yml` runs a complete low + high pipeline on a single host, wired together over the **HTTP diode transport**: the low side uploads each exported bundle to the high side's `/diode` ingest endpoint (`ARTIGATE_DIODE_URL=http://high:8080/diode`, shared `ARTIGATE_DIODE_TOKEN`), which **stands in for the one-way data diode** and lets you exercise the whole flow locally. Prefer the classic folder flow instead? Drop the `ARTIGATE_DIODE_*` variables and mount one shared volume as the low side's `/var/spool/diode-out` and the high side's `/var/spool/diode-in`.

!!! warning "The compose wiring is not a real diode"
    In a real deployment the two sides are physically separated and the transfer is enforced one-way by hardware. In the demo the low side simply HTTP-POSTs to the high side on the same Docker network — nothing enforces directionality. Never treat the demo topology as an air gap. The stack has no default credentials, refuses to render until an operator login and random diode token are supplied, and publishes both services on loopback only. See [Security & trust](security.md).

### Configure credentials before startup

Copy the committed template to the gitignored `.env`, generate an argon2id
operator credential and an independent random diode bearer token, and paste the
complete values into the corresponding variables:

```bash
cp .env.example .env
./artigate hashpw --user admin
openssl rand -hex 32
```

Keep `ARTIGATE_LOW_AUTH` single-quoted in `.env`; this preserves every `$`
in the PHC hash literally. Empty values make `docker compose config` and
`docker compose up` fail before a container starts.

### Services

| Service | Role | Host port | Key volumes |
|---|---|---|---|
| `keygen` | One-shot: generate the Ed25519 pair into separate private/public volumes | — | `keys:/low-keys`, `high-keys:/high-keys` |
| `low` | Internet-side exporter dashboard | `127.0.0.1:8080 → 8080` | `keys:/keys:ro`, `low-outbound:/var/spool/diode-out`, `low-data:/var/lib/artigate` |
| `high` | Air-gapped read-only repository + tree | `127.0.0.1:8081 → 8080` | `high-keys:/keys:ro`, `high-landing:/var/spool/diode-in`, `high-data:/var/lib/artigate` |

`keygen` runs first; both `low` and `high` declare `depends_on: keygen: condition: service_completed_successfully` (and `low` additionally waits for `high` to start, so the first collect's upload doesn't race the high side's boot). The keygen command is guarded so it never overwrites existing keys and fails if only half of the pair remains. On upgrade it copies the public key from the legacy `keys` volume into the new `high-keys` volume without changing the private key. Crucially, the high container never mounts `keys`.

```bash
artigate keygen --private /low-keys/low.ed25519 --public /high-keys/high.ed25519.pub
```

The `low` service exports on port 8080 and the `high` service maps host **8081** to container 8080 (both listen on `:8080` internally):

```yaml
low:
  command:
    - low
    - --listen=:8080
    - --root=/var/lib/artigate
    - --export-dir=/var/spool/diode-out
    - --private-key=/keys/low.ed25519
    - --upstream-goproxy=https://proxy.golang.org,direct
  environment:
    ARTIGATE_DIODE_URL: http://high:8080/diode
    ARTIGATE_DIODE_TOKEN: "${ARTIGATE_DIODE_TOKEN:?set it in .env}"
    ARTIGATE_LOW_AUTH: "${ARTIGATE_LOW_AUTH:?set it in .env}"
  ports:
    - "${ARTIGATE_LOW_BIND:-127.0.0.1}:8080:8080"
high:
  command:
    - high
    - --listen=:8080
    - --root=/var/lib/artigate
    - --landing=/var/spool/diode-in
    - --public-key=/keys/high.ed25519.pub
    - --import-interval=10s
  environment:
    ARTIGATE_DIODE_INGEST: "on"
    ARTIGATE_DIODE_TOKEN: "${ARTIGATE_DIODE_TOKEN:?set it in .env}"
  ports:
    - "${ARTIGATE_HIGH_BIND:-127.0.0.1}:8081:8080"
```

After the stack is up:

- **Low side** (exporter dashboard): <http://localhost:8080/>
- **High side** (repository + tree): <http://localhost:8081/>

The browser prompts for the configured operator login. API clients first obtain
a session cookie from `/login`, then use it for privileged collect calls:

```bash
curl -c /tmp/artigate.cookies -XPOST localhost:8080/login \
  --data-urlencode 'username=admin' \
  --data-urlencode "password=$ARTIGATE_PASSWORD"

# Mirror a Go module and its full dependency graph:
curl -b /tmp/artigate.cookies -XPOST localhost:8080/admin/go/collect \
  -d '{"modules":["rsc.io/quote@latest"],"resolve_deps":true}'

# Mirror Python wheels:
curl -b /tmp/artigate.cookies -XPOST localhost:8080/admin/python/collect \
  -d '{"requirements":["requests"]}'
```

See the [HTTP API reference](api.md) for every route and JSON field.

### Managing the stack

The `Makefile` wraps Compose (it auto-detects `docker compose` v2 and falls back to legacy `docker-compose`):

| Target | Command | Effect |
|---|---|---|
| `make run` | `docker compose up --build` | Build and start low + high in the foreground |
| `make run-detach` | `docker compose up --build -d` | Start the stack in the background |
| `make stop` | `docker compose down` | Stop the stack, **keeping state** — sequence counters, keys, and mirror survive, so a restart continues where it left off |
| `make reset` | `docker compose down -v` | Stop **and wipe all volumes** — a fresh start, sequences back to `1` |

!!! warning "`reset` destroys the mirror and resets sequencing"
    `make reset` (`docker compose down -v`) removes `low-data`, `high-data`, `low-outbound`, `high-landing`, `keys`, and `high-keys`. Sequence numbering restarts at `1` and a new key pair is generated. Use `make stop` for an ordinary restart; only use `reset` when you deliberately want to start over.

### Network exposure and TLS

The shipped Compose stack always requires low-side authentication and binds
host ports to `127.0.0.1`. The application still speaks plain HTTP inside this
local boundary. For remote access, keep the containers private and terminate
TLS in an authenticating reverse proxy; then set
`ARTIGATE_LOW_COOKIE_SECURE=true`. Only override `ARTIGATE_LOW_BIND` or
`ARTIGATE_HIGH_BIND` after that protection is in place.

Direct binary and systemd deployments can still omit `ARTIGATE_LOW_AUTH` for
strictly isolated networks, but doing so leaves every collect, upload, re-export,
and scheduling endpoint open. The high side is **never authenticated** by the
application. See [TLS / HTTPS](tls.md) and [Security & trust](security.md).

## systemd units

For a package/binary deployment, `examples/systemd/` contains reference units for both sides. Both run as `User=artigate` / `Group=artigate` with `Restart=always`, `RestartSec=5`, `NoNewPrivileges=true`, `PrivateTmp=true`, and `WantedBy=multi-user.target` after `network-online.target`.

Note the `--root` paths differ from compose: the units use the binary's real per-side defaults, `/var/lib/artigate-low` and `/var/lib/artigate-high`.

**`artigate-low.service`** runs `artigate low` and, because the low side needs `HOME` for the Go module cache, sets `ProtectHome=false`:

```ini
[Service]
User=artigate
Group=artigate
ExecStart=/usr/local/bin/artigate low \
  --listen :8080 \
  --root /var/lib/artigate-low \
  --export-dir /var/spool/diode-out \
  --private-key /etc/artigate/low.ed25519 \
  --upstream-goproxy https://proxy.golang.org,direct \
  --goprivate github.com/your-org/* \
  --gonosumdb github.com/your-org/*
ProtectSystem=full
ProtectHome=false
ReadWritePaths=/var/lib/artigate-low /var/spool/diode-out /etc/artigate
```

!!! note "The low side has no export loop"
    There is no export interval to configure — the low side exports **synchronously at collect time**. The only timer flag is `--watch-interval` (default `60s`), which controls how often the scheduled-watch scheduler checks for due watches; see [Scheduling (watches)](scheduling.md).

**`artigate-high.service`** runs `artigate high`. The high side needs no `HOME` or Go cache (consistent with the image note above), so it sets `ProtectHome=true`:

```ini
[Service]
User=artigate
Group=artigate
ExecStart=/usr/local/bin/artigate high \
  --listen :8080 \
  --root /var/lib/artigate-high \
  --landing /var/spool/diode-in \
  --public-key /etc/artigate/high.ed25519.pub \
  --import-interval 10s
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/var/lib/artigate-high /var/spool/diode-in
```

Install the units, drop the key material into `/etc/artigate/` (private key on the low host only, public key on the high host only), then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now artigate-low     # on the internet-side host
sudo systemctl enable --now artigate-high    # on the air-gapped host
```

Enabling HTTPS on either side is done entirely through environment variables in a drop-in (`systemctl edit`), never flags — see [TLS / HTTPS](tls.md).

## The real diode transfer

In the default **folder flow**, ArtiGate itself never moves bundles across the gap; it only reads and writes files in two directories, and your job is to carry files from the low side's export directory (`--export-dir`, default `/var/spool/diode-out`) into the high side's landing directory (`--landing`, default `/var/spool/diode-in`). Two built-in transports can take that job over: the **HTTP transport** (`ARTIGATE_DIODE_*`, for diodes and diode proxies that speak HTTP) and the **[built-in UDP diode](data-diode.md)** (`ARTIGATE_PITCHER_*`/`ARTIGATE_CATCHER_*`), which drives a raw one-way fiber directly with rate-limited, Reed-Solomon-coded multicast. Whatever carries the files, everything below — bundle format, ordering, quarantine, verification — is identical.

### Carry three files per bundle

A bundle is **exactly three sibling files** sharing a bundle ID. All three must be carried across for a bundle to be importable:

```text
<bundleID>.tar.gz             # the artifact archive (payload)
<bundleID>.manifest.json      # the manifest (the exact signed bytes)
<bundleID>.manifest.json.sig  # detached base64 Ed25519 signature over the manifest bytes
```

The bundle ID is `<stream>-bundle-<seq>` zero-padded to six digits, e.g. `go-bundle-000001`, `python-bundle-000042`, `apt-bundle-000001`. Each of the twenty-three **streams** — `go`, `python`, `maven`, `apt`, `rpm`, `hf`, `containers`, `npm`, `crates`, `terraform`, `helm`, `nuget`, `apk`, `conda`, `rubygems`, `composer`, `vsx`, `galaxy`, `cran`, `snap`, `git`, `osv`, `uploads` — has its own independent sequence counter, so a gap in one stream never blocks another. Bundles are written atomically (temp file + rename), so a partially-arrived bundle is simply "incomplete" and is skipped until all three files are present. See [Architecture](architecture.md) for the bundle format and signing model.

### Strict in-order import

The high side runs an import loop every `--import-interval` (default `10s`; `0` disables the background importer, leaving `POST /admin/import` for manual runs). Each pass:

1. **Sweeps the landing directory.** For each complete bundle, its sequence is compared to the next-expected value for its stream:
   - `seq > next` (a future bundle) → moved to the **quarantine** directory (`--quarantine`, default `<root>/quarantine`).
   - `seq ≤` the last-imported sequence → moved to `<landing>/duplicates`.
   - `seq == next` → left in place, ready to import.
2. **Drains each stream in order.** For every stream it repeatedly looks for the next sequence in the landing directory *and then* the quarantine directory; if that exact next sequence is missing, that stream stops (strict in-order) while the others continue.

### Gaps are quarantined and auto-filled

A missing bundle blocks **only its own stream**, and only until the gap is filled. Future bundles that arrive early are **retained in quarantine, never discarded**. When the missing predecessor finally arrives and imports, the very next pass picks the quarantined successor back up automatically — the gap bundle and its quarantined successors drain in the same pass, with no operator action.

Every imported bundle is verified before install: the Ed25519 signature over the exact on-disk manifest bytes, a chained-sequence check (`previous_sequence` must equal the high side's current position for that stream, so bundles import strictly consecutively), and a per-file SHA-256 check of every archive entry. The high side then **regenerates** all repository metadata from the artifacts actually present — it never trusts transferred indexes. See [High side](high-side.md) and [Security & trust](security.md).

Check where each stream stands with:

```bash
curl localhost:8081/admin/status
```

which reports, per stream, `last_imported_sequence`, `next_expected_sequence`, `missing_ranges`, `quarantined_sequences`, and any `blocking_missing_sequence`.

!!! note "The transport is yours to build — or use the built-in HTTP one"
    ArtiGate makes no assumptions about how the three files cross the gap — a hardware data diode, a manual sneakernet drive, or any one-way transfer works, because bundles are self-contained and self-verifying. The only requirement is that all three files of a bundle land in the high side's landing directory. ArtiGate never sends anything back from high to low; the flow is strictly one-way.

### Optional HTTP transport

For diodes or diode proxies that speak HTTP, ArtiGate can perform the transfer itself, configured entirely by environment variables:

| Variable | Side | Meaning |
|---|---|---|
| `ARTIGATE_DIODE_URL` | low | endpoint bundles are uploaded to after every export and re-export (`PUT <url>/<file>`, archive first) |
| `ARTIGATE_DIODE_INGEST` | high | `on` accepts uploads at `PUT/POST /diode/<file>` into the landing directory (default `off`) |
| `ARTIGATE_DIODE_TOKEN` | both | required shared bearer token for HTTP transport; at least 32 bytes, no whitespace |

After a successful upload the low side clears the bundle from the export directory (it shows as *sent* on the Status page); a failed upload never loses a bundle — the collect still succeeds, the dashboard and a schedule's status report the error, and the bundle stays staged for a re-transmit. Uploads stream atomically into the landing directory, completed bundles enter one coalescing import queue, and only supported stream/sequence bundle names are accepted. Archives are capped at 64 GiB, manifests at 64 MiB, signatures at 4 KiB, and unverified direct-file storage at 128 GiB across landing, quarantine, and rejected directories. The transport carries no trust — signature, sequencing, and hash checks are unchanged; the token protects the high side's disk before those checks. Anything that can `PUT` a file works as a sender:

```bash
curl -fT go-bundle-000042.tar.gz -H "Authorization: Bearer $TOKEN" \
  https://artigate-high.local/diode/go-bundle-000042.tar.gz
```

## Offline artifact scanning

With scanning enabled, the high side snapshots verified files for each new bundle. For a split collection, the final bundle supplies the complete inventory. After the import commits, a background worker generates Syft JSON SBOMs and scans them against a local Grype vulnerability database. It scans resolved container images with their layers assembled and scans opaque OCI manifests and payload blobs as files. The container detail page links to the corresponding subjects. If the Grype database is unavailable, the worker saves the bundle's inventory and resumes matching when a valid database is installed. It publishes the bundle index and reports together.

1. On a connected host, run the same Grype version as the high side and use `grype db list` to get the current archive's **DB URL** and SHA-256 **Checksum**. Download the archive, verify its checksum, and transfer it to the high host as `grype-db.tar.zst`.
2. With the Compose stack configured, build the updated high-side image with `docker compose build high`. For an air-gapped host, build it using the same Compose project name on a connected machine, then transfer and load the tagged image. Import the archive into the persistent `high-data` volume. The archive must be readable by the container's `artigate` user.

    ```bash
    docker compose run --rm --no-deps --entrypoint grype \
      -v "$PWD/grype-db.tar.zst:/tmp/grype-db.tar.zst:ro" \
      high db import /tmp/grype-db.tar.zst
    docker compose run --rm --no-deps --entrypoint grype high db status
    ```

3. Set `ARTIGATE_SCAN_ARTIFACTS=on` in the Compose `.env` and run `docker compose up -d high`. Scanning defaults to off.

For a native deployment, install `syft` and `grype` on the high-side service's `PATH`. As the service user, run these commands, set the same `GRYPE_DB_CACHE_DIR` in the service environment, and add `--scan-artifacts` to the `artigate high` invocation.

```bash
export GRYPE_DB_CACHE_DIR=/var/lib/artigate-high/grype-db
grype db import ./grype-db.tar.zst
grype db status
```

### Refresh vulnerability results

Repeat the database import when a fresh archive arrives, using the same cache as the running high-side service. With scanning enabled, the worker checks the local database build and schema and reruns Grype against saved SBOMs that need an update. This can surface a new CVE in an artifact whose bytes have stayed the same. The previous report stays readable until a replacement is ready, including during a failed refresh. Earlier reports remain in the artifact's history. Grype's default maximum database age is five days.

The worker also inventories artifacts in newly committed bundles and retries failed scans. A database-only refresh reuses the saved SBOM byte-for-byte. If an artifact predates scanning, or its older SBOM lacks the primary package, distribution or original filename, collect the same pinned artifact with **Full bundle** (`"force": true`) to generate a new inventory. For the Uploads stream, re-upload the original file under its original filename.

### Find an artifact or CVE

Open **Security** on the high-side dashboard, or visit `/reports/`. Search by CVE identifier to find matching artifacts, or enter an artifact name, bundle ID or SHA-256 digest. Hugging Face snapshot links preserve the repository, pinned revision and file path. Open an artifact's detail view for its component count, vulnerabilities by severity, scan time, SBOM, and current and previous reports.

Read **Inventory coverage** alongside the findings. For package streams, **Verified primary package** means the expected package name, type and version from the verified bundle occur in the SBOM. Standalone OS packages also need the correct distribution and release for matching. Older reports and uploads can lack that context. For container images, coverage describes the assembled filesystem and any distribution that Syft identified. Zero matches refers to the components and distribution context available to Grype.

Compare the displayed database build date with the date of the latest archive you transferred. **Current for installed database** means that the report matches the local database. **Rescan pending** indicates that the installed database has changed. **Report uses newer database** indicates a database rollback. **Database failed validation** shows the installed build date when Grype rejects it, for example when it is too old. **Database unknown** means the worker could not identify an installed build. Use `grype db status` with the service's cache directory to diagnose it. **Scanning disabled** means the high-side worker is off. An artifact with **No SBOM recorded** still needs its first scan.

For automation, fetch `/reports/<bundle-id>/index.json` to map subjects and digests to their JSON files. Reports remain available after a mutable upload is replaced or deleted. Budget disk space for pending snapshots, scanner work files, the Grype database and report history. Completed reports have no automatic expiry.

To retain scan history and pending work across a restore, stop the high-side service and back up `<root>/scan-reports` and `<root>/scan-queue` alongside the matching high-side backup. ArtiGate's repository backup and checkpoint commands cover the mirror and its import state. The scanner can rebuild its search catalog from the saved reports. Reimport the Grype database on the restored host.

## State, volumes, and backups

Each side keeps durable state under its `--root`. Plan capacity and backups for these directories.

Use storage that supports file and directory `fsync` and atomic renames. ArtiGate syncs installed artifact directories and their ancestors before acknowledging an import, and syncs archived bundle paths before clearing transferred spool files. Directory-sync failures are returned as storage errors; repair the storage and retry instead of treating those errors as successful writes. A retry also syncs matching files left by an earlier failed attempt.

**Low side** (`--root`, default `/var/lib/artigate-low`):

| Path | Contents |
|---|---|
| `<root>/low-state.json` | Per-stream next-sequence counters (mode `0600`) |
| `<root>/exported.db` | SQLite export index — shipped paths and hashes, ecosystem metadata, and content parts still awaiting final metadata; enables safe skips and delta bundles |
| `<root>/watches.db` | SQLite scheduled-watch definitions and history |
| `<root>/bundles` | Persistent archive of every generated bundle, retained for re-export |
| `<root>/gopath/...` | Go module download cache |
| `<root>/session.key` | Login-session cookie keys (only when `ARTIGATE_LOW_AUTH` is set; mode `0600`) |
| `<export-dir>` (default `/var/spool/diode-out`) | Freshly written bundles staged for the diode transfer (cleared automatically after a successful HTTP/UDP diode upload) |

**High side** (`--root`, default `/var/lib/artigate-high`):

| Path | Contents |
|---|---|
| `<root>/import-state.json` | Per-stream last-imported sequence and timestamp |
| `<root>/cache/download` | The installed, immutable artifact tree served to clients |
| `<root>/quarantine` | Retained out-of-order future bundles awaiting their predecessor |
| `<root>/tmp/<bundleID>` | Staging area for archive extraction and hash verification |
| `<root>/scan-queue` | Pending artifact snapshots for the offline scan worker |
| `<root>/scan-reports` | Completed per-bundle SBOMs and vulnerability reports |
| `<landing>` (default `/var/spool/diode-in`) | Incoming bundles; processed files move to `<landing>/imported`, replays to `<landing>/duplicates` |

!!! tip "Account for disk growth"
    Processed bundles land in `<landing>/imported`, duplicates in `<landing>/duplicates`, future bundles in `<quarantine>`, and every generated bundle in the low side's `<root>/bundles` archive. The high side reaps `imported`/`duplicates` files after 7 days (the authoritative replay copy is the low side's archive) and `rejected` files after 7 days; quarantine is never reaped — it holds valid future bundles waiting for a gap to fill. The low-side `bundles` archive has **no automatic retention**. Use the offline [checkpoint and retention commands](recovery.md) to verify recovery paths and preserve sequence floors before pruning archived bundles.

!!! note "Backups"
    Back up each side's `<root>` to preserve state across host loss. On the low side the critical items are `low-state.json`, `exported.db`, `watches.db`, and the `bundles` archive; the Go cache is reconstructible. On the high side, `import-state.json` plus `cache/download` are the mirror itself. The Ed25519 private key (low) and public key (high) live outside `<root>` (for example `/etc/artigate/`, or the separate Compose `keys` and `high-keys` volumes) — back these up separately and keep the private key on the low side only.

    Losing `exported.db` alone causes later collects to re-download and re-send content at the next sequence. It does not reset `low-state.json`. To rebuild the high side, restore a matching `cache/download` and `import-state.json` backup, then replay each subsequent sequence from the low-side archive. Alternatively, use a fresh high-side repository and import state and replay each complete stream from sequence 1. Recover any missing archived sequence from backup before continuing. `"force": true` only bypasses content dedup; its new sequence cannot fill an earlier gap.

## Related pages

- [Configuration reference](configuration.md) — every flag, default, and environment variable.
- [TLS / HTTPS](tls.md) — enabling HTTPS (same env vars for low and high).
- [High side](high-side.md) — operating the importer and repository server.
- [Security & trust](security.md) — the trust model and hardening guidance.
