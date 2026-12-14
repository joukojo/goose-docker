# Goose Docker Image

[![Docker Pulls](https://img.shields.io/docker/pulls/joukojo/goose?style=flat-square)](https://hub.docker.com/r/joukojo/goose)
[![Docker Image Size](https://img.shields.io/docker/image-size/joukojo/goose/latest?style=flat-square)](https://hub.docker.com/r/joukojo/goose)

This repository builds a minimal Docker image for the `goose` database migration tool.
Goose upstream: [github.com/pressly/goose](https://github.com/pressly/goose)
It installs the `goose` CLI in a tiny Debian runtime image and runs it as a non-root user.

## What’s Inside

- `goose` CLI version `v3.30.2`
- Default database driver: `postgres`
- Migrations directory inside the container: `/migrations`
- Runs as user: `goose` (non-root)

## Compatibility: v3.28.0 to v3.30.2

Review of the [upstream changes](https://github.com/pressly/goose/compare/v3.28.0...v3.30.2)
found no required changes to this image's documented PostgreSQL commands,
`GOOSE_*` variables, or `/migrations` mount. Upstream's `go.mod` still requires
Go 1.26.0; this image's Go 1.27.5 builder satisfies that declared requirement.
Builds and runtime validation are still required to confirm compatibility.

- [v3.30.1](https://github.com/pressly/goose/releases/tag/v3.30.1) expands
  `-- +goose ENVSUB ON` support, including `${VAR:?message}`, `${VAR:+word}`,
  and `${#VAR}`, and preserves `$1` literally instead of rejecting it.
  Review migrations that enable substitution, especially literal dollar signs
  and expressions that now expand or raise an error. Substitution remains opt-in.
- [v3.30.0](https://github.com/pressly/goose/releases/tag/v3.30.0) fixes numeric
  ordering of SQL-only Provider sources with unpadded versions, including `Up`
  when versioning is disabled. This is a library fix, not a change to the
  documented CLI workflow. SQL parser optimizations retain the 4 MiB line limit.
- v3.30.1 fixes retry exhaustion when reusing a long-lived locker; upstream
  states that programs migrating once at startup were unaffected.
  [v3.30.2](https://github.com/pressly/goose/releases/tag/v3.30.2) replaces
  `go-retry` with an internal retry implementation.
- Dependency updates include PostgreSQL's `pgx/v5` from v5.10.0 to v5.12.0,
  `golang.org/x/net` from v0.58.0 to v0.62.0, and `golang.org/x/crypto` from
  v0.55.0 to v0.58.0. Confirm PostgreSQL behavior with an `up/status/down`
  smoke test and assess remaining vulnerabilities with fresh scans of both
  architectures; dependency upgrades alone do not establish that findings are fixed.
- [v3.29.0](https://github.com/pressly/goose/releases/tag/v3.29.0) adds optional
  YDB environment credentials. Upstream also introduced its own container image
  in v3.30.0; this repository continues to build its Debian-based image.

## Prebuilt Image

The image is publicly available on Docker Hub.

```bash
docker pull joukojo/goose:latest
```

Docker Hub page: [hub.docker.com/r/joukojo/goose](https://hub.docker.com/r/joukojo/goose)

## Build

```bash
docker build -t goose-image .
```

## Local security validation

Install Docker with Buildx, Trivy, jq, Go, and Python 3. Docker must be able to run both
`linux/amd64` and `linux/arm64` containers (Docker Desktop normally provides this;
Linux hosts may need QEMU/binfmt configured).

```bash
./scripts/scan-image.sh
# Or choose a report directory that does not yet exist:
./scripts/scan-image.sh /tmp/goose-security-review
# Match CI: export and scan OCI archives using a docker-container Buildx builder.
docker buildx create --name my-container-builder --driver docker-container
BUILDX_BUILDER=my-container-builder ./scripts/scan-image.sh --oci /tmp/goose-ci-review
```

The script builds each architecture with `--pull --no-cache`, loads it locally,
and scans its immutable image ID (or the exported archive with `--oci`).
It downloads a fresh Trivy database into a
new cache and uses that same snapshot for both scans. Nothing is published.
It also checks the platform, embedded Go compiler version, pinned Goose version,
and execution as a non-root user. Expected versions come from the Dockerfile.

The printed report directory contains the source commit and worktree changes,
Dockerfile, scanner version, database timestamps, and a summary. Each architecture
has build and scan logs, image inspection and Buildx metadata, binary build
information, full JSON and readable scan reports, CycloneDX and SPDX JSON SBOMs,
all findings, exception decisions in `policy.json`, and a separate
list of fixable HIGH/CRITICAL findings. `issue-7-findings.json` checks the two
example standard-library CVEs named in issue #7; review all remaining findings
in `findings.json` rather than treating those two checks as exhaustive.

Exit zero means both platforms passed validation with no fixable HIGH/CRITICAL
findings or matching issue #7 regressions. Any build, database, scan, or validation
error also returns nonzero. Reports already produced survive failures; check
`summary.txt` for incomplete runs. No exceptions are enabled by default. Findings without fixes and
unknown severities remain visible for manual triage.

Reports include extracted binaries and the database cache and may be large.
Locally tagged candidate images also remain available for inspection. CI uses
the same script with `--oci` to enforce the publishing gate.
The runtime build runs `apt-get dist-upgrade -y` after refreshing APT metadata
to apply available package updates from the configured Debian repositories.
It then installs the runtime dependencies and removes package caches and lists
in the same layer. Rebuild the image to receive new updates; Go dependencies
compiled into Goose require a separate dependency update and rebuild.

Run the controlled validation and failure-path tests with Python 3 and jq:

```bash
python3 -m unittest discover -s tests -v
```

## CI security gate and SBOMs

Pull requests into `develop` or `release/**` build and scan both architectures
without publishing credentials. All existing publishing paths (`develop`, release
branches, version tags, and manual runs) must pass the same gate. Trivy is pinned
to version 0.77.0 and its Linux binary's SHA-256 is checked during installation;
its vulnerability database is downloaded fresh for each run. Update the version
and checksum together when updating the scanner.

The gate blocks fixable HIGH and CRITICAL findings. Scanner/database failures,
expired database metadata, incomplete platform scans, missing SBOMs, or failed
runtime/compiler checks also block publishing. Findings with no available fix
and UNKNOWN severity remain visible: review them before each release, record
remediation work for affected components, and reassess when fixes become available.
A passing scan is evidence against the current database, not a guarantee of safety.

The scan job exports a single-platform OCI archive for each architecture,
verifies that its config or manifest digest matches the runtime-tested Docker image ID,
and scans that archive. Docker image stores can report either identity.
Trivy reads a layout directory materialized from verified archive blobs; the
original archive is retained for publishing.
After **both** platforms pass, the publish job rechecks archive integrity and
copies the manifests with `skopeo --preserve-digests`. It then creates the existing
multi-platform tags from those exact digests and verifies the registry's manifest
contents. It never rebuilds between scanning and publication. Temporary
`ci-<run-id>-<attempt>-<architecture>` Docker Hub tags are created only after the
gate passes and remain available for digest inspection.
Database freshness, exception expiry, and SBOM presence are rechecked immediately
before publication, including when a publishing job is retried.

The Actions run retains `security-reports` for 30 days, including failure logs,
full findings, exception decisions, SBOMs, and scan/database versions. Successful
publishing runs also retain `gated-oci-images` for one day for the publishing job.
Large database caches and extracted binaries are excluded from uploaded reports.
The Actions job summary shows the gate result for each architecture.
Publication-time policy decisions and registry digest checks are retained in a
separate `publication-checks` artifact for 30 days, including on failure.

### Temporary exceptions

Prefer fixing the affected dependency or runtime package. An exceptional temporary
acceptance must be reviewed as a change to `security/vulnerability-exceptions.json`.
Every entry must match one vulnerability, component type, package, installed
version, and platform, and name an owner, rationale, and expiry:

```json
[
  {
    "id": "CVE-YYYY-NNNN",
    "type": "gobinary",
    "package": "example.org/module",
    "installed": "v1.2.3",
    "platform": "linux/amd64",
    "owner": "maintainer",
    "rationale": "Temporary compatibility issue; tracked in issue #123",
    "expires": "2027-01-15"
  }
]
```

The expiry date is exclusive, evaluated in UTC. An expired exception stops
suppressing its matching finding; malformed exceptions fail validation. Use the
exact `type`, `package`, and `installed` values from `findings.json`. Exceptions
never remove findings from reports or SBOMs, and never bypass build, scan,
platform, compiler, or runtime validation. The issue #7 regression checks also
remain mandatory. Both active and expired exception decisions remain in the reports.

### Release assets

After a `vX.Y.Z` tag passes the gate and its images are published, CI uploads:

- `goose-linux-amd64.cdx.json` and `goose-linux-arm64.cdx.json` (CycloneDX).
- `goose-linux-amd64.spdx.json` and `goose-linux-arm64.spdx.json` (SPDX).
- `image-digests.json`, mapping each architecture to its published manifest and image ID.
- `SHA256SUMS`, covering the SBOMs and digest manifest.

If the GitHub Release already exists, CI attaches these assets and preserves its
notes. Otherwise, CI creates a **draft** release with generated notes and an SBOM
asset notice. Review and publish that draft when ready; the SBOMs are already
attached under Assets. Retrying the tag workflow replaces assets of the same name.
Manual Docker tag overrides do not create GitHub Releases. Only the release-asset
job receives `contents: write`; scan and publishing jobs have read-only repository access.

## Releases and Image Tags

This repository follows Git Flow. Start normal changes from `develop` on a
`feature/*` branch, and create `release/<version>` branches from `develop` when
preparing a release.

The publishing workflow creates these Docker tags:

- A push to `develop` publishes `develop` and `sha-<commit>`.
- A push to `release/1.2.3` publishes `release-1.2.3` and `sha-<commit>`.
- A Git tag such as `v1.2.3` publishes `v1.2.3`, `1.2.3`, `1.2`, `1`,
  `latest`, and `sha-<commit>`.

After a release branch has been validated and merged into the production
branch, create and push an annotated semantic-version tag:

```bash
git tag -a v1.2.3 -m "Release v1.2.3"
git push origin v1.2.3
```

Only tags matching `v<major>.<minor>.<patch>` trigger a tagged image release.

## Run

Mount your migrations folder and provide a connection string.

```bash
docker run --rm \
  -v "$(pwd)/migrations:/migrations" \
  -e GOOSE_DBSTRING="postgres://user:pass@host:5432/dbname?sslmode=disable" \
  goose-image \
  up
```

## Docker Compose Example

This example runs migrations against a `postgres` service on the same compose network.
Update the `POSTGRES_*` values and the `GOOSE_DBSTRING` as needed.

```yaml
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: secret
      POSTGRES_DB: app
    ports:
      - "5432:5432"

  migrate:
    image: goose-image
    depends_on:
      - db
    environment:
      GOOSE_DRIVER: postgres
      GOOSE_DBSTRING: postgres://app:secret@db:5432/app?sslmode=disable
    volumes:
      - ./migrations:/migrations
    command: ["up"]
```

## Configuration

The image exposes the common `goose` environment variables:

- `GOOSE_DRIVER` (default: `postgres`)
- `GOOSE_DBSTRING` (required: your connection string)
- `GOOSE_MIGRATION_DIR` (default: `/migrations`)
- `GOOSE_TABLE` (default: `public.goose_migrations`)

You can override any of these at runtime:

```bash
docker run --rm \
  -v "$(pwd)/migrations:/migrations" \
  -e GOOSE_DRIVER="postgres" \
  -e GOOSE_DBSTRING="postgres://user:pass@host:5432/dbname?sslmode=disable" \
  -e GOOSE_MIGRATION_DIR="/migrations" \
  -e GOOSE_TABLE="public.goose_migrations" \
  goose-image \
  status
```

## Common Commands

```bash
docker run --rm -v "$(pwd)/migrations:/migrations" -e GOOSE_DBSTRING="..." goose-image up
docker run --rm -v "$(pwd)/migrations:/migrations" -e GOOSE_DBSTRING="..." goose-image down
docker run --rm -v "$(pwd)/migrations:/migrations" -e GOOSE_DBSTRING="..." goose-image status
```

## Notes

- The container entrypoint is `goose`, so any CLI arguments you pass after the image name are forwarded to `goose`.
- If you run migrations against a database that’s also in Docker, ensure both containers share a network.
