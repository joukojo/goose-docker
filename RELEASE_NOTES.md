# v3.30.2 release notes

Release candidate prepared from `develop` commit
`cbe789338963961ba2a78f6af0b74af389b82da2` on `release/3.30.2`.
Changes below are relative to `v3.28.0`. The intended release tag is `v3.30.2`.

## Changed

- Upgrade the Goose CLI from v3.28.0 to v3.30.2.
- Upgrade the Go builder to 1.27.5.
- Apply available Debian runtime package upgrades during each image build.

## Added

- A Trivy security gate for both linux/amd64 and linux/arm64, with runtime,
  compiler, version, and non-root checks before publishing.
- CycloneDX and SPDX SBOMs for both architectures, image digests, and checksums
  attached to tagged GitHub Releases after successful image publication.
- Retained scan reports and publication checks, plus validation tests for
  security and publishing failure paths.

## Fixed

- Accept manifest-based Docker image IDs when verifying OCI archives.
- Resolve the three fixable HIGH Debian package findings recorded during the
  initial v3.30.2 validation by upgrading runtime packages.

## Upgrade considerations

The documented PostgreSQL commands, `GOOSE_*` variables, `/migrations` mount,
and non-root execution remain the same. Review migrations using opt-in
`ENVSUB`: Goose v3.30.1 expands supported substitution expressions and preserves
literal `$1`. See the [compatibility notes](README.md#compatibility-v3280-to-v3302)
for the upstream changes reviewed for this upgrade.

## Validation and release readiness

The [recorded December 12 scans](security/issue-8-scan-results.md) passed for
both architectures with no exceptions and zero fixable HIGH/CRITICAL findings.
Unfixed HIGH findings and three UNKNOWN Go dependency findings remain recorded
for review. These results describe that database snapshot; release CI must
build and scan the candidate against a fresh database.

Before finalizing this release:

- Confirm the release branch's build, security scan, and candidate publication
  workflow passes for both architectures.
- Complete PostgreSQL `up/status/down` smoke testing.
- Review remaining findings and record remediation or acceptance decisions.

After validation, merge through the repository's production branch process and
create an annotated `v3.30.2` tag. The tag workflow publishes
`joukojo/goose:v3.30.2`, `3.30.2`, `3.30`, `3`, `latest`, and `sha-<commit>`.
It also attaches release assets, creating a draft GitHub Release if needed.
Review that draft and its assets before publishing the GitHub Release.
