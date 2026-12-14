# Goose v3.30.2 scan results

Latest result: after adding the runtime `dist-upgrade`, both architectures pass
the configured security gate with zero blocking findings. See the follow-up
validation below. The initial scan is retained for comparison.

## Initial scan

Validation completed on 2026-12-12 at 07:34:41 UTC using
`./scripts/scan-image.sh /tmp/goose-issue8-scan-20261212-retry`.
Source: commit `38ad3de831bcc5e94f5083428620acdbc6499f60` plus the uncommitted
Dockerfile version bump to v3.30.2 and README changes captured in `worktree.diff`.
Both architectures were built with `--pull --no-cache`. Nothing was published.

Trivy 0.77.0 used one freshly downloaded database snapshot for both images:
updated 2026-12-12 01:13:03 UTC, downloaded 07:30:01 UTC, next update
2026-12-13 01:13:03 UTC. No vulnerability exceptions were applied.

| Check | linux/amd64 | linux/arm64 |
| --- | --- | --- |
| Build and platform verification | Passed | Passed |
| Goose version | v3.30.2 | v3.30.2 |
| Embedded Go compiler | 1.27.5 | 1.27.5 |
| Default runtime UID | 1000 | 1000 |
| CycloneDX and SPDX SBOM generation | Passed | Passed |
| Fixable HIGH/CRITICAL package findings | 3 HIGH | 3 HIGH |
| Issue #7 regression CVEs | 0 | 0 |
| Security gate | Failed | Failed |

Image IDs:

- amd64: `sha256:47a05dc0ca10b544ad13493ce36e4f35e38d4fc422138f55cf175750d0e9d55d`
- arm64: `sha256:338bd5ce0c816ef8df30f0b7a779ab107b61701510886ac98755353da3b51f14`

## Blocking findings

The following package findings occur on both architectures. Fixed versions are
those reported by Trivy; this run did not verify their repository availability.

| Vulnerability | Package | Installed | Fixed | Severity |
| --- | --- | --- | --- | --- |
| CVE-2026-136270 | libc-bin | 2.41-12+deb13u5 | 2.41-12+deb13u6 | HIGH |
| CVE-2026-136270 | libc6 | 2.41-12+deb13u5 | 2.41-12+deb13u6 | HIGH |
| CVE-2026-124851 | libzstd1 | 1.5.7+dfsg-1 | 1.5.7+dfsg-1+deb13u1 | HIGH |

The Dockerfile used for this initial scan refreshed APT metadata and installed
selected packages without upgrading all packages inherited from the runtime base
image. A subsequent change adds `apt-get dist-upgrade -y` and package-cache
cleanup; its validation is recorded below.

## Other findings

Each architecture has 205 Debian package findings in total: 49 HIGH, 66 MEDIUM,
73 LOW, and 17 UNKNOWN. Of those, the three listed above block the gate; the
other 46 HIGH findings have no fix reported by the scanner.
There are no CRITICAL findings.

Each image also has these three UNKNOWN-severity Go dependency findings:

| Vulnerability | Package | Installed | Fixed |
| --- | --- | --- | --- |
| GO-2026-5932 | golang.org/x/crypto | v0.58.0 | 0.58.1-0.20261009181718-2f1f834330b2 |
| CVE-2026-97044 | golang.org/x/net | v0.62.0 | 0.64.0 |
| CVE-2026-97047 | golang.org/x/net | v0.62.0 | 0.64.0 |

UNKNOWN findings remain subject to manual triage even though they do not block
the configured severity gate. The Goose upgrade did not resolve every dependency
finding. Findings indicate scanner matches, not confirmed exploitability.

## Evidence and limits

Full local evidence is retained in `/tmp/goose-issue8-scan-20261212-retry`:
build logs, image inspection, compiler/version/UID checks, raw scan JSON, readable
reports, policy decisions, and CycloneDX/SPDX SBOMs for each architecture.
This temporary directory is not committed and may be removed by system cleanup.

The script completed both platforms and exited 1 because of the blocking findings.
The initial attempt in `/tmp/goose-issue8-scan-20261212` stopped before building
because the sandbox denied a Buildx state write; it is not the completed result.
PostgreSQL `up/status/down` smoke tests were not part of this scan run and remain
outstanding for issue #8.

## Follow-up validation with runtime dist-upgrade

Completed 2026-12-12 at 13:51:08 UTC with
`./scripts/scan-image.sh /tmp/goose-issue8-dist-upgrade-20261212`.
The Dockerfile now runs `apt-get dist-upgrade -y` after updating APT metadata,
then installs runtime dependencies, runs `apt-get clean`, and removes package
lists in the same layer. The source commit is unchanged; the captured worktree
diff includes the runtime upgrade. Documentation was updated during/after the run.

Both architectures were rebuilt with `--pull --no-cache` and scanned with Trivy
0.77.0 against a fresh shared database snapshot, updated 2026-12-12 07:06:32 UTC
and downloaded 13:46:27 UTC (next update: 2026-12-13 07:06:32 UTC).
The script exited zero with no exceptions.

| Check | linux/amd64 | linux/arm64 |
| --- | --- | --- |
| Build and platform verification | Passed | Passed |
| Goose version | v3.30.2 | v3.30.2 |
| Embedded Go compiler | 1.27.5 | 1.27.5 |
| Default runtime UID | 1000 | 1000 |
| CycloneDX and SPDX SBOM generation | Passed | Passed |
| Fixable HIGH/CRITICAL package findings | 0 | 0 |
| Issue #7 regression CVEs | 0 | 0 |
| Security gate | Passed | Passed |

Image IDs:

- amd64: `sha256:b7f44e74c1e4617b44efa8b32648bdd5256860068eedb2cb59db60f9f981b4e4`
- arm64: `sha256:9d280eb38dece95c2a0f42f7ce6aa0f3c5813f8af46c946d430854fa710776d6`

Neither scan reports CVE-2026-136270 or CVE-2026-124851, which accounted for
the three initial blockers. Each architecture still has 186 Debian package
findings: 46 HIGH, 59 MEDIUM, 67 LOW, and 14 UNKNOWN. All remaining HIGH
findings have no fix reported by the scanner. No CRITICAL findings are reported.
The same three UNKNOWN Go dependency findings listed above remain; APT updates
do not change dependencies embedded in the Goose executable.

Full scan evidence and SBOMs are retained locally in
`/tmp/goose-issue8-dist-upgrade-20261212` and may be removed by system cleanup.
Nothing was published. PostgreSQL smoke tests remain outstanding.
