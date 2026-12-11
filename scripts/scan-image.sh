#!/usr/bin/env bash

# Build and validate local candidates. Never pushes images.
set -euo pipefail

fail() {
  echo "Error: $*" >&2
  exit 2
}

export_oci=false
if [[ ${1:-} == --oci ]]; then
  export_oci=true
  shift
fi
if [[ $# -gt 1 || ${1:-} == --help ]]; then
  echo "Usage: $0 [--oci] [new-report-directory]"
  echo "Requires Docker with amd64/arm64 support, Buildx, Trivy, jq, Go, and Python 3."
  echo "--oci exports and scans OCI archives for digest-preserving publication."
  if [[ $# -gt 1 ]]; then exit 2; fi
  exit 0
fi

for tool in docker trivy jq go git python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Error: $tool is required." >&2
    exit 2
  fi
done

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPOSITORY_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPOSITORY_DIR"
docker info >/dev/null
docker buildx version >/dev/null

if [[ $# -eq 1 ]]; then
  # Refuse reuse so old evidence cannot be mistaken for this run's results.
  mkdir -- "$1"
  REPORT_DIR="$(cd -- "$1" && pwd)"
else
  REPORT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/goose-scan.XXXXXX")"
fi
readonly REPORT_DIR
readonly CACHE_DIR="$REPORT_DIR/trivy-cache"
mkdir -- "$CACHE_DIR"
container_id=""
completed=false
phase="preparing evidence"
finish() {
  local result=$?
  trap - EXIT
  if [[ -n "$container_id" ]]; then
    docker rm "$container_id" >/dev/null 2>&1 || true
  fi
  if [[ "$completed" != true ]]; then
    echo "ERROR: Validation did not complete during $phase (exit $result)." >> "$REPORT_DIR/summary.txt"
  fi
  echo "Reports retained in: $REPORT_DIR"
}
trap finish EXIT

expected_go="$(sed -nE 's/^FROM golang:([0-9]+\.[0-9]+\.[0-9]+)-.* AS build$/\1/p' Dockerfile)"
expected_goose="$(sed -nE 's|.*cmd/goose@(v[0-9]+\.[0-9]+\.[0-9]+).*|\1|p' Dockerfile)"
[[ -n "$expected_go" && -n "$expected_goose" ]] || fail "Could not read pinned versions from Dockerfile."
cp Dockerfile "$REPORT_DIR/Dockerfile"
cp "$REPOSITORY_DIR/security/vulnerability-exceptions.json" "$REPORT_DIR/exceptions.json"
git rev-parse HEAD > "$REPORT_DIR/commit.txt"
git status --porcelain > "$REPORT_DIR/worktree.txt"
git diff HEAD --binary > "$REPORT_DIR/worktree.diff"
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$REPORT_DIR/started-at.txt"
printf 'Expected Go: %s\nExpected Goose: %s\n' "$expected_go" "$expected_goose" > "$REPORT_DIR/summary.txt"

# An empty cache forces a database download. Both platform scans use this snapshot.
phase="downloading the vulnerability database"
trivy image --config /dev/null --cache-dir "$CACHE_DIR" --download-db-only --no-progress \
  > "$REPORT_DIR/database-download.log" 2>&1
cp "$CACHE_DIR/db/metadata.json" "$REPORT_DIR/database.json"
jq -e '.UpdatedAt and .DownloadedAt and .NextUpdate' "$REPORT_DIR/database.json" >/dev/null
# Do not silently use an expired snapshot, including after a long build.
check_database_age() {
  jq -e '(.NextUpdate | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) > now' \
    "$REPORT_DIR/database.json" >/dev/null
}
check_database_age
trivy --cache-dir "$CACHE_DIR" --version > "$REPORT_DIR/trivy-version.txt"
{
  printf 'Commit: %s\n' "$(cat "$REPORT_DIR/commit.txt")"
  head -n 1 "$REPORT_DIR/trivy-version.txt"
  jq -r '"Database updated: \(.UpdatedAt); downloaded: \(.DownloadedAt); next update: \(.NextUpdate)"' \
    "$REPORT_DIR/database.json"
} >> "$REPORT_DIR/summary.txt"

policy_failed=0
for arch in amd64 arm64; do
  platform="linux/$arch"
  platform_dir="$REPORT_DIR/$arch"
  mkdir -- "$platform_dir"
  tag="goose-security-review:$(date -u '+%Y%m%d%H%M%S')-$arch-$$"
  labels=()
  while IFS= read -r label; do
    if [[ -n "$label" ]]; then labels+=(--label "$label"); fi
  done <<< "${BUILD_LABELS:-}"
  echo "Building $platform (log: $platform_dir/build.log)"
  phase="building $platform"
  outputs=(--load)
  if [[ "$export_oci" == true ]]; then
    outputs=(--output type=docker --output "type=oci,dest=$platform_dir/image.oci.tar" --provenance=false)
  fi
  docker buildx build --platform "$platform" --pull --no-cache "${outputs[@]}" ${labels[@]+"${labels[@]}"} \
    --progress plain --metadata-file "$platform_dir/build-metadata.json" \
    --tag "$tag" . > "$platform_dir/build.log" 2>&1
  image_id="$(docker image inspect --format '{{.Id}}' "$tag")"
  docker image inspect "$image_id" > "$platform_dir/image.json"
  jq -e --arg arch "$arch" '.[0] | .Os == "linux" and .Architecture == $arch' \
    "$platform_dir/image.json" >/dev/null
  printf '%s\n' "$image_id" > "$platform_dir/image-id.txt"

  scan_source=(--image-src docker "$image_id")
  if [[ "$export_oci" == true ]]; then
    python3 "$SCRIPT_DIR/oci-image.py" "$platform_dir/image.oci.tar" "$platform" "$image_id" \
      --layout-directory "$platform_dir/oci-layout" \
      > "$platform_dir/oci-image.json"
    scan_source=(--input "$platform_dir/oci-layout")
  fi

  echo "Scanning $platform ($image_id)"
  phase="scanning $platform"
  check_database_age
  trivy image --config /dev/null --cache-dir "$CACHE_DIR" --skip-db-update \
    --platform "$platform" --scanners vuln --list-all-pkgs --no-progress \
    --ignorefile /dev/null --ignore-unfixed=false \
    --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --exit-code 0 \
    --format json --output "$platform_dir/scan.json" "${scan_source[@]}" \
    > "$platform_dir/scan.log" 2>&1
  # Verify coverage even when there are no vulnerabilities in a component.
  jq -e --arg compiler "$expected_go" '
    any(.Results[]?; .Class == "os-pkgs") and
    any(.Results[]?; .Type == "gobinary" and
      any(.Packages[]?; .Name == "stdlib" and (.Version | ltrimstr("v")) == $compiler))
  ' "$platform_dir/scan.json" >/dev/null
  trivy convert --config /dev/null --ignorefile /dev/null --exit-code 0 \
    --format table --output "$platform_dir/scan.txt" \
    "$platform_dir/scan.json" > "$platform_dir/convert.log" 2>&1
  for format in cyclonedx spdx-json; do
    trivy convert --config /dev/null --ignorefile /dev/null --exit-code 0 --format "$format" \
      --output "$platform_dir/sbom.$format.json" "$platform_dir/scan.json" \
      >> "$platform_dir/convert.log" 2>&1
    jq -e 'if .bomFormat == "CycloneDX" then (.components | length > 0)
      else (.spdxVersion | startswith("SPDX-")) and (.packages | length > 0) end' \
      "$platform_dir/sbom.$format.json" >/dev/null
  done
  python3 "$SCRIPT_DIR/vulnerability-policy.py" "$platform_dir/scan.json" \
    "$REPORT_DIR/exceptions.json" "$platform" > "$platform_dir/policy.json"
  jq '.findings' "$platform_dir/policy.json" > "$platform_dir/findings.json"
  jq '.blocking' "$platform_dir/policy.json" > "$platform_dir/blocking-findings.json"
  # Regression evidence for the two standard-library examples named in issue #7.
  jq '[.[] | select(.package == "stdlib" and
    (.id == "CVE-2026-111943" or .id == "CVE-2026-97054"))]' \
    "$platform_dir/findings.json" > "$platform_dir/issue-7-findings.json"

  phase="validating runtime and compiler for $platform"
  docker run --rm --platform "$platform" "$image_id" --version \
    > "$platform_dir/goose-version.txt" 2>&1
  actual_version="$(sed -nE 's/^goose version: (v?[0-9]+\.[0-9]+\.[0-9]+).*$/\1/p' "$platform_dir/goose-version.txt")"
  [[ "${actual_version#v}" == "${expected_goose#v}" ]] || fail "Unexpected Goose version on $platform."
  docker run --rm --platform "$platform" --entrypoint id "$image_id" -u \
    > "$platform_dir/uid.txt"
  [[ "$(cat "$platform_dir/uid.txt")" =~ ^[0-9]+$ ]] || fail "Invalid UID on $platform."
  [[ "$(cat "$platform_dir/uid.txt")" != 0 ]] || fail "Image runs as root on $platform."
  container_id="$(docker create --platform "$platform" "$image_id")"
  docker cp "$container_id:/usr/local/bin/goose" "$platform_dir/goose"
  docker rm "$container_id" >/dev/null
  container_id=""
  go version -m "$platform_dir/goose" > "$platform_dir/go-build-info.txt"
  [[ "$(head -n 1 "$platform_dir/go-build-info.txt")" == *": go$expected_go" ]] \
    || fail "Unexpected embedded compiler on $platform."

  blocking="$(jq length "$platform_dir/blocking-findings.json")"
  regression="$(jq length "$platform_dir/issue-7-findings.json")"
  printf '%s: Go %s, Goose %s, UID %s; %s blocking findings; %s issue #7 findings.\n' \
    "$platform" "$expected_go" "$expected_goose" "$(cat "$platform_dir/uid.txt")" \
    "$blocking" "$regression" | tee -a "$REPORT_DIR/summary.txt"
  printf '%s image ID: %s\n' "$platform" "$image_id" >> "$REPORT_DIR/summary.txt"
  if [[ "$export_oci" == true ]]; then
    printf '%s manifest digest: %s\n' "$platform" "$(jq -r '.digest' "$platform_dir/oci-image.json")" \
      >> "$REPORT_DIR/summary.txt"
  fi
  jq -r 'if (.exceptions | length) == 0 then "Exceptions: none"
    else .exceptions[] | "Exception \(.id): \(.status), \(.type) \(.package)@\(.installed), \(.platform), owner \(.owner), expires \(.expires), matches \(.matches); \(.rationale)" end' \
    "$platform_dir/policy.json" >> "$REPORT_DIR/summary.txt"
  if [[ "$blocking" -gt 0 || "$regression" -gt 0 ]]; then
    policy_failed=1
  fi
done

if [[ "$export_oci" == true ]]; then
  jq -s '.' "$REPORT_DIR/amd64/oci-image.json" "$REPORT_DIR/arm64/oci-image.json" \
    > "$REPORT_DIR/image-digests.json"
fi
printf '%s\n' "$policy_failed" > "$REPORT_DIR/policy-exit-code.txt"
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$REPORT_DIR/finished-at.txt"
completed=true
exit "$policy_failed"
