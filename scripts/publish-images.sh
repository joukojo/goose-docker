#!/usr/bin/env bash
# Upload the exact gated OCI manifests, then create the public multi-platform tags.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 report-directory image-name metadata.json" >&2
  exit 2
fi
readonly reports="$1" image="$2" metadata="$3"
readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ "$image" =~ ^[a-z0-9./_-]+$ ]] || exit 2
[[ "$(cat "$reports/policy-exit-code.txt")" == 0 ]] || exit 1
[[ -s "$reports/finished-at.txt" ]] || exit 1
jq -e '(.NextUpdate | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) > now' \
  "$reports/database.json" >/dev/null
jq -e --arg image "$image" '.tags | type == "array" and length > 0 and
  all(.[]; startswith($image + ":") and
    (ltrimstr($image + ":") | test("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")))' \
  "$metadata" >/dev/null

# Validate BOTH platforms and their gate decisions before the first registry write.
sources=()
for arch in amd64 arm64; do
  directory="$reports/$arch"
  jq -e --arg platform "linux/$arch" '.platform == $platform and (.blocking | length == 0)' \
    "$directory/policy.json" >/dev/null
  # Re-evaluate expiry at publication time, including on job retries.
  python3 "$script_dir/vulnerability-policy.py" "$directory/scan.json" \
    "$reports/exceptions.json" "linux/$arch" > "$directory/publication-policy.json"
  jq -e '.blocking | length == 0' "$directory/publication-policy.json" >/dev/null
  jq -e '.bomFormat == "CycloneDX" and (.components | length > 0)' \
    "$directory/sbom.cyclonedx.json" >/dev/null
  jq -e '(.spdxVersion | startswith("SPDX-")) and (.packages | length > 0)' \
    "$directory/sbom.spdx-json.json" >/dev/null
  jq -e 'length == 0' "$directory/issue-7-findings.json" >/dev/null
  python3 "$script_dir/oci-image.py" "$directory/image.oci.tar" "linux/$arch" \
    "$(cat "$directory/image-id.txt")" > "$directory/verified-oci-image.json"
  cmp "$directory/oci-image.json" "$directory/verified-oci-image.json"
  digest="$(jq -r '.digest' "$directory/oci-image.json")"
  sources+=("$image@$digest")
done
jq -e --slurpfile amd64 "$reports/amd64/oci-image.json" \
  --slurpfile arm64 "$reports/arm64/oci-image.json" \
  'sort_by(.platform) == ([$amd64[0], $arm64[0]] | sort_by(.platform))' \
  "$reports/image-digests.json" >/dev/null

for arch in amd64 arm64; do
  directory="$reports/$arch"
  digest="$(jq -r '.digest' "$directory/oci-image.json")"
  # These temporary tags are written only after both platforms pass the gate.
  candidate="$image:ci-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}-$arch"
  skopeo --override-os linux --override-arch "$arch" copy \
    --preserve-digests --dest-authfile "$HOME/.docker/config.json" \
    --digestfile "$directory/published-digest.txt" \
    "oci-archive:$directory/image.oci.tar" "docker://$candidate"
  [[ "$(cat "$directory/published-digest.txt")" == "$digest" ]] || exit 1
done

tags=()
while IFS= read -r tag; do
  tags+=(--tag "$tag")
done < <(jq -r '.tags[]' "$metadata")
docker buildx imagetools create "${tags[@]}" "${sources[@]}"

# Confirm the final manifest refers to precisely the scanned platform digests.
while IFS= read -r tag; do
  docker buildx imagetools inspect --raw "$tag" > "$reports/published-index.json"
  jq -e --slurpfile expected "$reports/image-digests.json" '
    [.manifests[] | {platform: (.platform.os + "/" + .platform.architecture), digest}]
      | sort_by(.platform) == ($expected[0] | map({platform, digest}) | sort_by(.platform))
  ' "$reports/published-index.json" >/dev/null
done < <(jq -r '.tags[]' "$metadata")
