#!/usr/bin/env bash
# Attach the gated scan's SBOMs to an existing release or a new draft release.
set -euo pipefail
if [[ $# -ne 2 ]]; then
  echo "Usage: $0 report-directory vX.Y.Z" >&2
  exit 2
fi
readonly reports="$1" tag="$2"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
[[ "$(cat "$reports/policy-exit-code.txt")" == 0 ]] || exit 1
[[ -s "$reports/finished-at.txt" ]] || exit 1
assets="$(mktemp -d)"
# Kept until process exit so failures can be diagnosed on the runner.
for arch in amd64 arm64; do
  cp "$reports/$arch/sbom.cyclonedx.json" "$assets/goose-linux-$arch.cdx.json"
  cp "$reports/$arch/sbom.spdx-json.json" "$assets/goose-linux-$arch.spdx.json"
done
cp "$reports/image-digests.json" "$assets/image-digests.json"
python3 - "$assets" <<'PY'
import hashlib
from pathlib import Path
import sys
directory = Path(sys.argv[1])
with (directory / "SHA256SUMS").open("w") as checksums:
    for path in sorted(directory.glob("*.json")):
        checksums.write(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n")
PY
if ! gh release view "$tag" --repo "${GITHUB_REPOSITORY:?}" >/dev/null; then
  printf '%s\n' 'Per-architecture CycloneDX and SPDX SBOMs, image digests, and SHA256SUMS are attached under Assets.' \
    > "$assets/release-notes.md"
  gh release create "$tag" --repo "$GITHUB_REPOSITORY" --verify-tag --draft \
    --generate-notes --title "$tag" --notes-file "$assets/release-notes.md"
fi
gh release upload "$tag" --repo "$GITHUB_REPOSITORY" --clobber \
  "$assets"/*.json "$assets/SHA256SUMS"
