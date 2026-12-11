#!/usr/bin/env python3
"""Validate a single-platform OCI archive without extracting it to disk."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile


def inspect_archive(path, platform, image_id, layout_directory=None):
    layout = Path(layout_directory) if layout_directory else None
    if layout:
        layout.mkdir()
    with tarfile.open(path) as archive:
        names = archive.getnames()
        if len(set(names)) != len(names):
            raise ValueError("Duplicate archive paths are not allowed.")

        def read(name):
            member = archive.getmember(name)
            if not member.isfile():
                raise ValueError(f"Not a regular archive member: {name}")
            return archive.extractfile(member).read()

        def blob(descriptor):
            digest = descriptor["digest"]
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError(f"Unsupported digest: {digest}")
            data = read("blobs/sha256/" + digest.split(":")[1])
            if len(data) != descriptor["size"] or hashlib.sha256(data).hexdigest() != digest[7:]:
                raise ValueError(f"Blob integrity check failed: {digest}")
            if layout:
                # Only digest-derived paths are written; never extract arbitrary tar paths.
                destination = layout / "blobs" / "sha256" / digest[7:]
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
            return data

        index = json.loads(read("index.json"))
        if len(index["manifests"]) != 1:
            raise ValueError("Expected exactly one platform manifest (no attestations).")
        descriptor = index["manifests"][0]
        manifest = json.loads(blob(descriptor))
        config = json.loads(blob(manifest["config"]))
        if config["os"] + "/" + config["architecture"] != platform:
            raise ValueError("OCI archive platform does not match the scan platform.")
        # Docker stores can identify images by config digest or manifest digest.
        # Both descriptors have been checked against the archive's actual bytes.
        config_digest = manifest["config"]["digest"]
        if image_id not in (config_digest, descriptor["digest"]):
            raise ValueError(
                "OCI archive differs from the runtime-tested image: "
                f"Docker ID {image_id}, config {config_digest}, manifest {descriptor['digest']}."
            )
        for layer in manifest["layers"]:
            blob(layer)
        if layout:
            (layout / "index.json").write_text(json.dumps(index))
            (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        return {"platform": platform, "digest": descriptor["digest"], "image_id": image_id}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("platform")
    parser.add_argument("image_id")
    parser.add_argument("--layout-directory")
    args = parser.parse_args()
    print(json.dumps(inspect_archive(args.archive, args.platform, args.image_id,
                                     args.layout_directory), indent=2))
