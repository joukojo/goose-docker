"""Controlled scanner fixtures; no image builds, network calls, or publishing."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

REPOSITORY = Path(__file__).resolve().parents[1]
# Substitute Docker, Trivy, and Go while retaining real Bash and jq behavior.
STUB = r'''#!/usr/bin/env python3
import json
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile

name = Path(sys.argv[0]).name
args = sys.argv[1:]
mode = os.environ['FIXTURE_MODE']
state = Path(os.environ['FIXTURE_STATE'])

def argument(key):
    return args[args.index(key) + 1]

def write_json(path, value):
    Path(path).write_text(json.dumps(value))

def config_data():
    return json.dumps({'os': 'linux', 'architecture': state.read_text()}).encode()

def image_id():
    return 'sha256:' + hashlib.sha256(config_data()).hexdigest()

def manifest_data():
    descriptor = {'digest': image_id(), 'size': len(config_data())}
    return json.dumps({'config': descriptor, 'layers': []}).encode()

if name == 'docker':
    if args[:2] == ['image', 'inspect']:
        if '--format' in args:
            if mode == 'manifest-id':
                print('sha256:' + hashlib.sha256(manifest_data()).hexdigest())
            elif mode == 'unrelated-id':
                print('sha256:' + '0' * 64)
            else:
                print(image_id())
        else:
            print(json.dumps([{'Os': 'linux', 'Architecture': state.read_text()}]))
    elif args[:2] == ['buildx', 'build']:
        state.write_text(argument('--platform').split('/')[1])
        write_json(argument('--metadata-file'), {})
        for value in args:
            if value.startswith('type=oci,dest='):
                config = config_data()
                manifest = manifest_data()
                digest = hashlib.sha256(manifest).hexdigest()
                index = json.dumps({'manifests': [
                    {'digest': 'sha256:' + digest, 'size': len(manifest)}
                ]}).encode()
                with tarfile.open(value.split('dest=')[1], 'w') as archive:
                    for filename, data in [
                        ('index.json', index), ('blobs/sha256/' + digest, manifest),
                        ('blobs/sha256/' + image_id()[7:], config),
                    ]:
                        member = tarfile.TarInfo(filename)
                        member.size = len(data)
                        archive.addfile(member, io.BytesIO(data))
    elif args[0] == 'run':
        if '--entrypoint' in args:
            print('0' if mode == 'root' else '1000')
        else:
            print('goose version: ' + os.environ['EXPECTED_GOOSE'])
    elif args[0] == 'create':
        print('fixture-container')
    elif args[0] == 'cp':
        Path(args[-1]).touch()
elif name == 'go':
    compiler = '0.0.0' if mode == 'wrong-build-info' else os.environ['EXPECTED_GO']
    print(args[-1] + ': go' + compiler)
elif name == 'trivy':
    if '--download-db-only' in args:
        if mode == 'database-failure':
            sys.exit(5)
        database = Path(argument('--cache-dir')) / 'db'
        database.mkdir()
        write_json(database / 'metadata.json', {
            'NextUpdate': ('2000-01-01T00:00:00Z' if mode == 'expired-db'
                           else '2099-01-01T00:00:00.123Z'),
            'UpdatedAt': '2026-12-10T00:00:00Z',
            'DownloadedAt': '2026-12-10T00:00:00Z',
        })
    elif '--version' in args:
        print('fixture-scanner')
    elif args[0] == 'convert':
        output = argument('--output')
        if argument('--format') == 'cyclonedx':
            write_json(output, {'bomFormat': 'CycloneDX', 'components': [{'name': 'fixture'}]})
        elif argument('--format') == 'spdx-json':
            write_json(output, {'spdxVersion': 'SPDX-2.3', 'packages': [{'name': 'fixture'}]})
        else:
            Path(output).write_text('fixture table')
    else:
        if mode == 'scan-failure':
            sys.exit(6)
        if '--input' in args:
            assert Path(argument('--input')).is_dir(), 'Trivy needs an OCI layout directory'
        vulnerabilities = []
        if mode == 'vulnerable':
            vulnerabilities = [
                {'VulnerabilityID': 'CVE-FIXTURE', 'PkgName': 'fixture',
                 'Severity': 'HIGH', 'FixedVersion': '2', 'InstalledVersion': '1'},
                {'VulnerabilityID': 'CVE-UNFIXED', 'PkgName': 'fixture',
                 'Severity': 'CRITICAL', 'InstalledVersion': '1'},
            ]
        if mode == 'regression':
            vulnerabilities = [
                {'VulnerabilityID': 'CVE-2026-97054', 'PkgName': 'stdlib',
                 'Severity': 'LOW', 'InstalledVersion': 'v1.27.0'},
            ]
        compiler = '0.0.0' if mode == 'wrong-compiler' else os.environ['EXPECTED_GO']
        write_json(argument('--output'), {'Results': [
            {'Class': 'os-pkgs', 'Type': 'debian', 'Target': 'debian',
             'Vulnerabilities': vulnerabilities},
            {'Type': 'gobinary', 'Target': 'goose',
             'Packages': [{'Name': 'stdlib', 'Version': 'v' + compiler}]},
        ]})
'''


class ScanImageTests(unittest.TestCase):
    def test_validation_and_policy(self):
        dockerfile = (REPOSITORY / "Dockerfile").read_text()
        compiler = re.search(r"FROM golang:([0-9.]+)-", dockerfile).group(1)
        goose = re.search(r"cmd/goose@(v[0-9.]+)", dockerfile).group(1)
        cases = {
            "success": 0,
            "manifest-id": 0,
            "unrelated-id": 1,
            "vulnerable": 1,
            "regression": 1,
            "database-failure": 5,
            "scan-failure": 6,
            "root": 2,
            "wrong-compiler": 1,
            "wrong-build-info": 2,
            "expired-db": 1,
        }
        with tempfile.TemporaryDirectory(prefix="goose-scan-tests-") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for tool in ("docker", "trivy", "go"):
                path = bin_dir / tool
                path.write_text(STUB)
                path.chmod(0o755)
            for mode, expected_exit in cases.items():
                with self.subTest(mode=mode):
                    environment = dict(
                        os.environ,
                        PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                        FIXTURE_MODE=mode,
                        FIXTURE_STATE=str(root / "architecture"),
                        EXPECTED_GO=compiler,
                        EXPECTED_GOOSE=goose,
                    )
                    report = root / mode
                    result = subprocess.run(
                        ["bash", str(REPOSITORY / "scripts/scan-image.sh"), "--oci", str(report)],
                        env=environment, capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(result.returncode, expected_exit, result.stdout + result.stderr)
                    summary = (report / "summary.txt").read_text()
                    if mode in ("success", "manifest-id", "vulnerable", "regression"):
                        self.assertTrue((report / "arm64/scan.json").exists())
                        self.assertTrue((report / "arm64/sbom.cyclonedx.json").exists())
                        self.assertTrue((report / "arm64/sbom.spdx-json.json").exists())
                        self.assertEqual(len(json.loads((report / "image-digests.json").read_text())), 2)
                        self.assertTrue((report / "arm64/oci-layout/index.json").exists())
                        self.assertNotIn("did not complete", summary)
                    else:
                        self.assertIn("did not complete", summary)
                        self.assertFalse((report / "finished-at.txt").exists())
                    if mode == "vulnerable":
                        findings = json.loads((report / "arm64/findings.json").read_text())
                        blocking = json.loads((report / "arm64/blocking-findings.json").read_text())
                        self.assertEqual(len(findings), 2)  # Keep unfixed findings visible.
                        self.assertEqual(len(blocking), 1)
                    if mode == "database-failure":
                        self.assertFalse((report / "amd64").exists())
                    if mode == "success":
                        repeated = subprocess.run(
                            ["bash", str(REPOSITORY / "scripts/scan-image.sh"), str(report)],
                            env=environment, capture_output=True, text=True, timeout=30,
                        )
                        self.assertNotEqual(repeated.returncode, 0)  # Never reuse stale evidence.


if __name__ == "__main__":
    unittest.main()
