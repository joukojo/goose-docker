"""Exercise the security policy and publishing boundaries without external writes."""

from datetime import date
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from test_scan_image import REPOSITORY, STUB


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, REPOSITORY / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


POLICY = load_script("vulnerability-policy")
OCI = load_script("oci-image")
PUBLISH_STUB = r'''
events = Path(os.environ['FIXTURE_EVENTS'])
with events.open('a') as log:
    log.write(json.dumps([name] + args) + '\n')
reports = Path(os.environ['FIXTURE_REPORTS'])
if name == 'skopeo':
    if mode == 'copy-failure':
        sys.exit(7)
    source = next(value for value in args if value.startswith('oci-archive:'))
    metadata = Path(source[len('oci-archive:'):]).parent / 'oci-image.json'
    digest = json.loads(metadata.read_text())['digest']
    if mode == 'digest-mismatch':
        digest = 'sha256:wrong'
    Path(argument('--digestfile')).write_text(digest)
    sys.exit(0)
if name == 'docker' and args[:2] == ['buildx', 'imagetools']:
    if args[2] == 'inspect':
        expected = json.loads((reports / 'image-digests.json').read_text())
        print(json.dumps({'manifests': [
            {'platform': {'os': 'linux', 'architecture': item['platform'].split('/')[1]},
             'digest': item['digest']} for item in expected
        ]}))
    sys.exit(0)
if name == 'gh':
    if args[:2] == ['release', 'view']:
        sys.exit(0 if mode == 'existing-release' else 1)
    if args[:2] == ['release', 'upload']:
        files = [Path(value) for value in args if Path(value).is_file()]
        names = {path.name for path in files}
        assert names == {'goose-linux-amd64.cdx.json', 'goose-linux-amd64.spdx.json',
                         'goose-linux-arm64.cdx.json', 'goose-linux-arm64.spdx.json',
                         'image-digests.json', 'SHA256SUMS'}, names
        import hashlib
        directory = files[0].parent
        for line in (directory / 'SHA256SUMS').read_text().splitlines():
            digest, filename = line.split('  ')
            assert hashlib.sha256((directory / filename).read_bytes()).hexdigest() == digest
    sys.exit(0)
'''


class PolicyTests(unittest.TestCase):
    def test_exact_exception_scope_and_expiry(self):
        report = {"Results": [{"Target": "goose", "Type": "gobinary", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-fixture", "PkgName": "fixture", "InstalledVersion": "1",
            "FixedVersion": "2", "Severity": "HIGH",
        }]}]}
        exception = {"id": "CVE-fixture", "package": "fixture", "installed": "1",
                     "type": "gobinary", "platform": "linux/amd64", "owner": "maintainer",
                     "rationale": "Temporary compatibility issue", "expires": "2026-12-12"}
        for field in (None, "id", "package", "installed", "type", "platform"):
            with self.subTest(field=field):
                scoped = dict(exception)
                if field:
                    scoped[field] = "linux/arm64" if field == "platform" else "different"
                result = POLICY.evaluate(report, [scoped], "linux/amd64", date(2026, 12, 11))
                self.assertEqual(len(result["blocking"]), 0 if field is None else 1)
                self.assertEqual(len(result["findings"]), 1)
        expired = POLICY.evaluate(report, [exception], "linux/amd64", date(2026, 12, 12))
        self.assertEqual(len(expired["blocking"]), 1)
        self.assertEqual(expired["exceptions"][0]["status"], "expired")
        del exception["owner"]
        with self.assertRaises(ValueError):
            POLICY.evaluate(report, [exception], "linux/amd64", date(2026, 12, 11))


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="goose-pipeline-tests-")
        cls.root = Path(cls.temporary.name)
        cls.bin_dir = cls.root / "bin"
        cls.bin_dir.mkdir()
        # Insert publishing commands after the shared fixture's argument helpers.
        combined = STUB.replace("if name == 'docker':", PUBLISH_STUB + "\nif name == 'docker':", 1)
        for tool in ("docker", "trivy", "go", "skopeo", "gh"):
            path = cls.bin_dir / tool
            path.write_text(combined)
            path.chmod(0o755)
        dockerfile = (REPOSITORY / "Dockerfile").read_text()
        cls.environment = dict(
            os.environ, PATH=str(cls.bin_dir) + os.pathsep + os.environ["PATH"],
            FIXTURE_MODE="success", FIXTURE_STATE=str(cls.root / "architecture"),
            FIXTURE_EVENTS=str(cls.root / "events"), FIXTURE_REPORTS=str(cls.root / "clean"),
            EXPECTED_GO=re.search(r"FROM golang:([0-9.]+)-", dockerfile).group(1),
            EXPECTED_GOOSE=re.search(r"cmd/goose@(v[0-9.]+)", dockerfile).group(1),
            GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1", GITHUB_REPOSITORY="fixture/repo",
        )
        result = subprocess.run(
            ["bash", str(REPOSITORY / "scripts/scan-image.sh"), "--oci", str(cls.root / "clean")],
            env=cls.environment, capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.reports = self.root / self.id().split(".")[-1]
        shutil.copytree(self.root / "clean", self.reports)
        self.events = self.reports / "events"
        self.environment = dict(self.environment, FIXTURE_EVENTS=str(self.events),
                                FIXTURE_REPORTS=str(self.reports))
        self.metadata = self.reports / "tags.json"
        self.metadata.write_text(json.dumps({"tags": ["fixture/goose:develop", "fixture/goose:sha-test"]}))

    def run_script(self, name, *args, mode="success"):
        result = subprocess.run(
            ["bash", str(REPOSITORY / "scripts" / name), str(self.reports), *args],
            env=dict(self.environment, FIXTURE_MODE=mode), capture_output=True, text=True, timeout=30,
        )
        events = [json.loads(line) for line in self.events.read_text().splitlines()] if self.events.exists() else []
        return result, events

    def test_publish_success_uses_scanned_digests(self):
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        copies = [event for event in events if event[0] == "skopeo"]
        self.assertEqual(len(copies), 2)
        self.assertTrue(all("--preserve-digests" in event for event in copies))
        create = next(event for event in events if event[:4] == ["docker", "buildx", "imagetools", "create"])
        for image in json.loads((self.reports / "image-digests.json").read_text()):
            self.assertIn("fixture/goose@" + image["digest"], create)
        self.assertFalse(any("build" in event for event in events))

    def test_missing_platform_never_writes_to_registry(self):
        (self.reports / "arm64/policy.json").unlink()
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, [])

    def test_publish_accepts_manifest_based_docker_ids(self):
        identities = []
        for arch in ("amd64", "arm64"):
            directory = self.reports / arch
            path = directory / "oci-image.json"
            identity = json.loads(path.read_text())
            identity["image_id"] = identity["digest"]
            path.write_text(json.dumps(identity, indent=2) + "\n")
            (directory / "image-id.txt").write_text(identity["image_id"] + "\n")
            identities.append(identity)
        (self.reports / "image-digests.json").write_text(json.dumps(identities))
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len([event for event in events if event[0] == "skopeo"]), 2)

    def test_failed_gate_never_writes_to_registry(self):
        (self.reports / "policy-exit-code.txt").write_text("1\n")
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, [])

    def test_expired_database_never_writes_to_registry(self):
        database = self.reports / "database.json"
        record = json.loads(database.read_text())
        record["NextUpdate"] = "2000-01-01T00:00:00Z"
        database.write_text(json.dumps(record))
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, [])

    def test_expired_exception_is_rechecked_before_publication(self):
        scan = self.reports / "amd64/scan.json"
        record = json.loads(scan.read_text())
        record["Results"][0]["Vulnerabilities"] = [{
            "VulnerabilityID": "CVE-fixture", "PkgName": "fixture", "InstalledVersion": "1",
            "FixedVersion": "2", "Severity": "HIGH",
        }]
        scan.write_text(json.dumps(record))
        (self.reports / "exceptions.json").write_text(json.dumps([{
            "id": "CVE-fixture", "package": "fixture", "installed": "1", "type": "debian",
            "platform": "linux/amd64", "owner": "maintainer", "rationale": "Previously accepted",
            "expires": "2000-01-01",
        }]))
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, [])

    def test_missing_sbom_never_writes_to_registry(self):
        (self.reports / "arm64/sbom.cyclonedx.json").unlink()
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, [])

    def test_copy_failure_and_digest_mismatch_never_publish_final_tags(self):
        for mode in ("copy-failure", "digest-mismatch"):
            with self.subTest(mode=mode):
                result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata), mode=mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(event[:4] == ["docker", "buildx", "imagetools", "create"] for event in events))

    def test_corrupted_archive_is_rejected(self):
        archive = self.reports / "arm64/image.oci.tar"
        with archive.open("r+b") as stream:
            stream.seek(1024)
            stream.write(b"corrupt")
        result, events = self.run_script("publish-images.sh", "fixture/goose", str(self.metadata))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, [])

    def test_release_attachments_for_new_and_existing_release(self):
        for mode in ("success", "existing-release"):
            with self.subTest(mode=mode):
                if self.events.exists():
                    self.events.unlink()
                result, events = self.run_script("attach-release-sboms.sh", "v1.2.3", mode=mode)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                create = [event for event in events if event[:3] == ["gh", "release", "create"]]
                self.assertEqual(len(create), 1 if mode == "success" else 0)
                if create:
                    self.assertIn("--draft", create[0])
                    self.assertIn("--verify-tag", create[0])
                self.assertTrue(any(event[:3] == ["gh", "release", "upload"] for event in events))


if __name__ == "__main__":
    unittest.main()
