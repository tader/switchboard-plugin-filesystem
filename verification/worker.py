"""Private-worker lifecycle checks using disposable folders."""
import hashlib
import json
from pathlib import Path
import subprocess
import os
import struct
import sys
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "helper.py"
sys.path.insert(0, str(HELPER.parent))
import helper


class WorkerLifecycle(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.binding = helper.enroll(str(self.root), "root", "read-write")

    def test_new_file_inherits_default_acl_and_replacement_preserves_it(self):
        acl = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", tag, permission, subject)
            for tag, permission, subject in [(1, 7, 0xffffffff), (2, 4, 65534),
                                             (4, 5, 0xffffffff), (16, 5, 0xffffffff),
                                             (32, 0, 0xffffffff)]
        )
        os.setxattr(self.root, "system.posix_acl_default", acl)
        worker = helper.Worker()
        self.addCleanup(worker.close)
        worker.initialize([self.binding])
        args = dict(path=["new.txt"], data="YQ==")
        worker.invoke("files.create", args, "root", "caller", "first")
        file = self.root / "new.txt"
        before = os.getxattr(file, "system.posix_acl_access")
        self.assertEqual(file.stat().st_mode & 0o777, 0o640)
        worker.invoke("files.replace", {**args, "data": "Yg=="}, "root", "caller", "first")
        self.assertEqual(file.read_bytes(), b"b")
        self.assertEqual(os.getxattr(file, "system.posix_acl_access"), before)

    def test_nested_enrollment_is_rejected(self):
        child = self.root / "child"
        child.mkdir()
        enrolled = helper.enroll(str(child), "child", "read-only")
        worker = helper.Worker()
        self.addCleanup(worker.close)
        with self.assertRaises(helper.Rejection) as rejection:
            worker.initialize([self.binding, enrolled])
        self.assertEqual(rejection.exception.payload["code"], "conflict")

    def test_idle_expiry_preserves_authoritative_status(self):
        worker = helper.Worker()
        self.addCleanup(worker.close)
        worker.initialize([self.binding])
        upload = dict(transferId="first")
        worker.invoke("uploads.begin", {**upload, "path": ["note"], "size": "0",
                     "sha256": hashlib.sha256(b"").hexdigest(), "disposition": "create"},
                      "root", "caller", "first")
        stage = next(iter(worker.stages.values()))
        stage.expires = helper.time.monotonic() - 1
        worker.clean()
        self.assertFalse((self.root / helper.STAGING / stage.name).exists())
        with self.assertRaises(helper.Rejection) as rejection:
            worker.invoke("uploads.get", upload, "root", "caller", "first")
        self.assertEqual(rejection.exception.payload["code"], "transfer_expired")

    def test_abrupt_restart_cleans_only_verified_stage_files(self):
        command = [sys.executable, "-I", str(HELPER), "serve"]

        def request(worker, **item):
            worker.stdin.write(json.dumps(item) + "\n")
            worker.stdin.flush()
            return json.loads(worker.stdout.readline())

        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
            self.assertIn("value", request(worker, name="initialize", roots=[self.binding]))
            result = request(worker, name="uploads.begin", root="root", scope="caller", generation="first",
                             args=dict(transferId="first", path=["note"], disposition="create", size="0",
                                       sha256=hashlib.sha256(b"").hexdigest()))
            self.assertIn("value", result)
            worker.kill()
            worker.wait()
        folder = self.root / helper.STAGING
        self.assertEqual(len(list(folder.glob("stage-*"))), 1)
        sentinel = self.root / "sentinel"
        sentinel.write_text("unchanged", encoding="utf-8")
        symlink = folder / ("stage-" + "0" * 48)
        symlink.symlink_to(sentinel)
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
            self.assertIn("value", request(worker, name="initialize", roots=[self.binding]))
            self.assertEqual(list(folder.glob("stage-*")), [symlink])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "unchanged")
            worker.stdin.close()


if __name__ == "__main__":
    unittest.main()
