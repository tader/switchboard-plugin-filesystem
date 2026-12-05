"""NTFS worker checks. Run under the account that will host the plugin."""
import os
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

if sys.platform != "win32":
    raise SystemExit("Run this qualification on Windows")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import windows_helper as helper

PUBLICATION = "--publication" in sys.argv
if PUBLICATION:
    sys.argv.remove("--publication")


class WindowsWorker(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.workspace = Path(folder.name)
        self.root = self.workspace / "root"
        self.root.mkdir()
        (self.root / "seed % café.md").write_bytes(b"abcdef")
        self.outside = self.workspace / "outside.txt"
        self.outside.write_bytes(b"outside fixture")
        os.link(self.outside, self.root / "alias.txt")
        with helper.ExitStack() as stack:
            _, _, chain = helper.root_at(stack, str(self.root))
        self.worker = helper.Worker()
        self.addCleanup(self.worker.close)
        self.worker.initialize([dict(rootId="root", name="Root", path=str(self.root),
                                     identity=chain[-1], mode="read-only")])

    def invoke(self, name, path, **args):
        return self.worker.invoke(name, dict(path=path, **args), "root", "caller", "fixture")

    def denied(self, name, path, code):
        with self.assertRaises(helper.Failure) as rejected:
            self.invoke(name, path)
        self.assertEqual(rejected.exception.payload["code"], code)

    def test_literal_names_ranges_and_exclusions(self):
        fixture = ["seed % café.md"]
        items = self.invoke("entries.list", [])["items"]
        self.assertEqual([item["name"] for item in items], fixture)
        self.assertEqual(self.invoke("entries.get", fixture)["size"], "6")
        self.assertEqual(self.invoke("content.get", fixture, offset="2", length=3)["data"], "Y2Rl")
        self.assertEqual(self.invoke("content.get", fixture, offset="6", length=3)["byteCount"], 0)
        self.denied("entries.get", ["alias.txt"], "invalid_path")
        for spelling in ("..", "seed % café.md:stream", "seed % café.md.", "NUL.txt"):
            self.denied("entries.get", [spelling], "invalid_path")
        self.denied("files.replace", fixture, "read_only")
        self.assertEqual(self.outside.read_bytes(), b"outside fixture")

    def writable(self):
        enrolled = helper.enroll(str(self.root), "root", "read-write")
        self.worker.close()
        self.worker = helper.Worker()
        self.addCleanup(self.worker.close)
        self.worker.initialize([enrolled])

    def test_namespace_and_in_place_writes(self):
        self.writable()
        self.invoke("directories.create", ["new"])
        self.worker.invoke("entries.rename", {"source": ["seed % café.md"], "destination": ["new", "moved.md"]},
                           "root", "caller", "fixture")
        self.denied("directories.delete", ["new"], "directory_not_empty")
        self.invoke("files.writeAt", ["new", "moved.md"], offset="1", data="WA==")
        self.invoke("files.append", ["new", "moved.md"], data="IQ==")
        self.assertEqual((self.root / "new" / "moved.md").read_bytes(), b"aXcdef!")
        self.invoke("files.delete", ["new", "moved.md"])
        self.invoke("directories.delete", ["new"])
        self.assertFalse((self.root / "new").exists())

    @unittest.skipUnless(PUBLICATION, "Enable the disposable publication checks with --publication")
    def test_upload_and_direct_publication(self):
        self.writable()
        leaf = ["new.bin"]
        self.invoke("files.create", leaf, data="YQ==")
        self.assertEqual((self.root / leaf[0]).read_bytes(), b"a")
        self.invoke("files.replace", leaf, data="Yg==")
        self.assertEqual((self.root / leaf[0]).read_bytes(), b"b")
        upload = {"transferId": "fixture"}
        digest = hashlib.sha256(b"c").hexdigest()
        self.invoke("uploads.begin", leaf, **upload, disposition="replace", size="1", sha256=digest)
        result = self.invoke("uploads.chunk", [], **upload, offset="0", sha256=digest, data="Yw==")
        self.assertEqual(self.invoke("uploads.get", [], **upload)["nextOffset"], result["nextOffset"])
        self.assertEqual((self.root / leaf[0]).read_bytes(), b"b")
        self.invoke("uploads.prepare", [], **upload)
        self.invoke("uploads.commit", [], **upload)
        self.assertEqual((self.root / leaf[0]).read_bytes(), b"c")

    def test_symbolic_redirects(self):
        redirected = self.root / "redirect"
        try:
            redirected.symlink_to(self.outside)
        except OSError as error:
            if error.winerror == 1314:
                self.skipTest("Enable unprivileged symlink creation to qualify this case")
            raise
        self.denied("content.get", ["redirect"], "invalid_path")

    def test_replaced_enrollment_remains_disabled(self):
        moved = self.root.with_name("moved")
        self.root.rename(moved)
        self.root.mkdir()
        self.denied("entries.get", [], "source_unavailable")
        self.root.rmdir()
        moved.rename(self.root)
        self.denied("entries.get", [], "source_unavailable")


if __name__ == "__main__":
    unittest.main()
