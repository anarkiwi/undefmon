"""Exercise offline disk resolution using a synthetic release archive."""

import hashlib
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fixturecache import MissingFixture
from fixturecache.manifest import digest

from tools import fixtures


class DiskTests(unittest.TestCase):
    """Verify local priming and integrity checks."""

    def test_shared_archive(self):
        """The verified ZIP can supply either member without network access."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            archive = base / fixtures.ARCHIVE
            with zipfile.ZipFile(archive, "w") as bundle:
                for member in fixtures.DISKS:
                    bundle.writestr(member, member.encode())
            disks = {n: hashlib.sha256(n.encode()).hexdigest() for n in fixtures.DISKS}
            with (
                patch.dict(
                    os.environ,
                    FIXTURECACHE_DIR=str(base / "cache"),
                    FIXTURECACHE_OFFLINE="1",
                    FIXTURECACHE_SOURCES="",
                ),
                patch.object(fixtures, "ARCHIVE_SHA", digest(archive)),
                patch.object(fixtures, "DISKS", disks),
            ):
                for member in disks:
                    target = base / member
                    fixtures.ensure_disk(target, member)
                    archive.unlink(missing_ok=True)
                    self.assertEqual(target.read_bytes(), member.encode())
                    target.write_bytes(b"bad")
                    fixtures.ensure_disk(target, member)
                    self.assertEqual(target.read_bytes(), member.encode())
                fixtures.ensure_disk(target, member)
                with patch.dict(os.environ, FIXTURECACHE_DIR=str(base / "empty")):
                    with self.assertRaises(MissingFixture):
                        fixtures.ensure_disk(base / "missing", member)
