"""Resolve verified defMON disk images from a shared release archive."""

import shutil
from pathlib import Path

from fixturecache import Cache, Entry
from fixturecache.manifest import digest

ARCHIVE = "defmon-20201008.zip"
ARCHIVE_SHA = "6ec5bcd5d80cdd171fe4a83ccc4b3e010eed1a51ac48eb041c3b85dfc44d0b12"
DISKS = {
    "defmon-20201008.d64": "b938847880a009c688d6d9b3f9b8fbea6ce93723772f31cf8c5b9a41b4db06e3",
    "defmon-withtunes.d64": "e23885ebcfb17e398a32d75120c6091f5c755c84bff6658df1b4e4ad6156e516",
}


def ensure_disk(path: Path, member: str) -> None:
    """Resolve a disk, accepting an existing verified disk or release ZIP."""
    expected = DISKS[member]
    if path.is_file() and digest(path) == expected:
        return
    cache = Cache()
    archive = path.parent / ARCHIVE
    if (
        archive.is_file()
        and digest(archive) == ARCHIVE_SHA
        and not cache.get(ARCHIVE_SHA)
    ):
        cache.put_file(archive, ARCHIVE_SHA)
    entry = Entry(
        expected,
        archive=f"https://defmon.vandervecken.com/lib/exe/fetch.php?media=download:{ARCHIVE}",
        archive_sha256=ARCHIVE_SHA,
        member=member,
    )
    source = cache.resolve(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, path)
