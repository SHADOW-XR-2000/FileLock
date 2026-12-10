#!/usr/bin/env python3
"""Unpack a .zip over the repository checkout (overlay update).

Usage:
    unpack.py ARCHIVE [--repo DIR] [--strip auto|yes|no] [--mirror]
                      [--keep PATH ...] [--allow-workflows] [--dry-run]

Rules:
  * Existing files are overwritten, new files are added, everything else is left alone.
    With --mirror, tracked files that are NOT in the archive are deleted.
  * A single top-level folder in the archive (e.g. "ShockLauncher/") is stripped when
    the repo has no folder of that name (--strip auto, the default).
  * Never touches .git/. Never touches .github/workflows/ unless --allow-workflows
    (the default GITHUB_TOKEN cannot push workflow changes anyway).
  * Refuses archives with absolute paths or ".." (zip-slip) and absurdly large ones.
  * Symlinks are skipped; the executable bit from the archive is preserved.
"""
import argparse
import os
import sys
import zipfile
from pathlib import Path, PurePosixPath

MAX_FILES = 20000
MAX_BYTES = 500 * 1024 * 1024
JUNK_NAMES = {".DS_Store", "Thumbs.db"}


def fail(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def collect(zf):
    """Return [(ZipInfo, PurePosixPath)] for safe, non-junk file entries."""
    infos = zf.infolist()
    if len(infos) > MAX_FILES:
        fail(f"archive has {len(infos)} entries (limit {MAX_FILES})")
    if sum(i.file_size for i in infos) > MAX_BYTES:
        fail(f"archive expands to more than {MAX_BYTES // (1024 * 1024)} MB")

    out = []
    for info in infos:
        name = info.filename.replace("\\", "/")
        if name.endswith("/"):
            continue
        p = PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or (p.parts and p.parts[0].endswith(":")):
            fail(f"unsafe path in archive: {info.filename!r}")
        if "__MACOSX" in p.parts or p.name in JUNK_NAMES:
            continue
        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
            print(f"skip (symlink): {name}")
            continue
        out.append((info, p))
    return out


def detect_strip(paths, repo, mode):
    if mode == "no" or not paths:
        return None
    tops = {p.parts[0] for p in paths}
    single_dir = len(tops) == 1 and all(len(p.parts) > 1 for p in paths)
    if not single_dir:
        return None
    top = next(iter(tops))
    if mode == "yes":
        return top
    return None if (repo / top).exists() else top


def is_protected(rel, allow_workflows):
    parts = rel.parts
    if ".git" in parts:
        return True
    if not allow_workflows and parts[:2] == (".github", "workflows"):
        return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archive")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--strip", choices=["auto", "yes", "no"], default="auto")
    ap.add_argument("--mirror", action="store_true")
    ap.add_argument("--keep", action="append", default=[])
    ap.add_argument("--allow-workflows", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    repo = Path(a.repo).resolve()
    archive = Path(a.archive)
    if not archive.is_file():
        fail(f"archive not found: {archive}")
    if not zipfile.is_zipfile(archive):
        fail(f"not a valid .zip file: {archive}")

    keep = {Path(k).resolve() for k in a.keep} | {archive.resolve()}

    added, updated, same, skipped = [], [], [], []
    written = set()

    with zipfile.ZipFile(archive) as zf:
        entries = collect(zf)
        strip = detect_strip([p for _, p in entries], repo, a.strip)
        if strip:
            print(f"stripping top-level folder: {strip}/")

        for info, p in entries:
            rel = PurePosixPath(*p.parts[1:]) if strip else p
            if not rel.parts:
                continue
            if is_protected(rel, a.allow_workflows):
                skipped.append(str(rel))
                continue
            dest = (repo / rel).resolve()
            if repo not in dest.parents:
                fail(f"path escapes repository: {rel}")
            if dest in keep:
                skipped.append(str(rel))
                continue
            if dest.is_dir():
                fail(f"archive has a file where the repo has a folder: {rel}")

            data = zf.read(info)
            written.add(dest)
            if dest.is_file():
                if dest.read_bytes() == data:
                    same.append(str(rel))
                    continue
                updated.append(str(rel))
            else:
                added.append(str(rel))

            if not a.dry_run:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                if ((info.external_attr >> 16) & 0o111) and not os.name == "nt":
                    dest.chmod(dest.stat().st_mode | 0o111)

    removed = []
    if a.mirror:
        for root, dirs, files in os.walk(repo):
            rootp = Path(root)
            dirs[:] = [d for d in dirs if d != ".git" and not (rootp / d == repo / ".github")]
            for f in files:
                fp = (rootp / f).resolve()
                if fp in written or fp in keep:
                    continue
                removed.append(str(fp.relative_to(repo)))
                if not a.dry_run:
                    fp.unlink()
        if not a.dry_run:
            for root, dirs, files in os.walk(repo, topdown=False):
                rootp = Path(root)
                if ".git" in rootp.parts or rootp == repo or (repo / ".github") in (rootp, *rootp.parents):
                    continue
                if not any(rootp.iterdir()):
                    rootp.rmdir()

    def show(title, items):
        if not items:
            return
        print(f"{title} ({len(items)}):")
        for it in sorted(items)[:100]:
            print(f"  {it}")
        if len(items) > 100:
            print(f"  ... and {len(items) - 100} more")

    show("added", added)
    show("updated", updated)
    show("removed", removed)
    show("skipped (protected)", skipped)
    prefix = "[dry-run] " if a.dry_run else ""
    print(f"{prefix}{archive.name}: {len(added)} added, {len(updated)} updated, "
          f"{len(same)} unchanged, {len(removed)} removed, {len(skipped)} skipped")


if __name__ == "__main__":
    main()
