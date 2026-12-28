#!/usr/bin/env python3
"""Generate or verify a SHA-256 checksum manifest for release artifacts.

By default the script hashes every regular file directly inside ``dist``
(excluding the output manifest itself) and writes ``dist/SHA256SUMS`` in the
GNU ``sha256sum`` format so it can also be verified with ``sha256sum -c``:

    python scripts/checksums.py
    python scripts/checksums.py dist --check
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections.abc import Sequence
from pathlib import Path

DEFAULT_DIRECTORY = Path("dist")
DEFAULT_MANIFEST_NAME = "SHA256SUMS"
_CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_files(directory: Path, *, exclude: Path | None = None) -> list[Path]:
    """Return direct child files sorted by name, excluding the manifest."""

    resolved_exclude = exclude.resolve() if exclude is not None else None
    files: list[Path] = []
    for path in directory.iterdir():
        if not path.is_file():
            continue
        if path.name == DEFAULT_MANIFEST_NAME:
            continue
        if resolved_exclude is not None and path.resolve() == resolved_exclude:
            continue
        files.append(path)
    return sorted(files, key=lambda item: item.name)


def format_manifest(entries: Sequence[tuple[str, str]]) -> str:
    return "".join(f"{digest}  {name}\n" for name, digest in entries)


def generate_manifest(directory: Path, output: Path) -> list[Path]:
    if not directory.is_dir():
        raise FileNotFoundError(f"artifact directory does not exist: {directory}")
    files = artifact_files(directory, exclude=output)
    entries = [(path.name, sha256_file(path)) for path in files]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(format_manifest(entries), encoding="utf-8")
    return files


def verify_manifest(directory: Path, manifest: Path) -> int:
    if not manifest.is_file():
        raise FileNotFoundError(f"checksum manifest does not exist: {manifest}")
    verified = 0
    for line_number, raw_line in enumerate(
        manifest.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"malformed manifest line {line_number}: {raw_line!r}")
        expected, name = parts
        candidate = Path(name.lstrip("*"))
        if candidate.name != str(candidate) or not name:
            raise ValueError(f"invalid artifact name on line {line_number}: {name!r}")
        artifact = directory / candidate
        if not artifact.is_file():
            raise FileNotFoundError(f"artifact listed in manifest is missing: {artifact}")
        actual = sha256_file(artifact)
        if actual != expected:
            raise ValueError(f"checksum mismatch for {candidate.name}: {actual} != {expected}")
        verified += 1
    return verified


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "directory",
        nargs="?",
        type=Path,
        default=DEFAULT_DIRECTORY,
        help="directory containing release artifacts (default: dist)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="manifest path (default: <directory>/SHA256SUMS)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify files listed in the manifest instead of writing it",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    directory: Path = args.directory
    manifest: Path = args.output if args.output is not None else directory / DEFAULT_MANIFEST_NAME
    try:
        if args.check:
            verified = verify_manifest(directory, manifest)
            print(f"checksums verified: {verified} files in {manifest}")
            return 0
        files = generate_manifest(directory, manifest)
        print(f"manifest written: {manifest} ({len(files)} files)")
        return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
