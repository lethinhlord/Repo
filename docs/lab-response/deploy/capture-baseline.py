"""Capture complete fresh native Archives lines; operator reviews benignness separately."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path


def capture(archive, output, seconds):
    if type(seconds) is not int or not 30 <= seconds <= 900:
        raise ValueError("capture duration must be an integer from 30 through 900 seconds")
    archive, output = Path(archive), Path(output)
    partial = output.with_name(output.name + ".partial")
    if output.exists() or partial.exists() or output.is_symlink() or partial.is_symlink():
        raise FileExistsError("capture output already exists; preserve it")
    count, started = 0, time.monotonic()
    with archive.open("rb") as source, partial.open("xb") as target:
        os.chmod(partial, 0o600)
        identity = os.fstat(source.fileno())
        source.seek(0, os.SEEK_END)
        offset = source.tell()
        skip_partial = False
        if offset:
            source.seek(offset - 1)
            skip_partial = source.read(1) != b"\n"
        while time.monotonic() - started < seconds:
            current = archive.stat()
            if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino) or (
                current.st_size < offset
            ):
                raise ValueError(
                    "Archives rotated or truncated; preserve partial capture and review"
                )
            source.seek(offset)
            raw = source.readline(2_000_001)
            if len(raw) > 2_000_000:
                raise ValueError("Archives record exceeds two megabytes")
            if not raw.endswith(b"\n"):
                time.sleep(0.1)
                continue
            offset = source.tell()
            if skip_partial:
                skip_partial = False
                continue
            if not raw.strip():
                continue
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("Native Archives must contain JSON objects")
            target.write(raw)
            count += 1
        target.flush()
        os.fsync(target.fileno())
    if not count:
        raise ValueError("No complete fresh records; partial file preserved")
    os.link(partial, output)
    partial.unlink()
    return {
        "status": "CAPTURED_REQUIRES_BENIGN_REVIEW",
        "records": count,
        "seconds": seconds,
        "path": str(output),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive",
        type=Path,
        default=Path(
            "/var/ossec/logs/archives/archives.json",
        ),
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=180)
    args = parser.parse_args()
    print(json.dumps(capture(args.archive, args.output, args.seconds)))


if __name__ == "__main__":
    main()
