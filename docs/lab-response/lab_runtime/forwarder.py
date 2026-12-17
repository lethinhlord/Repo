"""Durable fresh-only Wazuh Archives tail; run on the manager, not on training JSONL."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import ssl
import stat
import tempfile
import time
import urllib.request
import uuid
from contextlib import suppress
from datetime import datetime
from pathlib import Path

from .wire import MAX_BODY, MAX_RECORDS, canonical, sign_envelope

# Bound synchronous feature derivation work per archive batch.
# Keep the wire protocol's existing maximum unchanged.
FORWARDER_BATCH_LIMIT = min(8, MAX_RECORDS)
# Fingerprint of the first bytes of each stream's file. It proves that a rotated or
# compressed file found later is the same byte stream (inode numbers can be reused).
HEAD_BYTES = 4096
# A rotated file must stay at EOF and unchanged this long before the stream switches,
# so a writer that still appends to the renamed inode is fully drained first.
ROTATION_SETTLE_SECONDS = 2.0
# Wazuh rotates archives.json into <dir>/<YYYY>/<Mon>/ossec-archive-<DD>[-NNN].json[.gz].
ROTATION_SEARCH_DEPTH = 3
ROTATION_GZIP_CANDIDATES = 16
DISCONTINUITY = "ARCHIVES_ROTATED_OR_TRUNCATED"


class Discontinuity(Exception):
    """The checkpointed byte stream can no longer be read; never skip it silently."""

    def __init__(self, detail):
        super().__init__(detail.get("cause", DISCONTINUITY))
        self.detail = detail


def _identity(status):
    return status.st_dev, status.st_ino


def _head(handle, length=HEAD_BYTES):
    handle.seek(0)
    return handle.read(length)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _append_jsonl(path, document):
    with open(path, "ab") as output:
        output.write(canonical(document) + b"\n")
        output.flush()
        os.fsync(output.fileno())



def atomic_json(path, document):
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".incoming-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(canonical(document))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Forwarder:
    def __init__(self, config):
        required = {"service_url", "token", "ca_file", "archives_path", "state_dir"}
        if (
            not isinstance(config, dict)
            or not required <= set(config)
            or (set(config) - required - {"poll_seconds"})
        ):
            raise ValueError("invalid forwarder config")
        if not config["service_url"].startswith("https://") or len(config["token"]) < 32:
            raise ValueError("forwarder requires HTTPS and a private ingest credential")
        self.config = config
        self.root = Path(config["state_dir"])
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.source = Path(config["archives_path"])
        self.state = self.root / "checkpoint.json"
        self.spool = self.root / "pending.json"
        self.review = self.root / "review.json"
        # Append-only record of every stream switch and every operator recovery.
        self.ledger = self.root / "rotations.jsonl"
        self.history = self.root / "history"
        self.rotated_dir = self.root / "rotated"
        self._handle = None
        self._handle_identity = None
        self._settle = None
        if not self.state.exists():
            with self.source.open("rb") as stream:
                stream.seek(0, os.SEEK_END)
                offset = stream.tell()
                skip_partial = False
                if offset:
                    stream.seek(offset - 1)
                    skip_partial = stream.read(1) != b"\n"
                checkpoint = self._fresh_checkpoint(stream, offset, skip_partial)
            atomic_json(self.state, checkpoint)

    # ----- stream identity -------------------------------------------------------------

    def _fresh_checkpoint(self, handle, offset, skip_partial):
        head = _head(handle)
        return {
            "stream_id": str(uuid.uuid4()),
            "device": _identity(os.fstat(handle.fileno()))[0],
            "inode": _identity(os.fstat(handle.fileno()))[1],
            "offset": offset,
            "initial_offset": offset,
            "skip_partial": skip_partial,
            "started_at": time.time(),
            "path": str(self.source.resolve()),
            "head_bytes": len(head),
            "head_sha256": _digest(head),
        }

    @staticmethod
    def _head_matches(handle, checkpoint):
        """True/False when the checkpoint carries a fingerprint, None for legacy state."""
        if "head_sha256" not in checkpoint:
            return None
        head = _head(handle, checkpoint["head_bytes"])
        return len(head) == checkpoint["head_bytes"] and _digest(head) == checkpoint["head_sha256"]

    def _close(self):
        if self._handle is not None:
            with suppress(OSError):
                self._handle.close()
        self._handle = self._handle_identity = None
        self._settle = None

    def _discontinuity(self, checkpoint, cause, **extra):
        current = None
        with suppress(OSError):
            status = os.stat(self.source)
            current = {"device": status.st_dev, "inode": status.st_ino, "size": status.st_size}
        return Discontinuity({
            "cause": cause,
            "stream_id": checkpoint["stream_id"],
            "device": checkpoint["device"],
            "inode": checkpoint["inode"],
            "offset": checkpoint["offset"],
            "current_source": current,
            "searched": str(self.source.parent),
            "recovery": "forwarder --inventory, then --resume-rotated FILE or --accept-gap",
            **extra,
        })

    def _walk_rotated(self):
        base = self.source.parent
        stack = [(base, 0)]
        while stack:
            directory, depth = stack.pop()
            with suppress(OSError):
                for entry in os.scandir(directory):
                    if entry.is_symlink():
                        continue
                    if entry.is_dir() and depth < ROTATION_SEARCH_DEPTH:
                        stack.append((Path(entry.path), depth + 1))
                    elif entry.is_file() and Path(entry.path) != self.source:
                        yield Path(entry.path)

    def locate_rotated(self, checkpoint, *, materialize=True):
        """Find the checkpointed stream after rotation: same inode, or a verified .gz.

        Returns (open handle or None, description) or (None, None) when nothing matches.
        With materialize=False nothing is opened or written (read-only inventory).
        """
        want = (checkpoint["device"], checkpoint["inode"])
        compressed = []
        for path in self._walk_rotated():
            try:
                status = path.stat()
            except OSError:
                continue
            if _identity(status) == want:
                handle = path.open("rb")
                if _identity(os.fstat(handle.fileno())) != want or (
                    self._head_matches(handle, checkpoint) is False
                ):
                    handle.close()
                    continue
                described = {"path": str(path), "kind": "renamed", "size": status.st_size}
                if not materialize:
                    handle.close()
                    handle = None
                return handle, described
            if path.name.endswith(".gz"):
                compressed.append((status.st_mtime, path))
        if checkpoint.get("head_bytes", 0) < 64:
            # Legacy state or a too-short fingerprint: only an operator may vouch for a .gz.
            return None, None
        for _, path in sorted(compressed, reverse=True)[:ROTATION_GZIP_CANDIDATES]:
            try:
                with gzip.open(path, "rb") as stream:
                    if self._head_matches(stream, checkpoint) is not True:
                        continue
            except (OSError, EOFError):
                continue
            described = {"path": str(path), "kind": "gzip", "verified": "head_sha256"}
            if not materialize:
                return None, described
            copy = self._materialize(path, checkpoint)
            if copy is None:
                continue
            return copy.open("rb"), {**described, "copy": str(copy)}
        return None, None

    def _materialize(self, compressed, checkpoint):
        """Decompress only the head and the unread tail into a sparse private copy."""
        self.rotated_dir.mkdir(mode=0o700, exist_ok=True)
        target = self.rotated_dir / f"{checkpoint['stream_id']}.json"
        descriptor, temporary = tempfile.mkstemp(prefix=".rotated-", dir=self.rotated_dir)
        try:
            with gzip.open(compressed, "rb") as source, os.fdopen(descriptor, "wb") as output:
                head = source.read(max(checkpoint.get("head_bytes", 0), 1))
                output.write(head)
                position, last = len(head), head[-1:]
                while position < checkpoint["offset"]:
                    chunk = source.read(min(1 << 20, checkpoint["offset"] - position))
                    if not chunk:
                        return None  # shorter than the cursor: not our stream
                    position += len(chunk)
                    last = chunk[-1:]
                # Keep the byte before the cursor so its line boundary stays checkable.
                output.seek(position - len(last))
                output.write(last)
                shutil.copyfileobj(source, output, 1 << 20)
                output.truncate()
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, target)
        except (OSError, EOFError):
            return None
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        state = json.loads(self.state.read_text())
        if state["stream_id"] == checkpoint["stream_id"]:
            state["rotated_source"] = {
                "path": str(target), "origin": str(compressed), "verified": "head_sha256",
            }
            atomic_json(self.state, state)
        return target

    def resolve(self, checkpoint):
        """Return (handle, kind) for the checkpointed stream; kind is live or rotated.

        Raises Discontinuity only when the bytes after the cursor are provably gone or
        cannot be found; raises FileNotFoundError while a rotation is still in flight.
        """
        want = (checkpoint["device"], checkpoint["inode"])
        try:
            path_status = os.stat(self.source)
        except FileNotFoundError:
            path_status = None
        on_path = path_status is not None and _identity(path_status) == want
        if self._handle is not None and self._handle_identity != (want, checkpoint["stream_id"]):
            self._close()
        if self._handle is None:
            handle, described = None, None
            rotated = checkpoint.get("rotated_source")
            if rotated:
                try:
                    handle = open(rotated["path"], "rb")  # noqa: SIM115 - held across calls
                except FileNotFoundError:
                    raise self._discontinuity(checkpoint, "ROTATED_SOURCE_MISSING") from None
                described = rotated
            elif on_path:
                handle = self.source.open("rb")
                if _identity(os.fstat(handle.fileno())) != want:
                    handle.close()
                    raise FileNotFoundError("archives path changed while opening")
            else:
                handle, described = self.locate_rotated(checkpoint)
                if handle is None:
                    if path_status is None:
                        raise FileNotFoundError("archives path missing during rotation")
                    raise self._discontinuity(checkpoint, "ROTATED_FILE_NOT_FOUND")
            if described:
                print(json.dumps({
                    "status": "ARCHIVES_ROTATION_DETECTED",
                    "stream_id": checkpoint["stream_id"],
                    "offset": checkpoint["offset"],
                    "previous_source": described,
                }), flush=True)
            self._handle = handle
            self._handle_identity = (want, checkpoint["stream_id"])
        size = os.fstat(self._handle.fileno()).st_size
        if size < checkpoint["offset"]:
            self._close()
            raise self._discontinuity(checkpoint, "TRUNCATED_BELOW_CURSOR", size=size)
        if self._head_matches(self._handle, checkpoint) is False:
            self._close()
            raise self._discontinuity(checkpoint, "STREAM_HEAD_CHANGED")
        held_on_path = on_path and not checkpoint.get("rotated_source")
        return self._handle, ("live" if held_on_path else "rotated")

    # ----- reading ---------------------------------------------------------------------

    def prepare(self):
        if self.review.exists():
            raise ValueError("Archives review required; preserve the stopped stream and state")
        if self.spool.exists():
            return True
        checkpoint = json.loads(self.state.read_text())
        if checkpoint["path"] != str(self.source.resolve()):
            raise ValueError("archive path changed; preserve state and review")
        try:
            source, kind = self.resolve(checkpoint)
        except Discontinuity as gap:
            self.require_review(DISCONTINUITY, gap.detail)
            raise ValueError(
                "Archives rotated/truncated and the unread bytes were not found; "
                "preserve state and review before a new stream"
            ) from None
        # resolve() may have recorded a verified rotated copy in the checkpoint.
        checkpoint = json.loads(self.state.read_text())
        source.seek(checkpoint["offset"])
        next_state = dict(checkpoint)
        records, size = [], 0
        while len(records) < FORWARDER_BATCH_LIMIT:
            offset = source.tell()
            line = source.readline(MAX_BODY + 1)
            if len(line) > MAX_BODY:
                self.require_review("ARCHIVES_REVIEW_REQUIRED")
                raise ValueError("Archives record exceeds two megabytes; preserve input")
            if not line.endswith(b"\n"):
                break
            next_state["offset"] = source.tell()
            if next_state["skip_partial"]:
                next_state["skip_partial"] = False
                continue
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except (ValueError, UnicodeDecodeError) as exc:
                self.require_review("INVALID_ARCHIVES_JSONL")
                raise ValueError(f"invalid complete Archives JSONL at byte {offset}") from exc
            if not isinstance(raw, dict):
                self.require_review("INVALID_ARCHIVES_JSONL")
                raise ValueError(f"non-object Archives JSONL at byte {offset}")
            record = {"offset": offset, "raw": raw}
            addition = len(canonical(record)) + 1
            if addition + 128 > MAX_BODY:
                self.require_review("ARCHIVES_REVIEW_REQUIRED")
                raise ValueError("single Archives record exceeds signed batch bound")
            if size + addition + 128 > MAX_BODY:
                next_state["offset"] = offset
                break
            records.append(record)
            size += addition
        if kind == "live" and next_state.get("head_bytes", HEAD_BYTES) < HEAD_BYTES:
            head = _head(source)
            if len(head) > next_state["head_bytes"]:
                next_state.update(head_bytes=len(head), head_sha256=_digest(head))
        if records:
            self._settle = None
            # Pending bytes and their cursor publish atomically before any network request.
            # Cursor commit follows acknowledgement; retry uses identical occurrence IDs.
            atomic_json(
                self.spool,
                {
                    "stream_id": checkpoint["stream_id"],
                    "records": records,
                    "_checkpoint": next_state,
                },
            )
            return True
        if next_state != checkpoint:
            atomic_json(self.state, next_state)
        if kind == "rotated":
            self._continue_after_rotation(next_state, source)
        return False

    def _continue_after_rotation(self, checkpoint, previous):
        """Old stream fully drained: start a new stream at byte 0 of the current file."""
        size = os.fstat(previous.fileno()).st_size
        now = time.monotonic()
        if self._settle is None or self._settle[1] != size:
            self._settle = (now, size)
            return
        if now - self._settle[0] < ROTATION_SETTLE_SECONDS:
            return
        try:
            current = self.source.open("rb")
        except FileNotFoundError:
            return  # Wazuh has not created the new archives.json yet.
        with current:
            if _identity(os.fstat(current.fileno())) == (checkpoint["device"], checkpoint["inode"]):
                return
            fresh = self._fresh_checkpoint(current, 0, False)
        unread = size - checkpoint["offset"]
        self._switch_stream(checkpoint, fresh, {
            "event": "ROTATION_CONTINUED",
            "previous_source": checkpoint.get("rotated_source") or {"kind": "held_or_renamed"},
            "previous_final_offset": checkpoint["offset"],
            "previous_size": size,
            # Only an unterminated last line can remain; it is reported, never guessed.
            "unread_tail_bytes": unread,
        })
        if unread:
            print(json.dumps({
                "status": "ARCHIVES_ROTATION_GAP",
                "stream_id": checkpoint["stream_id"],
                "unterminated_tail_bytes": unread,
            }), flush=True)

    def _switch_stream(self, previous, fresh, entry):
        observed = time.time()
        self.history.mkdir(mode=0o700, exist_ok=True)
        atomic_json(self.history / f"{previous['stream_id']}.json", previous)
        _append_jsonl(self.ledger, {
            **entry,
            "observed_at": observed,
            "previous_stream_id": previous["stream_id"],
            "previous_device": previous["device"],
            "previous_inode": previous["inode"],
            "new_stream_id": fresh["stream_id"],
            "new_device": fresh["device"],
            "new_inode": fresh["inode"],
            "new_initial_offset": fresh["offset"],
        })
        atomic_json(self.state, fresh)
        copy = (previous.get("rotated_source") or {}).get("path")
        self._close()
        if copy and Path(copy).parent == self.rotated_dir:
            with suppress(OSError):
                os.unlink(copy)
        print(json.dumps({
            "status": "ARCHIVES_STREAM_SWITCHED",
            "event": entry["event"],
            "previous_stream_id": previous["stream_id"],
            "new_stream_id": fresh["stream_id"],
            "new_initial_offset": fresh["offset"],
        }), flush=True)

    def deliver(self, *, sender=None):
        pending = json.loads(self.spool.read_text())
        batch = {"stream_id": pending["stream_id"], "records": pending["records"]}
        envelope = sign_envelope(batch, self.config["token"])
        response = (sender or self.send)(envelope)
        keys = ("accepted", "duplicates", "quarantined", "ignored")
        if (
            not isinstance(response, dict)
            or response.get("error")
            or any(type(response.get(k)) is not int or response[k] < 0 for k in keys)
            or sum(response[k] for k in keys) != len(batch["records"])
        ):
            raise ValueError("ingest did not acknowledge the durable batch")
        # Keep checkpoint publication separate from unlink: crash in between resends same IDs.
        atomic_json(self.state, pending["_checkpoint"])
        self.spool.unlink()
        return response

    def require_review(self, reason, detail=None):
        """Make a source discontinuity durable; never auto-tail a replacement at EOF."""
        if not self.review.exists():
            document = {"reason": reason, "observed_at": time.time()}
            if detail:
                document["detail"] = detail
            atomic_json(self.review, document)

    def heartbeat(self, *, healthy=True, reason=None, sender=None, eof_only=False):
        checkpoint = json.loads(self.state.read_text())
        observed_at = time.time()
        eof = False
        if self.review.exists():
            healthy = False
            reason = json.loads(self.review.read_text())["reason"]
        if healthy:
            try:
                source, kind = self.resolve(checkpoint)
            except Discontinuity as gap:
                healthy, reason = False, DISCONTINUITY
                self.require_review(reason, gap.detail)
            except FileNotFoundError:
                pass  # Rotation in flight: healthy but not at EOF.
            else:
                # A rotated stream still draining is healthy but never at EOF.
                eof = (
                    kind == "live"
                    and os.fstat(source.fileno()).st_size == checkpoint["offset"]
                    and not checkpoint["skip_partial"]
                    and not self.spool.exists()
                )
        # Optional catch-up sampling must not suppress unhealthy reports.
        if eof_only and healthy and not eof:
            return None
        body = {
            "stream_id": checkpoint["stream_id"],
            "started_at": checkpoint["started_at"],
            "observed_at": observed_at,
            "offset": checkpoint["offset"],
            "eof": eof,
            "healthy": healthy,
        }
        if reason:
            body["reason"] = reason
        response = (sender or self.send_transport)(sign_envelope(body, self.config["token"]))
        if not isinstance(response, dict) or response.get("accepted") is not True:
            raise ValueError("service did not acknowledge source transport proof")
        print(json.dumps({"status": "TRANSPORT_ACKNOWLEDGED", **body}), flush=True)
        return response

    def send(self, envelope):
        return self._send("/v1/ingest", envelope)

    def send_transport(self, envelope):
        return self._send("/v1/transport", envelope)

    def _send(self, route, envelope):
        context = ssl.create_default_context(cafile=self.config["ca_file"])
        request = urllib.request.Request(
            self.config["service_url"].rstrip("/") + route,
            data=canonical(envelope),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.config["token"],
            },
        )
        with urllib.request.urlopen(request, context=context, timeout=20) as response:
            raw = response.read(1_000_001)
            if len(raw) > 1_000_000:
                raise ValueError("ingest response too large")
            return json.loads(raw)


# ----- operator inventory and controlled recovery -------------------------------------


def _timestamp(raw):
    value = raw.get("timestamp") if isinstance(raw, dict) else None
    if not isinstance(value, str):
        return None
    for pattern in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        with suppress(ValueError):
            return datetime.strptime(value, pattern).timestamp()
    with suppress(ValueError):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    return None


def count_range(path, start=0, end=None, *, until=None):
    """Read-only count of complete Archives records in [start, end) of a plain or .gz file.

    ``until`` (epoch seconds) additionally limits the count to records whose Wazuh
    timestamp is earlier, e.g. the started_at of a stream that began at EOF.
    """
    path = Path(path)
    opener = gzip.open if path.name.endswith(".gz") else open
    result = {
        "file": str(path), "start": start, "end": end, "records": 0, "bytes": 0,
        "invalid_lines": 0, "first_timestamp": None, "last_timestamp": None,
        "start_is_line_boundary": True, "unterminated_tail_bytes": 0,
    }
    with opener(path, "rb") as stream:
        if start:
            remaining = start - 1
            while remaining > 0:
                chunk = stream.read(min(1 << 20, remaining))
                if not chunk:
                    raise ValueError("start offset is beyond the end of the file")
                remaining -= len(chunk)
            result["start_is_line_boundary"] = stream.read(1) == b"\n"
        position = start
        while end is None or position < end:
            line = stream.readline(MAX_BODY + 1)
            if not line:
                break
            if not line.endswith(b"\n"):
                result["unterminated_tail_bytes"] = len(line)
                break
            position += len(line)
            if end is not None and position > end:
                break
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                result["invalid_lines"] += 1
                continue
            moment = _timestamp(raw)
            if until is not None and moment is not None and moment >= until:
                break
            result["records"] += 1
            result["bytes"] = position - start
            if moment is not None:
                if result["first_timestamp"] is None:
                    result["first_timestamp"] = raw["timestamp"]
                result["last_timestamp"] = raw["timestamp"]
        result["end_reached"] = position
    return result


def inventory(instance):
    """Read-only report of the stream, any review, the rotated source and past switches."""
    checkpoint = json.loads(instance.state.read_text())
    report = {"status": "FORWARDER_INVENTORY", "checkpoint": checkpoint}
    try:
        status = os.stat(instance.source)
        same = _identity(status) == (checkpoint["device"], checkpoint["inode"])
        report["source"] = {
            "path": str(instance.source), "device": status.st_dev, "inode": status.st_ino,
            "size": status.st_size, "same_stream": same,
        }
        if same:
            report["unforwarded_bytes"] = max(status.st_size - checkpoint["offset"], 0)
    except FileNotFoundError:
        report["source"] = {"path": str(instance.source), "exists": False}
    if instance.review.exists():
        report["review"] = json.loads(instance.review.read_text())
    if instance.spool.exists():
        report["pending_records"] = len(json.loads(instance.spool.read_text())["records"])
    if not report["source"].get("same_stream"):
        _, located = instance.locate_rotated(checkpoint, materialize=False)
        if checkpoint.get("rotated_source"):
            located = checkpoint["rotated_source"]
        report["previous_source"] = located
        if located and located.get("size") is not None:
            report["previous_unread_bytes"] = located["size"] - checkpoint["offset"]
    if instance.ledger.exists():
        lines = instance.ledger.read_text().splitlines()
        report["stream_switches"] = [json.loads(line) for line in lines[-20:] if line.strip()]
    if instance.history.exists():
        report["archived_checkpoints"] = sorted(p.name for p in instance.history.iterdir())
    return report


def _review_for_recovery(instance):
    if not instance.review.exists():
        raise SystemExit("No review is pending; recovery is only for a stopped stream.")
    review = json.loads(instance.review.read_text())
    if review.get("reason") != DISCONTINUITY:
        raise SystemExit(
            f"Review reason {review.get('reason')} is not a rotation/truncation; "
            "inspect the Archives input instead of switching streams."
        )
    return review


def _close_review(instance, review, entry):
    instance.history.mkdir(mode=0o700, exist_ok=True)
    atomic_json(instance.history / f"review-{int(time.time())}.json", review)
    _append_jsonl(instance.ledger, {**entry, "observed_at": time.time(), "review": review})
    instance.review.unlink()


def resume_rotated(instance, path, note):
    """Operator points at the rotated file that holds the unread bytes; verify, then drain."""
    review = _review_for_recovery(instance)
    checkpoint = json.loads(instance.state.read_text())
    path = Path(path).resolve()
    if path.name.endswith(".gz"):
        with gzip.open(path, "rb") as stream:
            matched = instance._head_matches(stream, checkpoint)
        copy = instance._materialize(path, checkpoint)
        if copy is None:
            raise SystemExit("Compressed file is shorter than the cursor; not this stream.")
        target, origin = copy, str(path)
    else:
        with path.open("rb") as stream:
            same_inode = _identity(os.fstat(stream.fileno())) == (
                checkpoint["device"], checkpoint["inode"])
            matched = True if same_inode else instance._head_matches(stream, checkpoint)
        target, origin = path, str(path)
    if matched is False:
        raise SystemExit("File does not start with this stream's bytes (head_sha256 differs).")
    with open(target, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size < checkpoint["offset"]:
            raise SystemExit("File is shorter than the cursor; not this stream.")
        if checkpoint["offset"]:
            stream.seek(checkpoint["offset"] - 1)
            if stream.read(1) != b"\n":
                raise SystemExit("Cursor is not on a line boundary in this file.")
    verified = "head_sha256" if matched else "line_boundary_only_legacy_state"
    state = json.loads(instance.state.read_text())
    state["rotated_source"] = {"path": str(target), "origin": origin, "verified": verified}
    atomic_json(instance.state, state)
    _close_review(instance, review, {
        "event": "OPERATOR_RESUMED_ROTATED", "note": note, "stream_id": checkpoint["stream_id"],
        "origin": origin, "verified": verified,
        "unread_bytes": size - checkpoint["offset"],
    })
    return {"status": "RECOVERY_RESUME_ROTATED", "stream_id": checkpoint["stream_id"],
            "origin": origin, "verified": verified, "unread_bytes": size - checkpoint["offset"]}


def accept_gap(instance, note):
    """Operator accepts that the old stream's unread bytes are gone; never skip new bytes.

    The new stream starts at byte 0 of the current archives.json, not at its EOF, so
    everything written since the rotation is still forwarded.
    """
    review = _review_for_recovery(instance)
    checkpoint = json.loads(instance.state.read_text())
    _, located = instance.locate_rotated(checkpoint, materialize=False)
    with instance.source.open("rb") as current:
        fresh = instance._fresh_checkpoint(current, 0, False)
    instance._switch_stream(checkpoint, fresh, {
        "event": "OPERATOR_ACCEPTED_GAP", "note": note,
        "previous_final_offset": checkpoint["offset"],
        "previous_source": located,
        "unread_previous_bytes": (
            located["size"] - checkpoint["offset"]
            if located and located.get("size") is not None else None
        ),
    })
    _close_review(instance, review, {
        "event": "OPERATOR_REVIEW_CLOSED", "note": note,
        "previous_stream_id": checkpoint["stream_id"], "new_stream_id": fresh["stream_id"],
    })
    return {"status": "RECOVERY_ACCEPTED_GAP", "previous_stream_id": checkpoint["stream_id"],
            "new_stream_id": fresh["stream_id"], "new_initial_offset": 0,
            "previous_source_found": bool(located)}


def _run_lock(root):
    """One process per state_dir: the service loop or one operator command, never both."""
    if os.name != "posix":
        return None
    import fcntl

    handle = open(Path(root) / "run.lock", "a")  # noqa: SIM115 - held for process life
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise SystemExit(
            "Another forwarder process holds this state_dir; stop the service first."
        ) from None
    return handle


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--inventory", action="store_true",
                        help="read-only: stream, review, rotated source and past switches")
    action.add_argument("--count-range", nargs=3, metavar=("FILE", "START", "END"),
                        help="read-only: count records in [START, END) of FILE; END may be eof")
    action.add_argument("--resume-rotated", metavar="FILE",
                        help="recovery: drain the unread bytes from this verified rotated file")
    action.add_argument("--accept-gap", action="store_true",
                        help="recovery: old bytes are gone; new stream from byte 0 of current file")
    parser.add_argument("--until", type=float,
                        help="with --count-range: only records stamped before this epoch")
    parser.add_argument("--note", help="operator, time and reason, required for recovery")
    args = parser.parse_args(argv)
    if args.count_range:
        file, start, end = args.count_range
        end = None if end == "eof" else int(end)
        print(json.dumps(count_range(file, int(start), end, until=args.until)), flush=True)
        return
    if os.name == "posix" and stat.S_IMODE(args.config.stat().st_mode) & 0o077:
        raise ValueError("forwarder config must be private (chmod 600)")
    config = json.loads(args.config.read_text())
    if args.inventory:
        if not (Path(config["state_dir"]) / "checkpoint.json").exists():
            raise SystemExit("No checkpoint in state_dir; nothing to inventory.")
        instance = Forwarder(config)
        print(json.dumps(inventory(instance), indent=2), flush=True)
        return
    instance = Forwarder(config)  # validates config and creates state_dir
    run_lock = (  # noqa: F841 - held until the process exits
        _run_lock(config["state_dir"]) if "state_dir" in config else None
    )
    if args.resume_rotated or args.accept_gap:
        if not args.note or not args.note.strip():
            raise SystemExit("--note is required: who recovered, when, and why")
        result = (resume_rotated(instance, args.resume_rotated, args.note) if args.resume_rotated
                  else accept_gap(instance, args.note))
        print(json.dumps(result), flush=True)
        return
    poll = float(config.get("poll_seconds", 1))
    if not 0.25 <= poll <= 30:
        raise ValueError("poll_seconds must be in [0.25,30]")
    review_path = getattr(instance, "review", None)
    if review_path is not None and review_path.exists():
        print(json.dumps({
            "status": "FORWARDER_REVIEW_REQUIRED",
            "review": json.loads(review_path.read_text()),
            "next_step": "run --inventory, then --resume-rotated FILE or --accept-gap --note",
        }), flush=True)
    print(json.dumps({"status": "FORWARDER_STARTED", "scope": "FRESH_ARCHIVES_ONLY"}), flush=True)
    heartbeat_at = None
    while True:
        progressed = False
        try:
            # Service an overdue heartbeat before another batch.
            if (
                heartbeat_at is not None
                and time.monotonic() - heartbeat_at >= 5
            ):
                instance.heartbeat()
                heartbeat_at = time.monotonic()

            delivered = instance.prepare()
            if delivered:
                result = instance.deliver()
                progressed = True
                print(json.dumps({"status": "BATCH_ACKNOWLEDGED", "result": result}), flush=True)
            elapsed = (
                float("inf") if heartbeat_at is None
                else time.monotonic() - heartbeat_at
            )
            if elapsed >= 5:
                instance.heartbeat()
                heartbeat_at = time.monotonic()
            elif delivered and elapsed >= 1:
                # Sample real EOF after an acknowledged batch rather than
                # waiting for the periodic heartbeat to miss a catch-up.
                if instance.heartbeat(eof_only=True) is not None:
                    heartbeat_at = time.monotonic()
        except ValueError:
            # Source errors persist REVIEW locally and notify the service with a signed
            # unhealthy mark. If the network is down, missing fresh marks also fail closed.
            instance.require_review("ARCHIVES_REVIEW_REQUIRED")
            with suppress(OSError, ValueError):
                instance.heartbeat(healthy=False, reason="ARCHIVES_REVIEW_REQUIRED")
            review = None
            with suppress(OSError, ValueError, AttributeError):
                review = json.loads(instance.review.read_text())
            print(
                json.dumps({
                    "status": "REVIEW_REQUIRED", "scope": "PRESERVE_STREAM_STATE",
                    "review": review,
                    "next_step": "run --inventory, then --resume-rotated FILE or --accept-gap",
                }),
                flush=True,
            )
            # Exit 2 is a deliberate stop: the unit sets RestartPreventExitStatus=2 so
            # systemd does not loop into "Start request repeated too quickly".
            raise SystemExit(2) from None
        except OSError as exc:
            progressed = False
            # Network/temporary file IO fails retain pending bytes and retry, never advance cursor.
            print(
                json.dumps({"status": "RETRY_PENDING", "error_type": type(exc).__name__}),
                flush=True,
            )
        # Drain acknowledged backlog without imposing the idle delay.
        # A short yield prevents a tight loop under sustained input.
        time.sleep(min(poll, 0.05) if progressed else poll)


if __name__ == "__main__":
    main()
