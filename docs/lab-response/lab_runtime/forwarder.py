"""Durable fresh-only Wazuh Archives tail; run on the manager, not on training JSONL."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import stat
import tempfile
import time
import urllib.request
import uuid
from contextlib import suppress
from pathlib import Path

from .wire import MAX_BODY, MAX_RECORDS, canonical, sign_envelope

# Bound synchronous feature derivation work per archive batch.
# Keep the wire protocol's existing maximum unchanged.
FORWARDER_BATCH_LIMIT = min(8, MAX_RECORDS)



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
        if not self.state.exists():
            with self.source.open("rb") as stream:
                identity = os.fstat(stream.fileno())
                stream.seek(0, os.SEEK_END)
                offset = stream.tell()
                skip_partial = False
                if offset:
                    stream.seek(offset - 1)
                    skip_partial = stream.read(1) != b"\n"
            atomic_json(
                self.state,
                {
                    "stream_id": str(uuid.uuid4()),
                    "device": identity.st_dev,
                    "inode": identity.st_ino,
                    "offset": offset,
                    "skip_partial": skip_partial,
                    "started_at": time.time(),
                    "path": str(self.source.resolve()),
                },
            )

    def prepare(self):
        if self.review.exists():
            raise ValueError("Archives review required; preserve the stopped stream and state")
        if self.spool.exists():
            return True
        checkpoint = json.loads(self.state.read_text())
        if checkpoint["path"] != str(self.source.resolve()):
            raise ValueError("archive path changed; preserve state and review")
        with self.source.open("rb") as source:
            identity = os.fstat(source.fileno())
            if (identity.st_dev, identity.st_ino) != (
                checkpoint["device"],
                checkpoint["inode"],
            ) or (identity.st_size < checkpoint["offset"]):
                self.require_review("ARCHIVES_ROTATED_OR_TRUNCATED")
                raise ValueError(
                    "Archives rotated/truncated; preserve state and review before new stream"
                )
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
            if records:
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
            return False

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

    def require_review(self, reason):
        """Make a source discontinuity durable; never auto-tail a replacement at EOF."""
        if not self.review.exists():
            atomic_json(self.review, {"reason": reason, "observed_at": time.time()})

    def heartbeat(self, *, healthy=True, reason=None, sender=None, eof_only=False):
        checkpoint = json.loads(self.state.read_text())
        observed_at = time.time()
        eof = False
        if self.review.exists():
            healthy = False
            reason = json.loads(self.review.read_text())["reason"]
        if healthy:
            with self.source.open("rb") as source:
                identity = os.fstat(source.fileno())
                if (identity.st_dev, identity.st_ino) != (
                    checkpoint["device"],
                    checkpoint["inode"],
                ) or identity.st_size < checkpoint["offset"]:
                    healthy, reason = False, "ARCHIVES_ROTATED_OR_TRUNCATED"
                    self.require_review(reason)
                else:
                    eof = (
                        identity.st_size == checkpoint["offset"]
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    if os.name == "posix" and stat.S_IMODE(args.config.stat().st_mode) & 0o077:
        raise ValueError("forwarder config must be private (chmod 600)")
    config = json.loads(args.config.read_text())
    instance = Forwarder(config)
    poll = float(config.get("poll_seconds", 1))
    if not 0.25 <= poll <= 30:
        raise ValueError("poll_seconds must be in [0.25,30]")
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
            print(
                json.dumps({"status": "REVIEW_REQUIRED", "scope": "PRESERVE_STREAM_STATE"}),
                flush=True,
            )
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
