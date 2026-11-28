"""Inert, allowlisted HTTP peer for the bounded native lab traffic actor."""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import re
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def utc_now():
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if (
        str(address) != value
        or not any(address in ipaddress.IPv4Network(network) for network in networks)
        or int(address) & 255 in {0, 255}
    ):
        raise ValueError("expected one private unicast lab IPv4 address")
    return str(address)


class LabServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, allowed_clients, log):
        self.allowed_clients = set(allowed_clients)
        self.receipt_log = log
        self.log_lock = threading.Lock()
        super().__init__(address, BeaconHandler)


class BeaconHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "LabHTTP/1"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_args):
        pass  # Never echo request paths, headers or payloads to the terminal.

    def do_GET(self):
        self.beacon()

    def do_POST(self):
        self.beacon()

    def beacon(self):
        started = utc_now()
        status, received, sent, nonce, sequence = 200, 0, 0, None, None
        try:
            if self.client_address[0] not in self.server.allowed_clients:
                status = 403
            elif urlsplit(self.path).path != "/beacon":
                status = 404
            else:
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                if set(query) - {"run", "n", "z", "v"} or any(
                    len(value) != 1 for value in query.values()
                ):
                    raise ValueError("invalid query")
                nonce = query.get("run", ["control01"])[0]
                if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", nonce):
                    raise ValueError("invalid nonce")
                sequence = query.get("n", ["1"])[0]
                size = query.get("z", ["512"])[0]
                if not re.fullmatch(r"[1-8]", sequence) or not re.fullmatch(r"[1-9]\d{0,4}", size):
                    raise ValueError("invalid size/sequence")
                size = int(size)
                if size > 65536 or query.get("v", ["0"])[0] != "0":
                    raise ValueError("invalid profile size/version")
                lengths = self.headers.get_all("Content-Length", [])
                if len(lengths) > 1 or self.headers.get("Transfer-Encoding"):
                    raise ValueError("ambiguous body framing")
                length = lengths[0] if lengths else "0"
                if not re.fullmatch(r"\d{1,5}", length):
                    raise ValueError("invalid length")
                length = int(length)
                if length > 65536:
                    status = 413
                elif self.command == "GET" and length:
                    status = 400
                else:
                    payload = self.rfile.read(length)
                    if len(payload) != length:
                        raise ValueError("incomplete body")
                    received, sent = length, size
        except (ValueError, TimeoutError, OSError):
            status = 400
        self.close_connection = True
        body = b"Z" * sent if status == 200 else b""
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            status = 499
        finally:
            record = dict(
                started_at=started,
                ended_at=utc_now(),
                source_ip=self.client_address[0],
                method=self.command,
                run_nonce=nonce,
                sequence=sequence,
                received_bytes=received,
                sent_bytes=len(body),
                status=status,
            )
            with self.server.log_lock:
                self.server.receipt_log.write(json.dumps(record, separators=(",", ":")) + "\n")
                self.server.receipt_log.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--allow-client", action="append", required=True)
    parser.add_argument("--log", required=True)
    args = parser.parse_args(argv)
    bind = private_ipv4(args.bind)
    clients = {private_ipv4(value) for value in args.allow_client}
    if not 1 <= args.port <= 65535:
        raise ValueError("port outside 1..65535")
    with (
        open(args.log, "x", encoding="utf-8", buffering=1) as log,
        LabServer((bind, args.port), clients, log) as server,
    ):
        print(f"Serving inert /beacon on {bind}:{args.port}; Ctrl+C stops the peer", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()


if __name__ == "__main__":
    main()
