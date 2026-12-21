#!/usr/bin/env python3
"""Black-box STDD test runner for simply_white_list (Python 3 stdlib only).

Usage:
  PYTHONDONTWRITEBYTECODE=1 CHROMIUM_NO_SANDBOX=1 python3 -B tests_blackbox/run_blackbox.py --build
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO_ROOT / "target" / "debug" / "simply_white_list"


def req(*req_ids: str) -> Callable[[Any], Any]:
    """Attach REQ-XXX traceability tags to a black-box unittest method."""

    def _dec(fn: Any) -> Any:
        existing = tuple(getattr(fn, "TAGS", ()))
        fn.TAGS = tuple(dict.fromkeys(existing + req_ids))
        return fn

    return _dec


def load_active_reqs() -> list[str]:
    """Extract active REQ-XXX identifiers from docs/specs/FEATURES.md, excluding REMOVED sections."""
    features_file = REPO_ROOT / "docs" / "specs" / "FEATURES.md"
    reqs: list[str] = []
    removed_level: int | None = None
    for line in features_file.read_text(encoding="utf-8").splitlines():
        hd = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hd:
            level = len(hd.group(1))
            title = hd.group(2)
            if re.search(r"\bREMOVED\b", title, re.IGNORECASE):
                removed_level = level if removed_level is None else min(removed_level, level)
            elif removed_level is not None and level <= removed_level:
                removed_level = None
        if removed_level is not None:
            continue
        m = re.match(r"^###\s+(REQ-\d{3})\b", line)
        if m and m.group(1) not in reqs:
            reqs.append(m.group(1))
    return reqs


ALL_REQS = load_active_reqs()


class SyntheticVaultServer:
    """Thread-safe local HTTP server mocking simply_ip_vault CANONICAL_V1 endpoints."""

    def __init__(self, vault_api_key: str, vault_signing_secret: str) -> None:
        self.vault_api_key = vault_api_key
        self.vault_signing_secret = vault_signing_secret
        self._lock = threading.Lock()
        self.groups: list[dict[str, Any]] = [
            {
                "id": "11111111-1111-4111-8111-111111111111",
                "name": "Main_Whitelist",
                "group_type": "whitelist",
                "description": "Primary whitelist group",
            },
            {
                "id": "22222222-2222-4222-8222-222222222222",
                "name": "Guest_Whitelist",
                "group_type": "whitelist",
                "description": "Secondary whitelist group",
            },
            {
                "id": "33333333-3333-4333-8333-333333333333",
                "name": "Main_Ban",
                "group_type": "banlist",
                "description": "Forbidden banlist group",
            },
        ]
        self.added_entries: list[dict[str, Any]] = []
        self.deleted_entries: list[dict[str, Any]] = []
        self.requests_log: list[dict[str, Any]] = []
        self.force_white_fail = False
        self.force_delete_fail = False
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _verify_sig(self, method: str, target_path: str, raw_body: bytes) -> bool:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                ak = hdrs.get("x-api-key", "")
                ts = hdrs.get("x-timestamp", "")
                sig = hdrs.get("x-signature-256", "")
                if ak != parent.vault_api_key or not ts or not sig.startswith("sha256="):
                    return False
                msg = f"{method}\n{target_path}\n{ts}\n".encode("utf-8") + raw_body
                expected = "sha256=" + hmac.new(
                    parent.vault_signing_secret.encode("utf-8"), msg, hashlib.sha256
                ).hexdigest()
                return hmac.compare_digest(expected, sig)

            def _send_json(self, status: int, obj: Any) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.close_connection = True
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

            def _handle(self, method: str) -> None:
                clen = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(clen) if clen > 0 else b""
                with parent._lock:
                    parent.requests_log.append(
                        {"method": method, "path": self.path, "body": raw_body.decode("utf-8", "replace")}
                    )
                if not self._verify_sig(method, self.path, raw_body):
                    self._send_json(401, {"error": "Invalid signature"})
                    return

                parsed = urllib.parse.urlsplit(self.path)
                if method == "GET" and parsed.path == "/api/groups":
                    with parent._lock:
                        self._send_json(200, parent.groups)
                    return

                if method == "POST" and parsed.path == "/api/white":
                    with parent._lock:
                        if parent.force_white_fail:
                            self._send_json(502, {"error": "Simulated Vault push failure"})
                            return
                        payload = json.loads(raw_body.decode("utf-8"))
                        parent.added_entries.append(payload)
                    self._send_json(200, {"status": "ok", "entry": payload})
                    return

                if method == "DELETE" and parsed.path == "/api/ips":
                    with parent._lock:
                        if parent.force_delete_fail:
                            self._send_json(502, {"error": "Simulated Vault delete failure"})
                            return
                        payload = json.loads(raw_body.decode("utf-8"))
                        parent.deleted_entries.append(payload)
                    self._send_json(200, {"status": "deleted", "deleted": 1})
                    return

                self._send_json(404, {"error": "Not found"})

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def url(self, path: str = "") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def clear_logs(self) -> None:
        with self._lock:
            self.added_entries.clear()
            self.deleted_entries.clear()
            self.requests_log.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class CanonicalClient:
    """CANONICAL_V1 HMAC-SHA256 HTTP client using urllib.request."""

    _cursor_lock = threading.Lock()
    _shared_cursors: dict[tuple[str, str], int] = {}
    _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __init__(self, base_url: str, api_key: str, signing_secret: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.signing_secret = signing_secret

    @classmethod
    def _next_timestamp(cls, base_url: str, api_key: str) -> str:
        key = (base_url.rstrip("/"), api_key)
        now = int(time.time())
        with cls._cursor_lock:
            prev = cls._shared_cursors.get(key)
            floor_ts = now - 250
            nxt = floor_ts if prev is None else max(prev + 1, floor_ts)
            if nxt > now + 250:
                raise RuntimeError(
                    f"CanonicalClient timestamp cursor exceeded +/-250s ReplayGuard window for {key[0]}"
                )
            cls._shared_cursors[key] = nxt
            return str(nxt)

    def sign_headers(
        self,
        method: str,
        target_uri: str,
        raw_body: bytes = b"",
        *,
        timestamp: str | None = None,
    ) -> dict[str, str]:
        if timestamp is None:
            ts = self._next_timestamp(self.base_url, self.api_key)
        else:
            ts = timestamp
        msg = f"{method.upper()}\n{target_uri}\n{ts}\n".encode("utf-8") + raw_body
        sig = "sha256=" + hmac.new(
            self.signing_secret.encode("utf-8"), msg, hashlib.sha256
        ).hexdigest()
        return {
            "X-API-Key": self.api_key,
            "X-Timestamp": ts,
            "X-Signature-256": sig,
        }

    def request(
        self,
        method: str,
        path_and_query: str,
        json_body: Any = None,
        *,
        raw_body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        signed: bool = True,
        timestamp: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        if raw_body is not None:
            body_bytes = raw_body
        elif json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
        else:
            body_bytes = b""

        headers: dict[str, str] = {}
        if json_body is not None or raw_body is not None:
            headers["Content-Type"] = "application/json"
        if signed:
            headers.update(
                self.sign_headers(method, path_and_query, body_bytes, timestamp=timestamp)
            )
        if extra_headers:
            headers.update(extra_headers)

        req = urllib.request.Request(
            f"{self.base_url}{path_and_query}",
            data=body_bytes if method.upper() in ("POST", "PUT", "PATCH") else None,
            method=method.upper(),
            headers=headers,
        )
        try:
            with self._opener.open(req, timeout=20) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()

    def json(
        self,
        method: str,
        path_and_query: str,
        json_body: Any = None,
        *,
        expected_status: int | tuple[int, ...] = (200, 201),
    ) -> Any:
        status, _, data = self.request(method, path_and_query, json_body=json_body)
        expected = (expected_status,) if isinstance(expected_status, int) else expected_status
        if status not in expected:
            raise AssertionError(
                f"{method} {path_and_query} expected {expected}, got {status}: {data.decode('utf-8', 'replace')}"
            )
        if not data:
            return None
        return json.loads(data.decode("utf-8"))


class DaemonInstance:
    """Manages an isolated ephemeral simply_white_list daemon."""

    def __init__(
        self,
        bin_path: Path,
        *,
        vault_url: str,
        vault_api_key: str,
        vault_signing_secret: str,
        workdir: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.bin_path = bin_path
        self._owns_workdir = workdir is None
        self.workdir = workdir or Path(tempfile.mkdtemp(prefix="blackbox_wl_"))
        self.db_path = self.workdir / "db.sqlite"
        self.vault_url = vault_url
        self.vault_api_key = vault_api_key
        self.vault_signing_secret = vault_signing_secret
        self.encryption_key = hashlib.sha256(b"blackbox-wl-enc-key").hexdigest()
        self.probe_signing_secret = hashlib.sha256(b"blackbox-wl-probe-sec").hexdigest()
        self.master_api_key = hashlib.sha256(b"blackbox-wl-master-key").hexdigest()
        self.master_signing_secret = hashlib.sha256(b"blackbox-wl-master-sec").hexdigest()
        self.extra_env = extra_env or {}
        self.proc: subprocess.Popen[str] | None = None
        self._drain_thread: threading.Thread | None = None
        self.port: int | None = None
        self.base_url: str = ""
        self.logs: list[str] = []

    def start(self, wait_ready: bool = True) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            allocated_port = int(s.getsockname()[1])

        env = os.environ.copy()
        env["BIND_HOST"] = "127.0.0.1"
        env["HOST"] = "127.0.0.1"
        env["PORT"] = str(allocated_port)
        env["DATABASE_URL"] = f"sqlite://{self.db_path}?mode=rwc"
        env["STATIC_DIR"] = str(REPO_ROOT / "static")
        env["WHITELIST_ENCRYPTION_KEY"] = self.encryption_key
        env["PROBE_SIGNING_SECRET"] = self.probe_signing_secret
        env["VAULT_BASE_URL"] = self.vault_url
        env["VAULT_API_KEY"] = self.vault_api_key
        env["VAULT_SIGNING_SECRET"] = self.vault_signing_secret
        env["TRUSTED_PROXIES"] = "127.0.0.1/32"
        env["PROBE_ALLOWED_ORIGIN"] = "https://whitelist.example.com"
        env["INITIAL_MASTER_KEY"] = self.master_api_key
        env["INITIAL_MASTER_SIGNING_SECRET"] = self.master_signing_secret
        env["PUBLIC_RATE_LIMIT_PER_MINUTE"] = "500"
        env["API_RATE_LIMIT_PER_MINUTE"] = "500"
        env["RUST_LOG"] = "info"
        env.update(self.extra_env)

        self.proc = subprocess.Popen(
            [str(self.bin_path)],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert self.proc.stdout is not None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        f"Daemon exited early ({self.proc.returncode}):\n" + "".join(self.logs)
                    )
                time.sleep(0.02)
                continue
            self.logs.append(line)
            m = re.search(r"listening on http://127\.0\.0\.1:(\d+)", line)
            if m:
                self.port = int(m.group(1))
                self.base_url = f"http://127.0.0.1:{self.port}"
                break
        if self.port is None:
            raise RuntimeError("Timed out waiting for daemon listen port:\n" + "".join(self.logs))

        def _drain() -> None:
            assert self.proc is not None and self.proc.stdout is not None
            for ln in self.proc.stdout:
                self.logs.append(ln)

        self._drain_thread = threading.Thread(target=_drain, daemon=True)
        self._drain_thread.start()

        if wait_ready:
            ready_deadline = time.monotonic() + 10.0
            last_ready_err: Exception | None = None
            while time.monotonic() < ready_deadline:
                try:
                    with CanonicalClient._opener.open(f"{self.base_url}/ready", timeout=2) as resp:
                        if resp.status == 200:
                            break
                except (urllib.error.URLError, OSError) as exc:
                    last_ready_err = exc
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"Daemon /ready did not return 200: {last_ready_err}")

    def client(self) -> CanonicalClient:
        return CanonicalClient(self.base_url, self.master_api_key, self.master_signing_secret)

    def stop(self, cleanup: bool = True) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            if self._drain_thread is not None:
                self._drain_thread.join(timeout=2)
                self._drain_thread = None
            if self.proc.stdout is not None:
                self.proc.stdout.close()
            self.proc = None
        if cleanup and self._owns_workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)


CTX: dict[str, Any] = {}


class BlackboxTestResult(unittest.TestResult):
    """Collects per-test timing, status, and REQ-XXX tags."""

    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict[str, Any]] = []
        self._starts: dict[str, float] = {}

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self._starts[test.id()] = time.monotonic()

    def _finish(self, test: unittest.TestCase, status: str, detail: str | None = None) -> None:
        elapsed_ms = round((time.monotonic() - self._starts.get(test.id(), time.monotonic())) * 1000, 2)
        method_name = getattr(test, "_testMethodName", None)
        method = getattr(test, method_name, None) if method_name else None
        tags = list(getattr(method, "TAGS", getattr(test, "TAGS", ())))
        self.records.append(
            {
                "test": test.id(),
                "status": status,
                "elapsed_ms": elapsed_ms,
                "reqs": tags,
                "detail": detail,
            }
        )

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._finish(test, "PASS")

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addFailure(test, err)
        self._finish(test, "FAIL", self._exc_info_to_string(err, test))

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        super().addError(test, err)
        self._finish(test, "ERROR", self._exc_info_to_string(err, test))

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._finish(test, "SKIP", reason)


def resolve_binary(build: bool) -> Path:
    env_bin = os.environ.get("SIMPLY_WHITE_LIST_BIN")
    if env_bin:
        p = Path(env_bin)
        if not p.is_file():
            raise FileNotFoundError(f"SIMPLY_WHITE_LIST_BIN does not exist: {p}")
        return p
    if build or not DEFAULT_BIN.is_file():
        subprocess.run(
            ["cargo", "build", "--bin", "simply_white_list"],
            cwd=str(REPO_ROOT),
            check=True,
        )
    return DEFAULT_BIN


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run black-box STDD suite for simply_white_list")
    parser.add_argument("--build", action="store_true", help="Rebuild binary before running")
    parser.add_argument("--report-json", type=str, default=None, help="Write JSON test report")
    parser.add_argument("-k", "--pattern", type=str, default=None, help="Filter test names")
    args = parser.parse_args(argv)

    sys.modules.setdefault("run_blackbox", sys.modules[__name__])
    bin_path = resolve_binary(args.build)
    vault_api_key = hashlib.sha256(b"blackbox-vault-key").hexdigest()
    vault_signing_secret = hashlib.sha256(b"blackbox-vault-sec").hexdigest()
    vault = SyntheticVaultServer(vault_api_key, vault_signing_secret)
    daemon = DaemonInstance(
        bin_path,
        vault_url=vault.url(),
        vault_api_key=vault_api_key,
        vault_signing_secret=vault_signing_secret,
    )
    try:
        daemon.start(wait_ready=True)
        CTX["bin_path"] = bin_path
        CTX["daemon"] = daemon
        CTX["vault"] = vault

        bb_dir = Path(__file__).resolve().parent
        sys.path.insert(0, str(bb_dir))
        loader = unittest.TestLoader()
        discovered = loader.discover(str(bb_dir), pattern="test_*.py", top_level_dir=str(bb_dir))

        def _collect_tests(ts: unittest.TestSuite | unittest.TestCase) -> list[unittest.TestCase]:
            items: list[unittest.TestCase] = []
            if isinstance(ts, unittest.TestSuite):
                for sub in ts:
                    items.extend(_collect_tests(sub))
            else:
                items.append(ts)
            return items

        suite = unittest.TestSuite()
        for t in _collect_tests(discovered):
            if not args.pattern or args.pattern in t.id():
                suite.addTest(t)

        result = BlackboxTestResult()
        suite.run(result)
    finally:
        daemon.stop(cleanup=True)
        vault.close()

    passed = sum(1 for r in result.records if r["status"] == "PASS")
    failed = sum(1 for r in result.records if r["status"] in ("FAIL", "ERROR"))
    skipped = sum(1 for r in result.records if r["status"] == "SKIP")
    covered_reqs = sorted({req for r in result.records if r["status"] == "PASS" for req in r["reqs"]})

    for r in result.records:
        tag_s = ",".join(r["reqs"]) if r["reqs"] else "UNTAGGED"
        print(f"[{r['status']}] {r['test']} ({r['elapsed_ms']}ms) [{tag_s}]")
        if r["detail"]:
            print(r["detail"])

    missing_reqs = [req for req in ALL_REQS if req not in covered_reqs]
    print(
        f"\nSummary: total={len(result.records)} passed={passed} failed={failed} skipped={skipped} "
        f"reqs={len(covered_reqs)}/{len(ALL_REQS)}"
    )
    if missing_reqs:
        print(f"Missing REQs: {missing_reqs}")

    if args.report_json:
        report = {
            "total": len(result.records),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "covered_reqs": covered_reqs,
            "missing_reqs": missing_reqs,
            "tests": result.records,
        }
        Path(args.report_json).write_text(json.dumps(report, indent=2), encoding="utf-8")

    ok = failed == 0 and skipped == 0 and len(result.records) > 0 and (args.pattern is not None or not missing_reqs)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
