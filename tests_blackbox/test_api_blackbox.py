"""Strictly black-box HTTP API acceptance tests derived from docs/specs/FEATURES.md."""

from __future__ import annotations

import concurrent.futures
import json
import socket
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from run_blackbox import CTX, CanonicalClient, DaemonInstance, SyntheticVaultServer, req


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_call(
    method: str,
    url: str,
    *,
    json_body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req_headers = dict(headers or {})
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    try:
        with _NO_PROXY_OPENER.open(request, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class ApiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests for REQ-001 through REQ-013."""

    @req("REQ-001")
    def test_health_and_readiness_probes(self) -> None:
        base = CTX["daemon"].base_url
        for path in ("/health", "/healthz"):
            s, _, b = _http_call("GET", f"{base}{path}")
            self.assertEqual(s, 200)
            body = json.loads(b.decode("utf-8"))
            self.assertEqual(body.get("status"), "ok")
            self.assertEqual(body.get("service"), "simply_white_list")
        for path in ("/ready", "/readyz"):
            s, _, b = _http_call("GET", f"{base}{path}")
            self.assertEqual(s, 200)
            body = json.loads(b.decode("utf-8"))
            self.assertEqual(body.get("status"), "ready")
            self.assertEqual(body.get("service"), "simply_white_list")

    @req("REQ-002")
    def test_canonical_auth_replay_and_strict_json(self) -> None:
        client: CanonicalClient = CTX["daemon"].client()
        s, _, _ = client.request("GET", "/api/auth/me", signed=False)
        self.assertEqual(s, 401)

        stale_ts = str(int(time.time()) - 400)
        s_stale, _, _ = client.request("GET", "/api/auth/me", timestamp=stale_ts)
        self.assertEqual(s_stale, 401)

        fixed_ts = str(int(time.time()))
        headers = client.sign_headers("GET", "/api/auth/me", b"", timestamp=fixed_ts)
        s1, _, _ = client.request("GET", "/api/auth/me", signed=False, extra_headers=headers)
        self.assertEqual(s1, 200)
        s2, _, _ = client.request("GET", "/api/auth/me", signed=False, extra_headers=headers)
        self.assertEqual(s2, 401)

        s_bad, _, _ = client.request(
            "POST", "/api/keys", json_body={"name": "bad", "extra_unknown": 1}
        )
        self.assertIn(s_bad, (400, 422))

    @req("REQ-002", "REQ-003", "REQ-004", "REQ-005")
    def test_rbac_master_immutability_vault_groups_and_key_lifecycle(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        vault = CTX["vault"]

        vgroups = master.json("GET", "/api/vault-groups", expected_status=200)
        self.assertTrue(all(g["group_type"] == "whitelist" for g in vgroups))
        self.assertFalse(any(g["name"] == "Main_Ban" for g in vgroups))

        keys = master.json("GET", "/api/keys", expected_status=200)
        master_row = next(k for k in keys if k["is_master"])

        # Master cannot be renamed, rotated, or deleted
        for method, path, body in (
            ("PATCH", f"/api/keys/{master_row['id']}", {"name": "renamed-master"}),
            ("POST", f"/api/keys/{master_row['id']}/rotate", {}),
            ("POST", f"/api/keys/{master_row['id']}/rotate-secret", {}),
            ("DELETE", f"/api/keys/{master_row['id']}", None),
        ):
            st, _, _ = master.request(method, path, json_body=body)
            self.assertEqual(st, 403, f"expected 403 for {method} {path}, got {st}")

        d_a = master.json(
            "POST",
            "/api/keys",
            {
                "name": "bb-daughter-a",
                "bound_ips": "127.0.0.1/32",
                "allowed_groups": ["Main_Whitelist"],
            },
            expected_status=201,
        )
        d_b = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-daughter-b", "allowed_groups": ["Main_Whitelist"]},
            expected_status=201,
        )
        daughter_a = CanonicalClient(master.base_url, d_a["api_key"], d_a["signing_secret"])
        d_a_id = d_a["key"]["id"]
        d_b_id = d_b["key"]["id"]
        try:
            # bound_ips enforcement rejects non-allowlisted forwarded peer IPs (403)
            s_ip_rej, _, _ = daughter_a.request(
                "GET", "/api/auth/me", extra_headers={"X-Forwarded-For": "198.51.100.10"}
            )
            self.assertEqual(s_ip_rej, 403)

            # Nominal Daughter update via PATCH /api/keys/{id}: rename & clear bound_ips
            patched_a = master.json(
                "PATCH",
                f"/api/keys/{d_a_id}",
                {"name": "bb-daughter-a-updated", "bound_ips": None},
                expected_status=200,
            )
            self.assertEqual(patched_a["name"], "bb-daughter-a-updated")
            self.assertIsNone(patched_a.get("bound_ips"))
            s_ip_ok, _, _ = daughter_a.request(
                "GET", "/api/auth/me", extra_headers={"X-Forwarded-For": "198.51.100.10"}
            )
            self.assertEqual(s_ip_ok, 200)

            d_groups = daughter_a.json("GET", "/api/vault-groups", expected_status=200)
            self.assertEqual([g["name"] for g in d_groups], ["Main_Whitelist"])

            for m, p in (
                ("GET", "/api/keys"),
                ("GET", "/api/grants"),
                ("GET", "/api/settings"),
                ("GET", "/api/audit-logs"),
            ):
                s_forb, _, _ = daughter_a.request(m, p)
                self.assertEqual(s_forb, 403)

            # Group RBAC precedence: Daughter without Guest_Whitelist or targeting Main_Ban -> 403 before Vault probe
            before_count = len(vault.requests_log)
            s_ungranted, _, _ = daughter_a.request(
                "POST",
                "/api/links",
                json_body={"group_name": "Guest_Whitelist", "welcome_message": "hi"},
            )
            self.assertEqual(s_ungranted, 403)
            self.assertEqual(len(vault.requests_log), before_count)

            s_ban, _, _ = master.request(
                "POST",
                "/api/links",
                json_body={"group_name": "Main_Ban", "welcome_message": "hi"},
            )
            self.assertIn(s_ban, (400, 403, 422))

            # Grant & revoke secondary group permission
            perm = master.json(
                "POST",
                f"/api/keys/{d_a_id}/groups",
                {"group_name": "Guest_Whitelist"},
                expected_status=(200, 201),
            )
            perms = master.json("GET", f"/api/keys/{d_a_id}/groups", expected_status=200)
            self.assertTrue(any(item["id"] == perm["id"] for item in perms))
            master.json(
                "DELETE",
                f"/api/keys/{d_a_id}/groups/{perm['id']}",
                expected_status=(200, 204),
            )

            # Link ownership conflict (409) when deleting Daughter A with owned links without reassign_to
            owned_link = daughter_a.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Welcome A",
                    "cause_note": "bb conflict",
                    "allow_private_ips": True,
                },
                expected_status=201,
            )
            s_conf, _, conf_body = master.request("DELETE", f"/api/keys/{d_a_id}")
            self.assertEqual(s_conf, 409)
            self.assertGreaterEqual(json.loads(conf_body.decode("utf-8"))["owned_link_count"], 1)

            # Rotate Daughter B credentials cleanly before reassigning & deleting Daughter A
            rot_k = master.json("POST", f"/api/keys/{d_b_id}/rotate", expected_status=200)
            old_b = CanonicalClient(master.base_url, d_b["api_key"], d_b["signing_secret"])
            self.assertEqual(old_b.request("GET", "/api/auth/me")[0], 401)
            rot_s = master.json(
                "POST", f"/api/keys/{d_b_id}/rotate-secret", expected_status=200
            )
            new_b = CanonicalClient(
                master.base_url, rot_k.get("api_key") or rot_k["plaintext_key"], rot_s["signing_secret"]
            )
            self.assertEqual(new_b.request("GET", "/api/auth/me")[0], 200)

            master.json(
                "DELETE",
                f"/api/keys/{d_a_id}?reassign_to={d_b_id}",
                expected_status=(200, 204),
            )
            master.json("DELETE", f"/api/links/{owned_link['id']}", expected_status=(200, 204))
        finally:
            master.request("DELETE", f"/api/keys/{d_b_id}?reassign_to={master_row['id']}")
            master.request("DELETE", f"/api/keys/{d_a_id}?reassign_to={master_row['id']}")

    @req("REQ-006", "REQ-007", "REQ-008", "REQ-009")
    def test_links_isolation_public_probe_and_submission(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        vault = CTX["vault"]
        vault.clear_logs()

        d_one = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-link-owner", "allowed_groups": ["Main_Whitelist"]},
            expected_status=201,
        )
        d_two = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-link-other", "allowed_groups": ["Main_Whitelist"]},
            expected_status=201,
        )
        c_one = CanonicalClient(master.base_url, d_one["api_key"], d_one["signing_secret"])
        c_two = CanonicalClient(master.base_url, d_two["api_key"], d_two["signing_secret"])
        link_id: str | None = None
        strict_link: dict[str, Any] | None = None
        try:
            # Non-master exceeding ceilings rejected
            s_ceil, _, _ = c_one.request(
                "POST",
                "/api/links",
                json_body={
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Too long TTL",
                    "ttl_hours": 999,
                },
            )
            self.assertIn(s_ceil, (400, 422))

            link = c_one.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "cause_note": "bb-visit",
                    "welcome_message": "SECRET-WELCOME-BANNER",
                    "allow_private_ips": True,
                    "whitelist_duration_days": 1,
                    "max_uses": 1,
                },
                expected_status=201,
            )
            link_id = link["id"]
            token = link["token"]

            # Cross-daughter isolation (404 anti-enumeration)
            self.assertEqual(c_two.request("GET", f"/api/links/{link_id}")[0], 404)
            self.assertEqual(c_two.request("POST", f"/api/links/{link_id}/revoke", json_body={})[0], 404)
            self.assertEqual(c_two.request("DELETE", f"/api/links/{link_id}")[0], 404)

            # Public HTML page & non-leaky public status
            html_s, _, html_b = _http_call("GET", f"{master.base_url}/l/{token}")
            self.assertEqual(html_s, 200)
            self.assertIn(b"visitor-submit-form", html_b)

            pub_s, _, pub_b = _http_call("GET", f"{master.base_url}/public/links/{token}")
            self.assertEqual(pub_s, 200)
            pub_json = json.loads(pub_b.decode("utf-8"))
            self.assertTrue(pub_json["active"])
            self.assertNotIn("welcome_message", pub_json)
            self.assertNotIn("vault_group_name", pub_json)
            challenge = pub_json["probe_challenge"]
            self.assertTrue(challenge)

            # CORS + Bogon/Loopback rejection on /public/probe
            bogon_s, cors_hdrs, _ = _http_call(
                "GET",
                f"{master.base_url}/public/probe?challenge={urllib.parse.quote(challenge)}",
                headers={"Origin": "https://whitelist.example.com", "X-Forwarded-For": "203.0.113.55"},
            )
            self.assertEqual(bogon_s, 400)
            self.assertEqual(cors_hdrs.get("access-control-allow-origin"), "https://whitelist.example.com")

            # Valid RFC1918 + ULA IPv6 probe proofs bound to the same probe session challenge
            probe4_s, _, probe4_b = _http_call(
                "GET",
                f"{master.base_url}/public/probe?challenge={urllib.parse.quote(challenge)}",
                headers={"X-Forwarded-For": "10.20.30.40"},
            )
            self.assertEqual(probe4_s, 200)
            probe4 = json.loads(probe4_b.decode("utf-8"))
            self.assertEqual(probe4["normalized_ip"], "10.20.30.40/32")

            probe6_s, _, probe6_b = _http_call(
                "GET",
                f"{master.base_url}/public/probe?challenge={urllib.parse.quote(challenge)}",
                headers={"X-Forwarded-For": "fd00:abcd:1234:5678::99"},
            )
            self.assertEqual(probe6_s, 200)
            probe6 = json.loads(probe6_b.decode("utf-8"))
            self.assertEqual(probe6["normalized_ip"], "fd00:abcd:1234:5678::/64")

            # Submit with both proofs -> normalizes, pushes to Vault, reveals welcome message
            sub_s, _, sub_b = _http_call(
                "POST",
                f"{master.base_url}/public/links/{token}/submit",
                json_body={
                    "visitor_name": "Alice Guest",
                    "v4_proof_token": probe4["proof_token"],
                    "v6_proof_token": probe6["proof_token"],
                },
                headers={"X-Forwarded-For": "10.20.30.40"},
            )
            self.assertEqual(sub_s, 200, sub_b.decode("utf-8", "replace"))
            sub_json = json.loads(sub_b.decode("utf-8"))
            self.assertEqual(sub_json["status"], "whitelisted")
            self.assertEqual(sub_json["detected_ipv4"], "10.20.30.40/32")
            self.assertEqual(sub_json["detected_ipv6"], "fd00:abcd:1234:5678::/64")
            self.assertEqual(sub_json["welcome_message"], "SECRET-WELCOME-BANNER")
            pushed_targets = {e["target_address"] for e in vault.added_entries}
            self.assertIn("10.20.30.40/32", pushed_targets)
            self.assertIn("fd00:abcd:1234:5678::/64", pushed_targets)

            # Exhausted link rejects second redemption
            exhaust_s, _, _ = _http_call(
                "POST",
                f"{master.base_url}/public/links/{token}/submit",
                json_body={"visitor_name": "Second Visitor"},
                headers={"X-Forwarded-For": "10.20.30.41"},
            )
            self.assertNotEqual(exhaust_s, 200)

            # allow_private_ips=false rejects private peer cleanly
            strict_link = c_one.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Public only",
                    "allow_private_ips": False,
                    "max_uses": 1,
                },
                expected_status=201,
            )
            priv_rej_s, _, _ = _http_call(
                "POST",
                f"{master.base_url}/public/links/{strict_link['token']}/submit",
                json_body={"visitor_name": "Private Peer"},
                headers={"X-Forwarded-For": "10.20.30.42"},
            )
            self.assertEqual(priv_rej_s, 400)
            c_one.json("POST", f"/api/links/{strict_link['id']}/revoke", {}, expected_status=200)
            master.json("DELETE", f"/api/links/{strict_link['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/links/{link_id}", expected_status=(200, 204))
        finally:
            if link_id is not None:
                master.request("DELETE", f"/api/links/{link_id}")
            if strict_link is not None:
                master.request("DELETE", f"/api/links/{strict_link['id']}")
            master.json("DELETE", f"/api/keys/{d_one['key']['id']}", expected_status=(200, 204, 404))
            master.json("DELETE", f"/api/keys/{d_two['key']['id']}", expected_status=(200, 204, 404))

    @req("REQ-010", "REQ-011", "REQ-012", "REQ-013")
    def test_grants_persistence_revoke_cleanup_settings_and_audit(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        vault = CTX["vault"]
        vault.clear_logs()

        # 1. Create finite grant links -> submit -> delete links -> grants persist
        fin_50 = master.json(
            "POST",
            "/api/links",
            {
                "group_name": "Main_Whitelist",
                "welcome_message": "Finite grant 50",
                "allow_private_ips": True,
                "whitelist_duration_days": 2,
                "max_uses": 1,
            },
            expected_status=201,
        )
        fin_51 = master.json(
            "POST",
            "/api/links",
            {
                "group_name": "Main_Whitelist",
                "welcome_message": "Finite grant 51",
                "allow_private_ips": True,
                "whitelist_duration_days": 2,
                "max_uses": 1,
            },
            expected_status=201,
        )
        sub_50_s, _, sub_50_b = _http_call(
            "POST",
            f"{master.base_url}/public/links/{fin_50['token']}/submit",
            json_body={"visitor_name": "Grant One"},
            headers={"X-Forwarded-For": "10.30.40.50"},
        )
        self.assertEqual(sub_50_s, 200, sub_50_b.decode("utf-8", "replace"))
        sub_51_s, _, sub_51_b = _http_call(
            "POST",
            f"{master.base_url}/public/links/{fin_51['token']}/submit",
            json_body={"visitor_name": "Grant Revoke"},
            headers={"X-Forwarded-For": "10.30.40.51"},
        )
        self.assertEqual(sub_51_s, 200, sub_51_b.decode("utf-8", "replace"))
        master.json("DELETE", f"/api/links/{fin_50['id']}", expected_status=(200, 204))
        master.json("DELETE", f"/api/links/{fin_51['id']}", expected_status=(200, 204))

        grants = master.json("GET", "/api/grants", expected_status=200)["grants"]
        g_50 = next(g for g in grants if g["target_address"] == "10.30.40.50/32")
        g_51 = next(g for g in grants if g["target_address"] == "10.30.40.51/32")

        # Infinite link for 10.30.40.50 removes pending expiration from whitelist_grants
        inf = master.json(
            "POST",
            "/api/links",
            {
                "group_name": "Main_Whitelist",
                "welcome_message": "Infinite grant",
                "allow_private_ips": True,
                "whitelist_duration_days": 0,
                "max_uses": 1,
            },
            expected_status=201,
        )
        s_inf, _, _ = _http_call(
            "POST",
            f"{master.base_url}/public/links/{inf['token']}/submit",
            json_body={"visitor_name": "Upgrade Infinite"},
            headers={"X-Forwarded-For": "10.30.40.50"},
        )
        self.assertEqual(s_inf, 200)
        master.json("DELETE", f"/api/links/{inf['id']}", expected_status=(200, 204))

        grants_after_inf = master.json("GET", "/api/grants", expected_status=200)["grants"]
        self.assertFalse(any(g["id"] == g_50["id"] for g in grants_after_inf))

        # Manual revoke calls Vault DELETE /api/ips and removes grant row
        master.json("POST", f"/api/grants/{g_51['id']}/revoke", {}, expected_status=200)
        self.assertTrue(
            any(d["target_address"] == "10.30.40.51/32" for d in vault.deleted_entries)
        )
        grants_after_rev = master.json("GET", "/api/grants", expected_status=200)["grants"]
        self.assertFalse(any(g["id"] == g_51["id"] for g in grants_after_rev))

        # Cleanup sweep returns structured counts
        cleanup = master.json("POST", "/api/maintenance/cleanup", {}, expected_status=200)
        for key in ("checked", "removed_from_vault", "failed", "purged_audit_logs"):
            self.assertIn(key, cleanup)

        # Settings introspection
        settings = master.json("GET", "/api/settings", expected_status=200)
        self.assertTrue(settings["vault_configured"])
        self.assertTrue(settings["encryption_at_rest"])
        self.assertNotIn("signing_secret", json.dumps(settings))

        # Audit logs exact inclusive since==until
        audits = master.json("GET", "/api/audit-logs?action=GRANT_MANUAL_REVOKE&limit=10", expected_status=200)["logs"]
        self.assertGreaterEqual(len(audits), 1)
        exact_ts = urllib.parse.quote(audits[0]["timestamp"], safe="")
        inc = master.json(
            "GET",
            f"/api/audit-logs?action=GRANT_MANUAL_REVOKE&since={exact_ts}&until={exact_ts}",
            expected_status=200,
        )["logs"]
        self.assertTrue(any(row["id"] == audits[0]["id"] for row in inc))

    @req("REQ-004")
    def test_duplicate_and_concurrent_group_permission_grant_returns_409(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-dup-group-daughter", "allowed_groups": ["Main_Whitelist"]},
            expected_status=201,
        )
        d_id = daughter["key"]["id"]
        try:
            # Sequential duplicate grant must return 409 Conflict (never 500)
            st_dup, _, body_dup = master.request(
                "POST",
                f"/api/keys/{d_id}/groups",
                json_body={"group_name": "Main_Whitelist"},
            )
            self.assertEqual(
                st_dup,
                409,
                f"Expected 409 Conflict on duplicate group grant, got {st_dup}: {body_dup.decode('utf-8', 'replace')}",
            )
            err_json = json.loads(body_dup.decode("utf-8"))
            self.assertTrue(err_json.get("error"))

            # Concurrent duplicate grants for Guest_Whitelist: exactly one succeeds, others return 409 (zero 500s)
            barrier = threading.Barrier(6)

            def _grant_guest(_idx: int) -> tuple[int, str]:
                c = CanonicalClient(
                    master.base_url,
                    master.api_key,
                    master.signing_secret,
                )
                barrier.wait(timeout=5)
                st, _, b = c.request(
                    "POST",
                    f"/api/keys/{d_id}/groups",
                    json_body={"group_name": "Guest_Whitelist"},
                )
                return st, b.decode("utf-8", "replace")

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(_grant_guest, range(6)))

            statuses = [r[0] for r in results]
            self.assertNotIn(500, statuses, f"Concurrent group grant produced 500: {results}")
            self.assertEqual(
                sum(1 for s in statuses if s in (200, 201)),
                1,
                f"Expected exactly 1 successful grant, got {results}",
            )
            self.assertEqual(
                sum(1 for s in statuses if s == 409),
                5,
                f"Expected 5 409 Conflict responses, got {results}",
            )

            perms = master.json("GET", f"/api/keys/{d_id}/groups", expected_status=200)
            guest_perms = [p for p in perms if p["vault_group_name"] == "Guest_Whitelist"]
            self.assertEqual(len(guest_perms), 1)
        finally:
            master.request("DELETE", f"/api/keys/{d_id}")

    @req("REQ-006")
    def test_link_ttl_hours_overflow_rejected_cleanly(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        # 2562047788015216 * 3600 overflows signed 64-bit integer seconds
        overflow_hours = 2562047788015216
        st, _, body = master.request(
            "POST",
            "/api/links",
            json_body={
                "group_name": "Main_Whitelist",
                "welcome_message": "Overflow TTL test",
                "ttl_hours": overflow_hours,
            },
        )
        self.assertIn(
            st,
            (400, 422),
            f"Expected 400/422 on overflowing ttl_hours, got {st}: {body.decode('utf-8', 'replace')}",
        )
        parsed = json.loads(body.decode("utf-8"))
        self.assertTrue(parsed.get("error"))

        # Isolated daemon with overflowing DEFAULT_LINK_TTL_HOURS / MAX_LINK_TTL_HOURS must not panic or wrap
        vault = CTX["vault"]
        iso = DaemonInstance(
            CTX["bin_path"],
            vault_url=vault.url(),
            vault_api_key=vault.vault_api_key,
            vault_signing_secret=vault.vault_signing_secret,
            extra_env={
                "DEFAULT_LINK_TTL_HOURS": str(overflow_hours),
                "MAX_LINK_TTL_HOURS": str(overflow_hours),
            },
        )
        try:
            iso.start(wait_ready=True)
            iso_master = iso.client()
            st_iso, _, body_iso = iso_master.request(
                "POST",
                "/api/links",
                json_body={
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Overflow config TTL test",
                },
            )
            self.assertIn(
                st_iso,
                (400, 422, 500),
                f"Expected structured 400/422/500 on overflowing config TTL, got {st_iso}: {body_iso.decode('utf-8', 'replace')}",
            )
            err_iso = json.loads(body_iso.decode("utf-8"))
            self.assertTrue(err_iso.get("error"))
        finally:
            iso.stop(cleanup=True)

    @req("REQ-005", "REQ-009")
    def test_unreachable_vault_502_omits_internal_vault_url(self) -> None:
        vault_key = "blackbox-temp-vault-key"
        vault_sec = "blackbox-temp-vault-sec"

        # 1. REQ-005: Cold instance pointing at unreachable Vault -> GET /api/vault-groups returns 502 without leaking URL
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port_cold = int(s.getsockname()[1])

        cold_iso = DaemonInstance(
            CTX["bin_path"],
            vault_url=f"http://127.0.0.1:{dead_port_cold}",
            vault_api_key=vault_key,
            vault_signing_secret=vault_sec,
        )
        try:
            cold_iso.start(wait_ready=True)
            st_groups, _, body_groups = cold_iso.client().request("GET", "/api/vault-groups")
            text_groups = body_groups.decode("utf-8", "replace")
            self.assertEqual(
                st_groups,
                502,
                f"Expected 502 from /api/vault-groups, got {st_groups}: {text_groups}",
            )
            self.assertNotIn(
                str(dead_port_cold),
                text_groups,
                f"VAULT_BASE_URL port leaked in /api/vault-groups 502: {text_groups}",
            )
            self.assertNotIn(
                "127.0.0.1",
                text_groups,
                f"VAULT_BASE_URL host leaked in /api/vault-groups 502: {text_groups}",
            )
            self.assertNotIn(
                "http://",
                text_groups,
                f"VAULT_BASE_URL scheme leaked in /api/vault-groups 502: {text_groups}",
            )
        finally:
            cold_iso.stop(cleanup=True)

        # 2. REQ-009: Link created while Vault is up, then Vault stops -> POST /public/links/{token}/submit returns 502 without leaking URL
        temp_vault = SyntheticVaultServer(vault_key, vault_sec)
        iso = DaemonInstance(
            CTX["bin_path"],
            vault_url=temp_vault.url(),
            vault_api_key=vault_key,
            vault_signing_secret=vault_sec,
        )
        vault_closed = False
        try:
            iso.start(wait_ready=True)
            iso_master = iso.client()
            link = iso_master.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Hidden when vault down",
                    "allow_private_ips": True,
                    "max_uses": 1,
                },
                expected_status=201,
            )
            link_token = link["token"]
            dead_port = str(temp_vault.port)
            # Shut down upstream Vault so subsequent submission hits transport connection-refused
            temp_vault.close()
            vault_closed = True

            st_sub, _, body_sub = _http_call(
                "POST",
                f"{iso.base_url}/public/links/{link_token}/submit",
                json_body={"visitor_name": "Vault Down Visitor"},
                headers={"X-Forwarded-For": "10.44.55.66"},
            )
            text_sub = body_sub.decode("utf-8", "replace")
            self.assertEqual(st_sub, 502, f"Expected 502 from public submit, got {st_sub}: {text_sub}")
            self.assertNotIn(dead_port, text_sub, f"VAULT_BASE_URL port leaked in public submit 502: {text_sub}")
            self.assertNotIn("127.0.0.1", text_sub, f"VAULT_BASE_URL host leaked in public submit 502: {text_sub}")
            self.assertNotIn("http://", text_sub, f"VAULT_BASE_URL scheme leaked in public submit 502: {text_sub}")

            # Usage reservation must be rolled back on Vault failure
            pub_s, _, pub_b = _http_call("GET", f"{iso.base_url}/public/links/{link_token}")
            self.assertEqual(pub_s, 200)
            self.assertEqual(json.loads(pub_b.decode("utf-8"))["remaining_uses"], 1)
        finally:
            if not vault_closed:
                temp_vault.close()
            iso.stop(cleanup=True)
