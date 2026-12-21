"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.error
import urllib.request
from typing import Any

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient, DaemonInstance, req


class _ForwardingProxy:
    """Local HTTP reverse proxy injecting X-Forwarded-For for dual-stack probe CDP tests."""

    _HOP_HEADERS = frozenset(
        {
            "host",
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "content-length",
            "accept-encoding",
            "content-encoding",
        }
    )
    _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __init__(self, forwarded_for: str | None = None) -> None:
        self.forwarded_for = forwarded_for
        self.target_base: str = ""
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _forward(self, method: str) -> None:
                if not parent.target_base:
                    self.send_error(503, "Proxy target_base not initialized")
                    return
                clen = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(clen) if clen > 0 else None
                fwd_headers: dict[str, str] = {}
                for k, v in self.headers.items():
                    if k.lower() not in parent._HOP_HEADERS:
                        fwd_headers[k] = v
                if parent.forwarded_for:
                    fwd_headers["X-Forwarded-For"] = parent.forwarded_for
                req_obj = urllib.request.Request(
                    f"{parent.target_base}{self.path}",
                    data=body if method in ("POST", "PUT", "PATCH") else None,
                    method=method,
                    headers=fwd_headers,
                )
                try:
                    with parent._opener.open(req_obj, timeout=10) as resp:
                        status = resp.status
                        resp_headers = list(resp.headers.items())
                        resp_body = resp.read()
                except urllib.error.HTTPError as err:
                    status = err.code
                    resp_headers = list(err.headers.items())
                    resp_body = err.read()

                self.close_connection = True
                self.send_response(status)
                for hk, hv in resp_headers:
                    if hk.lower() not in parent._HOP_HEADERS:
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD" and resp_body:
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._forward("GET")

            def do_POST(self) -> None:
                self._forward("POST")

            def do_OPTIONS(self) -> None:
                self._forward("OPTIONS")

            def do_HEAD(self) -> None:
                self._forward("HEAD")

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = int(self._server.server_address[1])
        self.origin: str = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class UiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests for REQ-014 and REQ-015."""

    def _assert_clean_visitor_assets(self, page: Any, *, context: str) -> None:
        self.assertTrue(
            page.evaluate("Boolean(document.getElementById('favicon-link'))"),
            f"Expected #favicon-link on {context}",
        )
        self.assertTrue(
            page.evaluate("Boolean(document.getElementById('stylesheet-link'))"),
            f"Expected #stylesheet-link on {context}",
        )
        assets = page.evaluate(
            """(() => ({
                favicon: document.getElementById('favicon-link')?.getAttribute('href') || '',
                faviconResolved: document.getElementById('favicon-link')?.href || '',
                stylesheet: document.getElementById('stylesheet-link')?.getAttribute('href') || '',
                stylesheetResolved: document.getElementById('stylesheet-link')?.href || '',
                scripts: Array.from(document.scripts)
                    .map(s => ({ attr: s.getAttribute('src') || '', resolved: s.src || '' }))
                    .filter(s => Boolean(s.attr)),
            }))()"""
        )
        for kind in ("favicon", "stylesheet"):
            raw = assets[kind]
            resolved = assets[f"{kind}Resolved"]
            self.assertTrue(raw, f"Missing {kind} attribute ({context}): {assets}")
            self.assertFalse(raw.startswith("//"), f"Protocol-relative {kind} leaked ({context}): {assets}")
            self.assertTrue(
                raw.startswith("/static/") or raw.startswith("../static/"),
                f"Expected relative/rooted static {kind} href ({context}): {assets}",
            )
            self.assertIn("/static/", resolved, f"Resolved {kind} URL missing /static/ ({context}): {assets}")
        self.assertGreater(len(assets["scripts"]), 0, f"Expected static scripts ({context}): {assets}")
        for script_info in assets["scripts"]:
            src = script_info["attr"]
            self.assertFalse(src.startswith("//"), f"Protocol-relative script src ({context}): {assets}")
            self.assertTrue(
                src.startswith("/static/") or src.startswith("../static/"),
                f"Expected relative/rooted static script src ({context}): {assets}",
            )
            self.assertIn(
                "/static/",
                script_info["resolved"],
                f"Resolved script URL missing /static/ ({context}): {assets}",
            )
        bad_proto_reqs = [
            u for u in page.network_requests
            if u.startswith("http://static/") or u.startswith("https://static/")
        ]
        self.assertEqual(
            bad_proto_reqs,
            [],
            f"Protocol-relative //static/ asset requests leaked ({context}): {bad_proto_reqs}",
        )
        static_failures = [f for f in page.network_failures if "static" in f]
        self.assertEqual(static_failures, [], f"Static asset network failures ({context}): {static_failures}")
        self.assertEqual(page.page_errors, [], f"Page errors ({context}): {page.page_errors}")

    @req("REQ-014")
    def test_webui_login_subpath_role_tabs_and_identity_pill(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ui-daughter", "allowed_groups": ["Main_Whitelist"]},
            expected_status=201,
        )
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                page.evaluate(
                    """(() => {
                        document.getElementById('api-key-input').value = 'bad';
                        document.getElementById('signing-secret-input').value = 'bad';
                        document.getElementById('login-form').requestSubmit();
                    })()"""
                )
                page.wait_for("!document.getElementById('login-error').classList.contains('hidden')")

                page.evaluate(
                    f"""(() => {{
                        document.getElementById('api-key-input').value = {json.dumps(daughter['api_key'])};
                        document.getElementById('signing-secret-input').value = {json.dumps(daughter['signing_secret'])};
                        document.getElementById('api-base-input').value = '/api';
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for("!document.getElementById('app-container').classList.contains('hidden')")

                pill_ok = page.evaluate(
                    """(() => {
                        const p = document.getElementById('caller-tier-badge');
                        return p && p.classList.contains('identity-pill')
                            && p.classList.contains('identity-pill-daughter')
                            && p.textContent.includes('Daughter')
                            && document.getElementById('tab-btn-grants').classList.contains('hidden')
                            && document.getElementById('tab-btn-keys').classList.contains('hidden')
                            && document.getElementById('tab-btn-audit').classList.contains('hidden')
                            && document.getElementById('tab-btn-settings').classList.contains('hidden');
                    })()"""
                )
                self.assertTrue(pill_ok, "Daughter login .identity-pill or hidden tab invariants failed")
                self.assertEqual(page.page_errors, [])
        finally:
            master.json("DELETE", f"/api/keys/{daughter['key']['id']}", expected_status=(200, 204))

    @req("REQ-015")
    def test_admin_visitor_ui_breeze_surfaces_and_responsive_viewports(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        link = master.json(
            "POST",
            "/api/links",
            {
                "group_name": "Main_Whitelist",
                "welcome_message": "Welcome CDP UI",
                "allow_private_ips": True,
                "max_uses": 1,
            },
            expected_status=201,
        )
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                page.evaluate(
                    f"""(() => {{
                        document.getElementById('api-key-input').value = {json.dumps(daemon.master_api_key)};
                        document.getElementById('signing-secret-input').value = {json.dumps(daemon.master_signing_secret)};
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for("!document.getElementById('app-container').classList.contains('hidden')")

                master_ok = page.evaluate(
                    """(() => {
                        const p = document.getElementById('caller-tier-badge');
                        return p && p.classList.contains('identity-pill-master')
                            && p.textContent.includes('Master')
                            && !document.getElementById('tab-btn-grants').classList.contains('hidden')
                            && !document.getElementById('tab-btn-keys').classList.contains('hidden')
                            && !document.getElementById('tab-btn-audit').classList.contains('hidden')
                            && !document.getElementById('tab-btn-settings').classList.contains('hidden');
                    })()"""
                )
                self.assertTrue(master_ok, "Master header pill/tabs invariant failed")

                for tab in ("links", "grants", "keys", "audit", "settings"):
                    tab_js = json.dumps(tab)
                    page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"' + {tab_js} + '\"]').click();")
                    page.wait_for(f"document.getElementById('tab-' + {tab_js}).classList.contains('active')")
                    overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                    self.assertFalse(overflow, f"Desktop overflow on tab {tab}")

                # Create Link modal elevated #383e45 surface
                page.evaluate("document.querySelector('.tab-btn[data-tab=\"links\"]').click();")
                page.wait_for("document.getElementById('tab-links').classList.contains('active')")
                page.evaluate("document.getElementById('btn-open-create-link').click();")
                page.wait_for("!document.getElementById('create-link-modal').classList.contains('hidden')")
                modal_bg = page.evaluate(
                    "getComputedStyle(document.querySelector('#create-link-modal .modal-card')).backgroundColor"
                )
                self.assertEqual(modal_bg, "rgb(56, 62, 69)")
                page.evaluate("document.getElementById('cancel-create-link-btn').click();")
                page.wait_for("document.getElementById('create-link-modal').classList.contains('hidden')")

                # Create Key modal
                page.evaluate("document.querySelector('.tab-btn[data-tab=\"keys\"]').click();")
                page.evaluate("document.getElementById('btn-open-create-key').click();")
                page.wait_for("!document.getElementById('create-key-modal').classList.contains('hidden')")
                page.evaluate("document.getElementById('cancel-create-key-btn').click();")
                page.wait_for("document.getElementById('create-key-modal').classList.contains('hidden')")

                # Mobile viewport check (390x844) on Admin SPA
                page.set_viewport(390, 844)
                for tab in ("links", "audit"):
                    tab_js = json.dumps(tab)
                    page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"' + {tab_js} + '\"]').click();")
                    page.wait_for(f"document.getElementById('tab-' + {tab_js}).classList.contains('active')")
                    m_over = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                    self.assertFalse(m_over, f"Mobile overflow on admin tab {tab}")

                # Public Visitor Portal check (/l/{token})
                page.set_viewport(390, 844)
                page.goto(f"{daemon.base_url}/l/{link['token']}")
                page.wait_for("!document.getElementById('link-form-section').classList.contains('hidden')")
                vis_over = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                self.assertFalse(vis_over, "Mobile overflow on visitor link page")

                page.drain_events(0.1)
                self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
                self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")
        finally:
            master.json("DELETE", f"/api/links/{link['id']}", expected_status=(200, 204, 404))

    @req("REQ-015")
    def test_create_link_modal_inline_error_toast_stacking_and_input_aria_labels(self) -> None:
        daemon = CTX["daemon"]
        with HeadlessChromium() as page:
            page.set_viewport(1440, 900)
            page.goto(daemon.base_url + "/")

            page.evaluate(
                f"""(() => {{
                    document.getElementById('api-key-input').value = {json.dumps(daemon.master_api_key)};
                    document.getElementById('signing-secret-input').value = {json.dumps(daemon.master_signing_secret)};
                    document.getElementById('login-form').requestSubmit();
                }})()"""
            )
            page.wait_for("!document.getElementById('app-container').classList.contains('hidden')")

            # 1. Toast container must stack strictly above modal-overlay (25000 > 20000)
            z_info = page.evaluate(
                """(() => {
                    const toast = document.getElementById('toast-container');
                    const modal = document.querySelector('.modal-overlay');
                    const tz = toast ? parseInt(getComputedStyle(toast).zIndex, 10) : NaN;
                    const mz = modal ? parseInt(getComputedStyle(modal).zIndex, 10) : NaN;
                    return { tz, mz };
                })()"""
            )
            self.assertFalse(
                z_info["tz"] != z_info["tz"] or z_info["mz"] != z_info["mz"],
                f"Expected numeric z-index for toast and modal-overlay, got {z_info}",
            )
            self.assertGreater(
                z_info["tz"],
                z_info["mz"],
                f"Expected #toast-container z-index > .modal-overlay z-index, got {z_info}",
            )
            self.assertGreaterEqual(z_info["tz"], 25000, f"Expected #toast-container z-index >= 25000, got {z_info}")

            # 2. All 6 UI_CONTRACT inputs must have non-empty aria-label attributes
            required_aria_ids = [
                "created-link-url-input",
                "modal-link-url-input",
                "audit-search-filter",
                "audit-action-filter",
                "audit-ip-filter",
                "audit-key-filter",
            ]
            aria_report = page.evaluate(
                f"""(() => {{
                    const ids = {json.dumps(required_aria_ids)};
                    const out = {{}};
                    for (const id of ids) {{
                        const el = document.getElementById(id);
                        out[id] = el ? (el.getAttribute('aria-label') || '').trim() : null;
                    }}
                    return out;
                }})()"""
            )
            for input_id in required_aria_ids:
                val = aria_report.get(input_id)
                self.assertIsNotNone(val, f"Missing expected DOM element #{input_id}")
                self.assertTrue(len(val) > 0, f"Input #{input_id} is missing a non-empty aria-label: {aria_report}")

            # 3. Inline #link-form-error inside #create-link-form renders on POST /api/links error & clears on reopen
            page.evaluate("document.getElementById('btn-open-create-link').click();")
            page.wait_for("!document.getElementById('create-link-modal').classList.contains('hidden')")
            has_inline_err = page.evaluate(
                """(() => {
                    const err = document.querySelector('#create-link-form #link-form-error');
                    return Boolean(err && err.classList.contains('hidden'));
                })()"""
            )
            self.assertTrue(has_inline_err, "Expected hidden #link-form-error inside #create-link-form on modal open")

            # Submit with whitespace-only welcome_message to trigger real server 400 error
            page.evaluate(
                """(() => {
                    document.getElementById('link-welcome-input').value = '   ';
                    document.getElementById('link-ttl-input').value = '1';
                    document.getElementById('create-link-form').dispatchEvent(
                        new Event('submit', { bubbles: true, cancelable: true })
                    );
                })()"""
            )
            page.wait_for(
                "!document.getElementById('link-form-error').classList.contains('hidden')",
                timeout=8.0,
                desc="inline #link-form-error to become visible after failed POST /api/links",
            )
            err_text = page.evaluate("document.getElementById('link-form-error').textContent.trim()")
            self.assertTrue(len(err_text) > 0, "Expected non-empty error message inside #link-form-error")
            self.assertFalse(
                page.evaluate("document.getElementById('create-link-modal').classList.contains('hidden')"),
                "Modal should remain open when link creation fails",
            )

            # Reopening modal must clear and hide #link-form-error
            page.evaluate("document.getElementById('cancel-create-link-btn').click();")
            page.wait_for("document.getElementById('create-link-modal').classList.contains('hidden')")
            page.evaluate("document.getElementById('btn-open-create-link').click();")
            page.wait_for("!document.getElementById('create-link-modal').classList.contains('hidden')")
            cleared = page.evaluate(
                """(() => {
                    const err = document.getElementById('link-form-error');
                    return Boolean(err && err.classList.contains('hidden') && err.textContent.trim() === '');
                })()"""
            )
            self.assertTrue(cleared, "Expected #link-form-error to reset when reopening #create-link-modal")
            page.evaluate("document.getElementById('cancel-create-link-btn').click();")

            # 4. Multi-viewport responsive check (desktop 1440x900, laptop 1280x800, mobile 390x844)
            for vw, vh in ((1440, 900), (1280, 800), (390, 844)):
                page.set_viewport(vw, vh)
                for tab in ("links", "grants", "keys", "audit", "settings"):
                    tab_js = json.dumps(tab)
                    page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"' + {tab_js} + '\"]').click();")
                    page.wait_for(f"document.getElementById('tab-' + {tab_js}).classList.contains('active')")
                    overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                    self.assertFalse(overflow, f"Viewport {vw}x{vh} overflow on tab {tab}")

            page.drain_events(0.1)
            self.assertEqual(page.page_errors, [], f"Uncaught page errors: {page.page_errors}")

    @req("REQ-007", "REQ-015")
    def test_public_visitor_inactive_link_hides_form_and_clean_static_assets(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        link = master.json(
            "POST",
            "/api/links",
            {
                "group_name": "Main_Whitelist",
                "welcome_message": "Will be revoked",
                "allow_private_ips": True,
                "max_uses": 1,
            },
            expected_status=201,
        )
        active_link: dict[str, Any] | None = None
        try:
            # 0. Active link becomes revoked while visitor form is open (direct mode) -> post-submit refresh must hide #link-form-section
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(f"{daemon.base_url}/l/{link['token']}")
                page.wait_for("!document.getElementById('link-form-section').classList.contains('hidden')")

                master.json("POST", f"/api/links/{link['id']}/revoke", {}, expected_status=200)
                page.evaluate(
                    """(() => {
                        document.getElementById('visitor-name-input').value = 'Late Visitor';
                        document.getElementById('visitor-submit-form').requestSubmit();
                    })()"""
                )
                page.wait_for(
                    "!document.getElementById('link-unavailable').classList.contains('hidden') && "
                    "document.getElementById('link-form-section').classList.contains('hidden')",
                    timeout=8.0,
                    desc="#link-unavailable shown and #link-form-section hidden after submitting revoked link",
                )
                page.drain_events(0.2)
                self.assertFalse(
                    page.evaluate("document.getElementById('link-unavailable').classList.contains('hidden')"),
                    "Expected #link-unavailable to be shown after submitting revoked link",
                )
                self.assertTrue(
                    page.evaluate("document.getElementById('link-form-section').classList.contains('hidden')"),
                    "Expected #link-form-section to be hidden once #link-unavailable is shown after submit refresh",
                )
                self.assertEqual(page.page_errors, [], f"Uncaught page errors: {page.page_errors}")

            # 1. Revoked / inactive link (!info.active branch) at desktop and mobile viewports
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(f"{daemon.base_url}/l/{link['token']}")
                page.wait_for("!document.getElementById('link-unavailable').classList.contains('hidden')")
                page.drain_events(0.2)

                self.assertTrue(
                    page.evaluate("document.getElementById('link-form-section').classList.contains('hidden')"),
                    "Expected #link-form-section to remain hidden when link is inactive/revoked",
                )
                self._assert_clean_visitor_assets(page, context="revoked /l/{token}")
                self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")

                # Mobile viewport check on unavailable portal
                page.set_viewport(390, 844)
                self.assertFalse(
                    page.evaluate("document.documentElement.scrollWidth > window.innerWidth"),
                    "Mobile overflow on unavailable visitor portal",
                )

            # 2. Valid served active visitor route /l/{token} must render DOM and /static/ assets cleanly (never //static/...)
            active_link = master.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Active asset prefix check",
                    "allow_private_ips": True,
                    "max_uses": 1,
                },
                expected_status=201,
            )
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(f"{daemon.base_url}/l/{active_link['token']}")
                page.wait_for("!document.getElementById('link-form-section').classList.contains('hidden')")
                page.drain_events(0.2)

                self.assertTrue(
                    page.evaluate("document.getElementById('link-unavailable').classList.contains('hidden')"),
                    "Expected #link-unavailable to remain hidden on active served /l/{token}",
                )
                self._assert_clean_visitor_assets(page, context="active /l/{token}")
                self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")

            # 3. Unknown token (!resp.ok branch) must also hide #link-form-section without static asset failures
            with HeadlessChromium() as page:
                page.set_viewport(390, 844)
                page.goto(f"{daemon.base_url}/l/nonexistent-blackbox-token")
                page.wait_for("!document.getElementById('link-unavailable').classList.contains('hidden')")
                page.drain_events(0.2)

                self.assertTrue(
                    page.evaluate("document.getElementById('link-form-section').classList.contains('hidden')"),
                    "Expected #link-form-section to remain hidden on 404 unknown link token",
                )
                self._assert_clean_visitor_assets(page, context="404 /l/nonexistent-blackbox-token")
        finally:
            if active_link is not None:
                master.json("DELETE", f"/api/links/{active_link['id']}", expected_status=(200, 204, 404))
            master.json("DELETE", f"/api/links/{link['id']}", expected_status=(200, 204, 404))

    @req("REQ-007", "REQ-008", "REQ-009", "REQ-015")
    def test_public_visitor_dual_stack_probe_enabled_daemon(self) -> None:
        vault = CTX["vault"]
        page_proxy = _ForwardingProxy(forwarded_for="10.20.30.40")
        v4_proxy = _ForwardingProxy(forwarded_for="10.20.30.40")
        v6_proxy = _ForwardingProxy(forwarded_for="fd00:abcd:1234:5678::99")
        probe_daemon = DaemonInstance(
            CTX["bin_path"],
            vault_url=vault.url(),
            vault_api_key=vault.vault_api_key,
            vault_signing_secret=vault.vault_signing_secret,
            extra_env={
                "IPV4_PROBE_URL": f"{v4_proxy.origin}/public/probe",
                "IPV6_PROBE_URL": f"{v6_proxy.origin}/public/probe",
                "PROBE_ALLOWED_ORIGIN": page_proxy.origin,
            },
        )
        try:
            probe_daemon.start(wait_ready=True)
            page_proxy.target_base = probe_daemon.base_url
            v4_proxy.target_base = probe_daemon.base_url
            v6_proxy.target_base = probe_daemon.base_url

            probe_master = probe_daemon.client()
            active_link = probe_master.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Dual-Stack Probe Welcome",
                    "allow_private_ips": True,
                    "max_uses": 1,
                },
                expected_status=201,
            )
            revoke_link = probe_master.json(
                "POST",
                "/api/links",
                {
                    "group_name": "Main_Whitelist",
                    "welcome_message": "Probe Revoke Check",
                    "allow_private_ips": True,
                    "max_uses": 1,
                },
                expected_status=201,
            )

            before_vault_len = len(vault.added_entries)
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(f"{page_proxy.origin}/l/{active_link['token']}")
                page.wait_for(
                    "!document.getElementById('link-form-section').classList.contains('hidden') && "
                    "document.getElementById('probe-v4-status').textContent.includes('10.20.30.40') && "
                    "document.getElementById('probe-v6-status').textContent.includes('fd00:abcd:1234:5678')",
                    timeout=10.0,
                    desc="dual-stack probe chips to populate on probe-enabled daemon",
                )
                page.evaluate(
                    """(() => {
                        document.getElementById('visitor-name-input').value = 'Probe Visitor';
                        document.getElementById('visitor-submit-form').requestSubmit();
                    })()"""
                )
                page.wait_for(
                    "!document.getElementById('link-success-section').classList.contains('hidden') && "
                    "document.getElementById('link-form-section').classList.contains('hidden')",
                    timeout=8.0,
                    desc="#link-success-section after dual-stack probe submission",
                )
                page.drain_events(0.2)

                result = page.evaluate(
                    """(() => ({
                        name: document.getElementById('result-visitor-name')?.textContent || '',
                        ipv4: document.getElementById('result-ipv4')?.textContent || '',
                        ipv6: document.getElementById('result-ipv6')?.textContent || '',
                        welcome: document.getElementById('welcome-message-box')?.textContent || '',
                    }))()"""
                )
                self.assertIn("Probe Visitor", result["name"])
                self.assertIn("10.20.30.40/32", result["ipv4"])
                self.assertIn("fd00:abcd:1234:5678::/64", result["ipv6"])
                self.assertIn("Dual-Stack Probe Welcome", result["welcome"])

                pushed = {e["target_address"] for e in vault.added_entries[before_vault_len:]}
                self.assertIn("10.20.30.40/32", pushed)
                self.assertIn("fd00:abcd:1234:5678::/64", pushed)

                page.set_viewport(390, 844)
                self.assertFalse(
                    page.evaluate("document.documentElement.scrollWidth > window.innerWidth"),
                    "Mobile overflow on probe-enabled visitor success view",
                )
                self._assert_clean_visitor_assets(page, context="probe-enabled /l/{token} success")
                self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")

            # Probe-enabled daemon: revoking link while visitor form + proofs are loaded -> submit refreshes to #link-unavailable
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(f"{page_proxy.origin}/l/{revoke_link['token']}")
                page.wait_for(
                    "!document.getElementById('link-form-section').classList.contains('hidden') && "
                    "document.getElementById('probe-v4-status').textContent.includes('10.20.30.40') && "
                    "document.getElementById('probe-v6-status').textContent.includes('fd00:abcd:1234:5678')",
                    timeout=10.0,
                    desc="dual-stack probes before revoke",
                )
                probe_master.json("POST", f"/api/links/{revoke_link['id']}/revoke", {}, expected_status=200)
                page.evaluate(
                    """(() => {
                        document.getElementById('visitor-name-input').value = 'Late Probe Visitor';
                        document.getElementById('visitor-submit-form').requestSubmit();
                    })()"""
                )
                page.wait_for(
                    "!document.getElementById('link-unavailable').classList.contains('hidden') && "
                    "document.getElementById('link-form-section').classList.contains('hidden')",
                    timeout=8.0,
                    desc="#link-unavailable shown after submitting revoked probe-enabled link",
                )
                page.drain_events(0.2)
                self.assertFalse(
                    page.evaluate("document.getElementById('link-unavailable').classList.contains('hidden')"),
                    "Expected #link-unavailable visible after submitting revoked probe-enabled link",
                )
                self.assertTrue(
                    page.evaluate("document.getElementById('link-form-section').classList.contains('hidden')"),
                    "Expected #link-form-section hidden after submitting revoked probe-enabled link",
                )
                self.assertEqual(page.page_errors, [], f"Uncaught page errors: {page.page_errors}")
        finally:
            probe_daemon.stop(cleanup=True)
            page_proxy.close()
            v4_proxy.close()
            v6_proxy.close()
