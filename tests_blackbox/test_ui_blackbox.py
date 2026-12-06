"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

import json
import unittest

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient, req


class UiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests for REQ-014 and REQ-015."""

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
                    page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"{tab}\"]').click();")
                    page.wait_for(f"document.getElementById('tab-{tab}').classList.contains('active')")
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
                    page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"{tab}\"]').click();")
                    page.wait_for(f"document.getElementById('tab-{tab}').classList.contains('active')")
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
