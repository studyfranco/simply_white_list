'use strict';

(function () {
    const el = (id) => document.getElementById(id);

    const pathname = window.location.pathname || '';
    const tokenMatch = pathname.match(/\/l\/([^/]+)\/?$/);
    const token = tokenMatch ? decodeURIComponent(tokenMatch[1]) : '';
    const mountBase = pathname.replace(/\/l\/[^/]+\/?$/, '').replace(/\/+$/, '');

    const probeState = {
        v4ProofToken: null,
        v6ProofToken: null
    };

    async function runProbe(url, expectedFamily, chipEl) {
        if (!url) {
            chipEl.textContent = 'Direct connection fallback';
            chipEl.className = 'probe-chip-value text-muted';
            return null;
        }
        try {
            const resp = await fetch(url, { mode: 'cors', cache: 'no-store' });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok || data.family !== expectedFamily || !data.proof_token) {
                chipEl.textContent = data.error || 'Unavailable';
                chipEl.className = 'probe-chip-value text-muted';
                return null;
            }
            chipEl.textContent = data.normalized_ip;
            chipEl.className = 'probe-chip-value badge-success';
            return data.proof_token;
        } catch {
            chipEl.textContent = 'Not reachable on this network';
            chipEl.className = 'probe-chip-value text-muted';
            return null;
        }
    }

    async function initializePage() {
        if (!token) {
            el('link-loading').classList.add('hidden');
            el('link-unavailable').textContent = 'Invalid whitelist link URL.';
            el('link-unavailable').classList.remove('hidden');
            return;
        }

        try {
            const resp = await fetch(`${mountBase}/public/links/${encodeURIComponent(token)}`, {
                cache: 'no-store'
            });
            const info = await resp.json().catch(() => ({}));
            el('link-loading').classList.add('hidden');

            if (!resp.ok) {
                el('link-unavailable').textContent = info.error || 'This whitelist link was not found.';
                el('link-unavailable').classList.remove('hidden');
                return;
            }

            if (!info.active) {
                el('link-unavailable').textContent = `This whitelist link is unavailable (status: ${info.status}).`;
                el('link-unavailable').classList.remove('hidden');
                return;
            }

            el('link-form-section').classList.remove('hidden');

            const [v4Tok, v6Tok] = await Promise.all([
                runProbe(info.ipv4_probe_url, 'v4', el('probe-v4-status')),
                runProbe(info.ipv6_probe_url, 'v6', el('probe-v6-status'))
            ]);
            probeState.v4ProofToken = v4Tok;
            probeState.v6ProofToken = v6Tok;
        } catch {
            el('link-loading').classList.add('hidden');
            el('link-unavailable').textContent = 'Unable to contact whitelist server.';
            el('link-unavailable').classList.remove('hidden');
        }
    }

    el('visitor-submit-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        el('submit-error').classList.add('hidden');
        const submitBtn = el('submit-btn');
        submitBtn.disabled = true;

        try {
            const resp = await fetch(`${mountBase}/public/links/${encodeURIComponent(token)}/submit`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    visitor_name: el('visitor-name-input').value,
                    v4_proof_token: probeState.v4ProofToken,
                    v6_proof_token: probeState.v6ProofToken
                })
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
                el('submit-error').textContent = data.error || `Registration failed (HTTP ${resp.status})`;
                el('submit-error').classList.remove('hidden');
                submitBtn.disabled = false;
                return;
            }

            el('link-form-section').classList.add('hidden');
            el('result-visitor-name').textContent = data.visitor_name || '-';
            el('result-ipv4').textContent = data.detected_ipv4 || 'Not detected';
            el('result-ipv6').textContent = data.detected_ipv6 || 'Not detected';
            if (data.whitelist_expires_at) {
                let formattedExpiry = data.whitelist_expires_at;
                try {
                    formattedExpiry = new Date(data.whitelist_expires_at).toLocaleString();
                } catch {
                    formattedExpiry = data.whitelist_expires_at;
                }
                el('result-validity').textContent =
                    `Until ${formattedExpiry} (${data.whitelist_duration_days}d + daily cleanup)`;
            } else {
                el('result-validity').textContent = 'Permanent (infinite)';
            }
            el('welcome-message-box').textContent = data.welcome_message || '';

            if (Array.isArray(data.warnings) && data.warnings.length > 0) {
                el('result-warnings').textContent = data.warnings.join(' ');
                el('result-warnings').classList.remove('hidden');
            }
            el('link-success-section').classList.remove('hidden');
        } catch {
            el('submit-error').textContent = 'Network error while submitting request.';
            el('submit-error').classList.remove('hidden');
            submitBtn.disabled = false;
        }
    });

    initializePage();
})();
