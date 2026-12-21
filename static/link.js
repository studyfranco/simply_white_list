'use strict';

(function () {
    const el = (id) => document.getElementById(id);

    const pathname = window.location.pathname || '';
    const tokenMatch = pathname.match(/\/l\/([^/]+)\/?$/);
    let token = '';
    if (tokenMatch) {
        try {
            token = decodeURIComponent(tokenMatch[1]);
        } catch {
            token = '';
        }
    }
    const mountBase = pathname.replace(/\/l\/[^/]+\/?$/, '').replace(/\/+$/, '');

    const probeState = {
        v4ProofToken: null,
        v6ProofToken: null
    };

    function isPrivateOrReservedIp(ip) {
        if (!ip || typeof ip !== 'string') return false;
        const clean = ip.split('/')[0].trim().toLowerCase();
        if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
            const parts = clean.split('.').map(Number);
            if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
            if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
            if (parts[0] === 192 && parts[1] === 168) return true;
            if (parts[0] === 169 && parts[1] === 254) return true;
            if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
            return false;
        }
        return (
            clean === '::1' ||
            clean.startsWith('fc') ||
            clean.startsWith('fd') ||
            clean.startsWith('fe80:')
        );
    }

    function unavailableMessage(status) {
        switch (status) {
            case 'revoked':
                return 'This whitelist invitation has been revoked by an administrator.';
            case 'expired':
                return 'This whitelist invitation has expired and can no longer be used.';
            case 'exhausted':
                return 'This whitelist invitation has already reached its maximum number of uses.';
            default:
                return `This whitelist invitation is no longer active (${status || 'unavailable'}).`;
        }
    }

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
            chipEl.className = 'probe-chip-value badge badge-success';
            return {
                proofToken: data.proof_token,
                isPrivate: data.is_private === true || (data.is_private === undefined && isPrivateOrReservedIp(data.normalized_ip)),
                ip: data.normalized_ip
            };
        } catch {
            chipEl.textContent = 'Not reachable on this network';
            chipEl.className = 'probe-chip-value text-muted';
            return null;
        }
    }

    async function initializePage() {
        if (!token) {
            el('link-loading').classList.add('hidden');
            el('link-form-section').classList.add('hidden');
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
                el('link-form-section').classList.add('hidden');
                el('link-unavailable').textContent = info.error || 'This whitelist link was not found.';
                el('link-unavailable').classList.remove('hidden');
                return;
            }

            if (!info.active) {
                el('link-form-section').classList.add('hidden');
                el('link-unavailable').textContent = unavailableMessage(info.status);
                el('link-unavailable').classList.remove('hidden');
                return;
            }

            el('link-form-section').classList.remove('hidden');
            if (document.activeElement === document.body) {
                el('visitor-name-input').focus();
            }

            const [v4Res, v6Res] = await Promise.all([
                runProbe(info.ipv4_probe_url, 'v4', el('probe-v4-status')),
                runProbe(info.ipv6_probe_url, 'v6', el('probe-v6-status'))
            ]);
            probeState.v4ProofToken = v4Res ? v4Res.proofToken : null;
            probeState.v6ProofToken = v6Res ? v6Res.proofToken : null;

            const lanWarn = el('probe-lan-warning');
            const privateFound = (v4Res && v4Res.isPrivate) || (v6Res && v6Res.isPrivate);
            if (privateFound && info.allow_private_ips === false) {
                lanWarn.textContent =
                    'A local/private IP address was detected, and this link only accepts public IP addresses. Private addresses will be ignored unless at least one public IP is reachable.';
                lanWarn.classList.remove('hidden');
            } else {
                lanWarn.classList.add('hidden');
            }
        } catch {
            el('link-loading').classList.add('hidden');
            el('link-form-section').classList.add('hidden');
            el('link-unavailable').textContent = 'Unable to contact whitelist server.';
            el('link-unavailable').classList.remove('hidden');
        }
    }

    el('visitor-submit-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        el('submit-error').classList.add('hidden');
        const visitorName = el('visitor-name-input').value.trim();
        if (!visitorName) {
            el('submit-error').textContent = 'Please enter your name or device label.';
            el('submit-error').classList.remove('hidden');
            el('visitor-name-input').focus();
            return;
        }
        const submitBtn = el('submit-btn');
        const defaultBtnLabel = submitBtn.dataset.defaultLabel || submitBtn.textContent;
        submitBtn.dataset.defaultLabel = defaultBtnLabel;
        submitBtn.disabled = true;
        submitBtn.textContent = 'Registering...';

        try {
            const resp = await fetch(`${mountBase}/public/links/${encodeURIComponent(token)}/submit`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    visitor_name: visitorName,
                    v4_proof_token: probeState.v4ProofToken,
                    v6_proof_token: probeState.v6ProofToken
                })
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
                el('submit-error').textContent = data.error || `Registration failed (HTTP ${resp.status})`;
                el('submit-error').classList.remove('hidden');
                if (
                    probeState.v4ProofToken ||
                    probeState.v6ProofToken ||
                    resp.status === 410 ||
                    resp.status === 404
                ) {
                    await initializePage().catch(() => {});
                }
                submitBtn.disabled = false;
                submitBtn.textContent = defaultBtnLabel;
                return;
            }

            el('link-form-section').classList.add('hidden');
            el('result-visitor-name').textContent = data.visitor_name || '-';
            el('result-ipv4').textContent = data.detected_ipv4 || 'Not detected';
            el('result-ipv6').textContent = data.detected_ipv6 || 'Not detected';
            if (data.whitelist_expires_at) {
                let formattedExpiry = data.whitelist_expires_at;
                try {
                    const parsed = new Date(data.whitelist_expires_at);
                    formattedExpiry = Number.isNaN(parsed.getTime())
                        ? data.whitelist_expires_at
                        : parsed.toLocaleString();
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
            if (probeState.v4ProofToken || probeState.v6ProofToken) {
                await initializePage().catch(() => {});
            }
            submitBtn.disabled = false;
            submitBtn.textContent = defaultBtnLabel;
        }
    });

    initializePage();
})();
