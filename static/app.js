'use strict';

(function () {
    const el = (id) => document.getElementById(id);

    const STORAGE_KEY_API = 'swl_api_key';
    const STORAGE_KEY_SECRET = 'swl_signing_secret';
    const STORAGE_KEY_BASE = 'swl_api_base';

    const state = {
        apiKey: sessionStorage.getItem(STORAGE_KEY_API) || '',
        signingSecret: sessionStorage.getItem(STORAGE_KEY_SECRET) || '',
        apiBase: localStorage.getItem(STORAGE_KEY_BASE) || '',
        me: null,
        vaultGroups: [],
        allKeys: [],
        auditOffset: 0,
        auditLimit: 50,
        activeEditKeyId: null,
        activeGroupsKeyId: null,
        pendingDeleteKeyId: null
    };

    function detectedPathBase() {
        let p = window.location.pathname || '/';
        if (p.endsWith('/index.html')) {
            p = p.slice(0, -'/index.html'.length);
        }
        return p.replace(/\/+$/, '');
    }

    function requestBase() {
        const override = (state.apiBase || '').trim().replace(/\/+$/, '');
        if (override) {
            return override.startsWith('/') ? override : `/${override}`;
        }
        return detectedPathBase();
    }

    function fullShareUrl(sharePath) {
        const cleanShare = sharePath.startsWith('/') ? sharePath : `/${sharePath}`;
        return `${window.location.origin}${requestBase()}${cleanShare}`;
    }

    // Compact pure-JS SHA-256 + HMAC-SHA256 fallback used only when WebCrypto SubtleCrypto is
    // unavailable (for example, plain HTTP on a LAN IP).
    function sha256Bytes(messageBytes) {
        const K = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ];
        const H = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ];
        const bitLen = messageBytes.length * 8;
        const paddedLen = Math.ceil((messageBytes.length + 9) / 64) * 64;
        const padded = new Uint8Array(paddedLen);
        padded.set(messageBytes);
        padded[messageBytes.length] = 0x80;
        const view = new DataView(padded.buffer);
        view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
        view.setUint32(paddedLen - 4, bitLen >>> 0, false);

        const w = new Uint32Array(64);
        const rotr = (x, n) => (x >>> n) | (x << (32 - n));

        for (let offset = 0; offset < paddedLen; offset += 64) {
            for (let i = 0; i < 16; i++) {
                w[i] = view.getUint32(offset + i * 4, false);
            }
            for (let i = 16; i < 64; i++) {
                const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            let [a, b, c, d, e, f, g, h] = H;
            for (let i = 0; i < 64; i++) {
                const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                const ch = (e & f) ^ (~e & g);
                const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
                const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const temp2 = (S0 + maj) >>> 0;
                h = g; g = f; f = e; e = (d + temp1) >>> 0;
                d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
            }
            H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
            H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
            H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
            H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
        }

        const out = new Uint8Array(32);
        const outView = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) {
            outView.setUint32(i * 4, H[i], false);
        }
        return out;
    }

    function hmacSha256HexFallback(secret, message) {
        const encoder = new TextEncoder();
        let keyBytes = encoder.encode(secret);
        if (keyBytes.length > 64) {
            keyBytes = sha256Bytes(keyBytes);
        }
        const block = new Uint8Array(64);
        block.set(keyBytes);
        const oPad = new Uint8Array(64);
        const iPad = new Uint8Array(64);
        for (let i = 0; i < 64; i++) {
            oPad[i] = block[i] ^ 0x5c;
            iPad[i] = block[i] ^ 0x36;
        }
        const msgBytes = encoder.encode(message);
        const inner = new Uint8Array(64 + msgBytes.length);
        inner.set(iPad);
        inner.set(msgBytes, 64);
        const innerHash = sha256Bytes(inner);
        const outer = new Uint8Array(64 + 32);
        outer.set(oPad);
        outer.set(innerHash, 64);
        const digest = sha256Bytes(outer);
        return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
    }

    async function signCanonicalV1(method, targetPath, timestamp, rawBody) {
        const message = `${method}\n${targetPath}\n${timestamp}\n${rawBody}`;
        if (window.crypto && window.crypto.subtle) {
            const encoder = new TextEncoder();
            const key = await window.crypto.subtle.importKey(
                'raw',
                encoder.encode(state.signingSecret),
                { name: 'HMAC', hash: 'SHA-256' },
                false,
                ['sign']
            );
            const sig = await window.crypto.subtle.sign('HMAC', key, encoder.encode(message));
            const hex = Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
            return `sha256=${hex}`;
        }
        return `sha256=${hmacSha256HexFallback(state.signingSecret, message)}`;
    }

    const lastSignedAt = new Map();

    function nextUniqueTimestamp(sigKey) {
        let now = Math.floor(Date.now() / 1000);
        const prev = lastSignedAt.get(sigKey);
        if (prev !== undefined && now <= prev) {
            now = prev + 1;
        }
        if (lastSignedAt.size > 512) {
            lastSignedAt.clear();
        }
        lastSignedAt.set(sigKey, now);
        return String(now);
    }

    async function apiFetch(apiPath, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        const rawBody = options.body !== undefined ? JSON.stringify(options.body) : '';
        const signTarget = `/api${apiPath}`;
        const timestamp = nextUniqueTimestamp(`${state.apiKey}:${method}:${signTarget}:${rawBody}`);
        const signature = await signCanonicalV1(method, signTarget, timestamp, rawBody);

        const headers = {
            'X-API-Key': state.apiKey,
            'X-Timestamp': timestamp,
            'X-Signature-256': signature
        };
        if (options.body !== undefined) {
            headers['Content-Type'] = 'application/json';
        }

        const resp = await fetch(`${requestBase()}${signTarget}`, {
            method,
            headers,
            body: options.body !== undefined ? rawBody : undefined
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
            const err = new Error(data.error || `HTTP ${resp.status}`);
            err.status = resp.status;
            err.data = data;
            throw err;
        }
        return data;
    }

    function showToast(msg, isError = false) {
        const container = el('toast-container');
        const toast = document.createElement('div');
        toast.className = `toast ${isError ? 'toast-error' : 'toast-success'} visible`;
        toast.textContent = msg;
        container.appendChild(toast);
        setTimeout(() => {
            toast.classList.remove('visible');
            setTimeout(() => toast.remove(), 300);
        }, 3500);
    }

    async function copyText(text, label = 'Copied') {
        try {
            await navigator.clipboard.writeText(text);
            showToast(label);
        } catch {
            showToast('Clipboard blocked; copy manually from box', true);
        }
    }

    function formatDate(iso) {
        if (!iso) return '-';
        try {
            return new Date(iso).toLocaleString();
        } catch {
            return iso;
        }
    }

    function statusBadge(status) {
        const span = document.createElement('span');
        const map = {
            active: 'badge badge-success',
            exhausted: 'badge badge-warning',
            expired: 'badge badge-danger',
            revoked: 'badge badge-danger'
        };
        span.className = map[status] || 'badge';
        span.textContent = status;
        return span;
    }

    function setModalVisible(id, visible) {
        el(id).classList.toggle('hidden', !visible);
    }

    function switchTab(tabName) {
        document.querySelectorAll('.tab-btn').forEach((btn) => {
            btn.classList.toggle('active', btn.dataset.tab === tabName);
        });
        document.querySelectorAll('.tab-panel').forEach((panel) => {
            panel.classList.toggle('active', panel.id === `tab-${tabName}`);
        });

        if (tabName === 'links') loadLinks();
        if (tabName === 'grants' && state.me?.is_master) loadGrants();
        if (tabName === 'keys' && state.me?.is_master) loadKeys();
        if (tabName === 'audit' && state.me?.is_master) loadAuditLogs();
        if (tabName === 'settings' && state.me?.is_master) loadSettings();
    }

    function cleanupTimeLabel() {
        const limits = state.me?.link_limits;
        if (!limits) return '05:00';
        const hh = String(limits.whitelist_cleanup_hour ?? 5).padStart(2, '0');
        const mm = String(limits.whitelist_cleanup_minute ?? 0).padStart(2, '0');
        return `${hh}:${mm}`;
    }

    function grantStatusBadge(grant) {
        const span = document.createElement('span');
        const expMs = new Date(grant.expires_at).getTime();
        if (!Number.isNaN(expMs) && expMs <= Date.now()) {
            span.className = 'badge badge-warning';
            span.textContent = 'due (awaiting sweep)';
            return span;
        }
        span.className = 'badge badge-success';
        span.textContent = 'scheduled';
        return span;
    }

    async function loadGrants() {
        const statusFilter = el('grants-status-filter').value;
        const query = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
        try {
            const resp = await apiFetch(`/grants${query}`);
            const tbody = el('grants-table-body');
            tbody.innerHTML = '';
            if (!resp.grants.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 5;
                td.className = 'table-empty';
                td.textContent = 'No pending Vault whitelist deletions scheduled.';
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            resp.grants.forEach((g) => {
                const tr = document.createElement('tr');

                const tdTarget = document.createElement('td');
                tdTarget.className = 'font-mono';
                tdTarget.textContent = g.target_address;

                const tdGroup = document.createElement('td');
                const grpBadge = document.createElement('span');
                grpBadge.className = 'badge badge-info';
                grpBadge.textContent = g.vault_group_name;
                tdGroup.appendChild(grpBadge);

                const tdRet = document.createElement('td');
                const top = document.createElement('div');
                top.textContent = formatDate(g.expires_at);
                const sub = document.createElement('div');
                sub.className = 'text-muted text-sm';
                sub.textContent = `Daily ${cleanupTimeLabel()} sweep`;
                tdRet.append(top, sub);

                const tdStatus = document.createElement('td');
                tdStatus.appendChild(grantStatusBadge(g));

                const tdActions = document.createElement('td');
                const wrap = document.createElement('div');
                wrap.className = 'row-actions-group';
                const revokeBtn = document.createElement('button');
                revokeBtn.type = 'button';
                revokeBtn.className = 'btn btn-danger btn-sm';
                revokeBtn.textContent = 'Revoke in Vault';
                revokeBtn.addEventListener('click', async () => {
                    try {
                        await apiFetch(`/grants/${g.id}/revoke`, { method: 'POST' });
                        showToast(`Removed ${g.target_address} from ${g.vault_group_name}`);
                        loadGrants();
                    } catch (err) {
                        showToast(err.message, true);
                    }
                });
                wrap.appendChild(revokeBtn);
                tdActions.appendChild(wrap);

                tr.append(tdTarget, tdGroup, tdRet, tdStatus, tdActions);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function loadVaultGroups() {
        const groupSelect = el('link-group-select');
        groupSelect.innerHTML = '';
        try {
            const groups = await apiFetch('/vault-groups');
            state.vaultGroups = groups;
            if (groups.length === 0) {
                const opt = document.createElement('option');
                opt.value = '';
                opt.textContent = 'No permitted Vault whitelist groups';
                groupSelect.appendChild(opt);
            } else {
                groups.forEach((g) => {
                    const opt = document.createElement('option');
                    opt.value = g.name;
                    opt.textContent = g.description ? `${g.name} — ${g.description}` : g.name;
                    groupSelect.appendChild(opt);
                });
            }

            if (state.me?.is_master) {
                renderCreateKeyGroupCheckboxes(groups);
            }
        } catch (err) {
            const opt = document.createElement('option');
            opt.value = '';
            opt.textContent = `Vault unavailable (${err.message})`;
            groupSelect.appendChild(opt);
        }
    }

    function renderCreateKeyGroupCheckboxes(groups) {
        const container = el('create-key-groups-list');
        container.innerHTML = '';
        if (!groups.length) {
            const span = document.createElement('span');
            span.className = 'text-muted text-sm';
            span.textContent = 'No whitelist groups found in linked Vault.';
            container.appendChild(span);
            return;
        }
        groups.forEach((g) => {
            const label = document.createElement('label');
            label.className = 'checkbox-row';
            const input = document.createElement('input');
            input.type = 'checkbox';
            input.value = g.name;
            const text = document.createElement('span');
            text.textContent = g.name;
            label.append(input, text);
            container.appendChild(label);
        });
    }

    async function loadLinks() {
        const statusFilter = el('links-status-filter').value;
        const query = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
        try {
            const resp = await apiFetch(`/links${query}`);
            const tbody = el('links-table-body');
            tbody.innerHTML = '';
            if (!resp.links.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 8;
                td.className = 'table-empty';
                td.textContent = 'No whitelist links found.';
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            resp.links.forEach((link) => {
                const tr = document.createElement('tr');

                const tdTok = document.createElement('td');
                const code = document.createElement('div');
                code.className = 'font-mono';
                code.textContent = `${link.token_prefix}...`;
                const owner = document.createElement('div');
                owner.className = 'text-muted text-sm';
                owner.textContent = link.owner_key_name;
                tdTok.append(code, owner);

                const tdGrp = document.createElement('td');
                const grpBadge = document.createElement('span');
                grpBadge.className = 'badge badge-info';
                grpBadge.textContent = link.vault_group_name;
                tdGrp.appendChild(grpBadge);

                const tdCause = document.createElement('td');
                tdCause.textContent = link.cause_note || '-';

                const tdPolicy = document.createElement('td');
                const durSpan = document.createElement('div');
                durSpan.textContent =
                    link.whitelist_duration_days === 0
                        ? '∞ permanent'
                        : `${link.whitelist_duration_days}d + ${cleanupTimeLabel()}`;
                const lanSpan = document.createElement('div');
                lanSpan.className = 'text-muted text-sm';
                lanSpan.textContent = link.allow_private_ips ? 'Local IPs: allowed' : 'Public IPs only';
                tdPolicy.append(durSpan, lanSpan);

                const tdUses = document.createElement('td');
                tdUses.textContent = link.max_uses === 0 ? `${link.used_count} / ∞` : `${link.used_count} / ${link.max_uses}`;

                const tdExp = document.createElement('td');
                tdExp.textContent = formatDate(link.expires_at);

                const tdStatus = document.createElement('td');
                tdStatus.appendChild(statusBadge(link.status));

                const tdActions = document.createElement('td');
                const wrap = document.createElement('div');
                wrap.className = 'row-actions-group';

                const copyBtn = document.createElement('button');
                copyBtn.type = 'button';
                copyBtn.className = 'btn btn-secondary btn-sm';
                copyBtn.textContent = 'Copy URL';
                copyBtn.addEventListener('click', () => copyText(fullShareUrl(link.share_path), 'Link URL copied'));

                const detailsBtn = document.createElement('button');
                detailsBtn.type = 'button';
                detailsBtn.className = 'btn btn-secondary btn-sm';
                detailsBtn.textContent = 'Details';
                detailsBtn.addEventListener('click', () => openLinkDetails(link.id));

                wrap.append(copyBtn, detailsBtn);

                if (link.status === 'active') {
                    const revokeBtn = document.createElement('button');
                    revokeBtn.type = 'button';
                    revokeBtn.className = 'btn btn-danger btn-sm';
                    revokeBtn.textContent = 'Revoke';
                    revokeBtn.addEventListener('click', async () => {
                        try {
                            await apiFetch(`/links/${link.id}/revoke`, { method: 'POST' });
                            showToast('Link revoked');
                            loadLinks();
                        } catch (err) {
                            showToast(err.message, true);
                        }
                    });
                    wrap.appendChild(revokeBtn);
                }

                const delBtn = document.createElement('button');
                delBtn.type = 'button';
                delBtn.className = 'btn btn-danger btn-sm';
                delBtn.textContent = 'Delete';
                delBtn.addEventListener('click', async () => {
                    try {
                        await apiFetch(`/links/${link.id}`, { method: 'DELETE' });
                        showToast('Link deleted');
                        loadLinks();
                    } catch (err) {
                        showToast(err.message, true);
                    }
                });
                wrap.appendChild(delBtn);

                tdActions.appendChild(wrap);
                tr.append(tdTok, tdGrp, tdCause, tdPolicy, tdUses, tdExp, tdStatus, tdActions);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function openLinkDetails(linkId) {
        try {
            const data = await apiFetch(`/links/${linkId}`);
            const summary = el('link-details-summary');
            summary.innerHTML = '';
            const items = [
                ['Vault Group', data.link.vault_group_name],
                ['Owner Key', data.link.owner_key_name],
                ['Status', data.link.status],
                ['Uses', data.link.max_uses === 0 ? `${data.link.used_count} / unlimited` : `${data.link.used_count} / ${data.link.max_uses}`],
                ['Whitelist Retention', data.link.whitelist_duration_days === 0 ? 'Infinite (permanent)' : `${data.link.whitelist_duration_days}d + until ${cleanupTimeLabel()}`],
                ['Local / Private IPs', data.link.allow_private_ips ? 'Allowed (RFC1918 / ULA)' : 'Rejected (public IPs only)'],
                ['Cause Note', data.link.cause_note || '(none)'],
                ['Welcome Message', data.link.welcome_message]
            ];
            items.forEach(([k, v]) => {
                const div = document.createElement('div');
                div.className = 'kv-item';
                const ks = document.createElement('span');
                ks.className = 'kv-key';
                ks.textContent = k;
                const vs = document.createElement('span');
                vs.className = 'kv-value';
                vs.textContent = v;
                div.append(ks, vs);
                summary.appendChild(div);
            });

            el('modal-link-url-input').value = fullShareUrl(data.link.share_path);

            const tbody = el('link-usages-body');
            tbody.innerHTML = '';
            if (!data.usages.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 6;
                td.className = 'table-empty';
                td.textContent = 'No visitor submissions yet.';
                tr.appendChild(td);
                tbody.appendChild(tr);
            } else {
                data.usages.forEach((u) => {
                    const tr = document.createElement('tr');
                    [
                        u.visitor_name,
                        u.detected_ipv4 || '-',
                        u.detected_ipv6_cidr || '-',
                        u.applied_cause,
                        u.client_ip,
                        formatDate(u.created_at)
                    ].forEach((val) => {
                        const td = document.createElement('td');
                        td.textContent = val;
                        tr.appendChild(td);
                    });
                    tbody.appendChild(tr);
                });
            }
            setModalVisible('link-details-modal', true);
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function loadKeys() {
        try {
            const keys = await apiFetch('/keys');
            state.allKeys = keys;
            const tbody = el('keys-table-body');
            tbody.innerHTML = '';

            keys.forEach((k) => {
                const tr = document.createElement('tr');

                const tdName = document.createElement('td');
                const nameDiv = document.createElement('div');
                nameDiv.textContent = k.name;
                const prefDiv = document.createElement('div');
                prefDiv.className = 'font-mono text-muted text-sm';
                prefDiv.textContent = `${k.prefix}...`;
                tdName.append(nameDiv, prefDiv);

                const tdTier = document.createElement('td');
                const badge = document.createElement('span');
                badge.className = k.is_master ? 'badge badge-tier badge-master' : 'badge badge-tier badge-daughter';
                badge.textContent = k.is_master ? 'Master' : 'Daughter';
                tdTier.appendChild(badge);

                const tdGroups = document.createElement('td');
                if (k.is_master) {
                    const span = document.createElement('span');
                    span.className = 'badge badge-highlight';
                    span.textContent = 'All Whitelist Groups';
                    tdGroups.appendChild(span);
                } else if (!k.allowed_groups.length) {
                    const span = document.createElement('span');
                    span.className = 'text-muted text-sm';
                    span.textContent = 'None';
                    tdGroups.appendChild(span);
                } else {
                    const wrap = document.createElement('div');
                    wrap.className = 'group-pill-list';
                    k.allowed_groups.forEach((g) => {
                        const pill = document.createElement('span');
                        pill.className = 'badge badge-info';
                        pill.textContent = g.vault_group_name;
                        wrap.appendChild(pill);
                    });
                    tdGroups.appendChild(wrap);
                }

                const tdBound = document.createElement('td');
                tdBound.className = 'font-mono text-sm';
                tdBound.textContent = k.bound_ips || 'Any IP';

                const tdCount = document.createElement('td');
                tdCount.textContent = String(k.owned_link_count);

                const tdActions = document.createElement('td');
                const wrap = document.createElement('div');
                wrap.className = 'row-actions-group';

                const editBtn = document.createElement('button');
                editBtn.type = 'button';
                editBtn.className = 'btn btn-secondary btn-sm';
                editBtn.textContent = 'Edit';
                editBtn.addEventListener('click', () => {
                    state.activeEditKeyId = k.id;
                    el('edit-key-name-input').value = k.name;
                    el('edit-key-bound-ips-input').value = k.bound_ips || '';
                    setModalVisible('edit-key-modal', true);
                });
                wrap.appendChild(editBtn);

                if (!k.is_master) {
                    const groupsBtn = document.createElement('button');
                    groupsBtn.type = 'button';
                    groupsBtn.className = 'btn btn-secondary btn-sm';
                    groupsBtn.textContent = 'Groups';
                    groupsBtn.addEventListener('click', () => openKeyGroupsModal(k));
                    wrap.appendChild(groupsBtn);
                }

                const rotKeyBtn = document.createElement('button');
                rotKeyBtn.type = 'button';
                rotKeyBtn.className = 'btn btn-secondary btn-sm';
                rotKeyBtn.textContent = 'Rotate Key';
                rotKeyBtn.addEventListener('click', async () => {
                    try {
                        const res = await apiFetch(`/keys/${k.id}/rotate`, { method: 'POST' });
                        el('secret-reveal-title').textContent = `Rotated API Key (${k.name})`;
                        el('secret-reveal-value-input').value = res.api_key;
                        setModalVisible('secret-reveal-modal', true);
                        loadKeys();
                    } catch (err) {
                        showToast(err.message, true);
                    }
                });
                wrap.appendChild(rotKeyBtn);

                const rotSecBtn = document.createElement('button');
                rotSecBtn.type = 'button';
                rotSecBtn.className = 'btn btn-secondary btn-sm';
                rotSecBtn.textContent = 'Rotate Secret';
                rotSecBtn.addEventListener('click', async () => {
                    try {
                        const res = await apiFetch(`/keys/${k.id}/rotate-secret`, { method: 'POST' });
                        el('secret-reveal-title').textContent = `Rotated Signing Secret (${k.name})`;
                        el('secret-reveal-value-input').value = res.signing_secret;
                        setModalVisible('secret-reveal-modal', true);
                    } catch (err) {
                        showToast(err.message, true);
                    }
                });
                wrap.appendChild(rotSecBtn);

                if (!k.is_master) {
                    const delBtn = document.createElement('button');
                    delBtn.type = 'button';
                    delBtn.className = 'btn btn-danger btn-sm';
                    delBtn.textContent = 'Delete';
                    delBtn.addEventListener('click', () => handleDeleteKey(k));
                    wrap.appendChild(delBtn);
                }

                tdActions.appendChild(wrap);
                tr.append(tdName, tdTier, tdGroups, tdBound, tdCount, tdActions);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function handleDeleteKey(k) {
        try {
            await apiFetch(`/keys/${k.id}`, { method: 'DELETE' });
            showToast(`Key '${k.name}' deleted`);
            loadKeys();
        } catch (err) {
            if (err.status === 409 && err.data?.owned_link_count > 0) {
                state.pendingDeleteKeyId = k.id;
                el('delete-key-warning').textContent =
                    `Key '${k.name}' still owns ${err.data.owned_link_count} whitelist link(s). Choose a recipient key to inherit ownership before deletion.`;
                const sel = el('reassign-owner-select');
                sel.innerHTML = '';
                state.allKeys
                    .filter((other) => other.id !== k.id)
                    .forEach((other) => {
                        const opt = document.createElement('option');
                        opt.value = other.id;
                        opt.textContent = `${other.name} (${other.prefix}...)`;
                        sel.appendChild(opt);
                    });
                setModalVisible('delete-key-modal', true);
            } else {
                showToast(err.message, true);
            }
        }
    }

    async function openKeyGroupsModal(k) {
        state.activeGroupsKeyId = k.id;
        el('key-groups-modal-title').textContent = `Vault Group Permissions — ${k.name}`;
        await renderKeyGroupsModalBody(k.id);
        setModalVisible('key-groups-modal', true);
    }

    async function renderKeyGroupsModalBody(keyId) {
        const perms = await apiFetch(`/keys/${keyId}/groups`);
        const assignedNames = new Set(perms.map((p) => p.vault_group_name));

        const select = el('grant-group-select');
        select.innerHTML = '';
        state.vaultGroups
            .filter((g) => !assignedNames.has(g.name))
            .forEach((g) => {
                const opt = document.createElement('option');
                opt.value = g.name;
                opt.textContent = g.name;
                select.appendChild(opt);
            });

        const list = el('key-groups-current-list');
        list.innerHTML = '';
        if (!perms.length) {
            const p = document.createElement('p');
            p.className = 'text-muted';
            p.textContent = 'No Vault whitelist groups granted yet.';
            list.appendChild(p);
            return;
        }
        perms.forEach((perm) => {
            const row = document.createElement('div');
            row.className = 'kv-item mb-4';
            const nameSpan = document.createElement('span');
            nameSpan.textContent = perm.vault_group_name;
            const revokeBtn = document.createElement('button');
            revokeBtn.type = 'button';
            revokeBtn.className = 'btn btn-danger btn-sm';
            revokeBtn.textContent = 'Revoke';
            revokeBtn.addEventListener('click', async () => {
                try {
                    await apiFetch(`/keys/${keyId}/groups/${perm.id}`, { method: 'DELETE' });
                    showToast(`Revoked '${perm.vault_group_name}'`);
                    await renderKeyGroupsModalBody(keyId);
                    loadKeys();
                } catch (err) {
                    showToast(err.message, true);
                }
            });
            row.append(nameSpan, revokeBtn);
            list.appendChild(row);
        });
    }

    async function loadAuditLogs() {
        const action = el('audit-action-filter').value;
        const params = new URLSearchParams({
            limit: String(state.auditLimit),
            offset: String(state.auditOffset)
        });
        if (action) params.set('action', action);

        try {
            const resp = await apiFetch(`/audit-logs?${params.toString()}`);
            const tbody = el('audit-table-body');
            tbody.innerHTML = '';

            if (!resp.logs.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 6;
                td.className = 'table-empty';
                td.textContent = 'No audit log entries.';
                tr.appendChild(td);
                tbody.appendChild(tr);
            } else {
                resp.logs.forEach((entry) => {
                    const tr = document.createElement('tr');
                    [
                        formatDate(entry.timestamp),
                        `${entry.api_key_name} (${entry.api_key_prefix})`,
                        entry.client_ip,
                        entry.action,
                        entry.target_resource || '-',
                        entry.details || '-'
                    ].forEach((text) => {
                        const td = document.createElement('td');
                        td.textContent = text;
                        tr.appendChild(td);
                    });
                    tbody.appendChild(tr);
                });
            }
            const end = Math.min(state.auditOffset + resp.logs.length, resp.total);
            el('audit-page-info').textContent = `${resp.total === 0 ? 0 : state.auditOffset + 1}–${end} of ${resp.total}`;
            el('audit-prev-btn').disabled = state.auditOffset === 0;
            el('audit-next-btn').disabled = state.auditOffset + state.auditLimit >= resp.total;
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function loadSettings() {
        try {
            const cfg = await apiFetch('/settings');
            const grid = el('settings-kv-grid');
            grid.innerHTML = '';
            const hh = String(cfg.whitelist_cleanup_hour).padStart(2, '0');
            const mm = String(cfg.whitelist_cleanup_minute).padStart(2, '0');
            const durDefault = cfg.default_whitelist_duration_days === 0 ? '∞' : `${cfg.default_whitelist_duration_days}d`;
            const durMax = cfg.max_whitelist_duration_days === 0 ? 'infinite allowed' : `${cfg.max_whitelist_duration_days}d`;
            const pairs = [
                ['Vault Configured', cfg.vault_configured ? 'Yes' : 'No'],
                ['Vault Base URL', cfg.vault_base_url || '(unset)'],
                ['Vault Delete Mode', cfg.vault_delete_hard ? 'Hard delete (hard=true)' : 'Soft delete (hard=false)'],
                ['Vault Timeout (s)', String(cfg.vault_timeout_secs)],
                ['IPv4 Probe URL (Optional)', cfg.ipv4_probe_url || '(direct connection fallback)'],
                ['IPv6 Probe URL (Optional)', cfg.ipv6_probe_url || '(direct connection fallback)'],
                ['Probe Token TTL (s)', String(cfg.probe_token_ttl_secs)],
                ['Default / Max Link TTL (h)', `${cfg.default_link_ttl_hours}h / ${cfg.max_link_ttl_hours}h`],
                ['Default / Max Link Uses', `${cfg.default_link_max_uses} / ${cfg.max_link_max_uses === 0 ? 'unlimited' : cfg.max_link_max_uses}`],
                ['Default / Max Whitelist Days', `${durDefault} / ${durMax}`],
                ['Daily Vault Cleanup Time', `${hh}:${mm} (local container time)`],
                ['Master Bypass Limits', cfg.master_bypass_link_limits ? 'Enabled' : 'Disabled'],
                ['Local / Private Visitor IPs', 'Decided per link (loopback/link-local always ignored)'],
                ['Encryption at Rest', cfg.encryption_at_rest ? 'XChaCha20-Poly1305' : 'Disabled (v1.plain)'],
                ['Trusted Proxies Count', String(cfg.trusted_proxies_count)]
            ];
            pairs.forEach(([k, v]) => {
                const item = document.createElement('div');
                item.className = 'kv-item';
                const ks = document.createElement('span');
                ks.className = 'kv-key';
                ks.textContent = k;
                const vs = document.createElement('span');
                vs.className = 'kv-value font-mono';
                vs.textContent = v;
                item.append(ks, vs);
                grid.appendChild(item);
            });
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function authenticateAndEnter() {
        const me = await apiFetch('/auth/me');
        state.me = me;

        el('caller-name-label').textContent = `${me.name} (${me.prefix}...)`;
        const tierBadge = el('caller-tier-badge');
        tierBadge.className = me.is_master ? 'badge badge-tier badge-master' : 'badge badge-tier badge-daughter';
        tierBadge.textContent = me.is_master ? 'Master' : 'Daughter';

        el('tab-btn-grants').classList.toggle('hidden', !me.is_master);
        el('tab-btn-keys').classList.toggle('hidden', !me.is_master);
        el('tab-btn-audit').classList.toggle('hidden', !me.is_master);
        el('tab-btn-settings').classList.toggle('hidden', !me.is_master);
        el('run-cleanup-btn').classList.toggle('hidden', !me.is_master);

        const limits = me.link_limits;
        el('link-ttl-input').value = String(limits.default_ttl_hours);
        el('link-max-uses-input').value = String(limits.default_max_uses);
        el('link-duration-days-input').value = String(limits.default_whitelist_duration_days);
        el('link-allow-private-checkbox').checked = false;

        el('link-ttl-input').removeAttribute('max');
        el('link-max-uses-input').removeAttribute('max');
        el('link-max-uses-input').min = '0';
        el('link-duration-days-input').removeAttribute('max');
        el('link-duration-days-input').min = '0';

        if (!(me.is_master && limits.master_bypass_link_limits)) {
            el('link-ttl-input').max = String(limits.max_ttl_hours);
            if (limits.max_max_uses > 0) {
                el('link-max-uses-input').min = '1';
                el('link-max-uses-input').max = String(limits.max_max_uses);
            }
            if (limits.max_whitelist_duration_days > 0) {
                el('link-duration-days-input').min = '1';
                el('link-duration-days-input').max = String(limits.max_whitelist_duration_days);
            }
        }
        const usesLabel = limits.max_max_uses === 0 ? 'unlimited uses' : `max ${limits.max_max_uses} uses`;
        const daysLabel =
            limits.max_whitelist_duration_days === 0
                ? 'infinite days allowed'
                : `max ${limits.max_whitelist_duration_days}d`;
        el('link-limits-hint').textContent =
            `Limits: up to ${limits.max_ttl_hours}h link, ${usesLabel}, ${daysLabel} (daily cleanup ${cleanupTimeLabel()})${me.is_master && limits.master_bypass_link_limits ? ' [Master bypass active]' : ''}`;

        el('login-screen').classList.add('hidden');
        el('app-container').classList.remove('hidden');

        await loadVaultGroups();
        switchTab('links');
    }

    function wireEvents() {
        el('api-base-input').value = state.apiBase;

        el('login-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            el('login-error').classList.add('hidden');
            state.apiKey = el('api-key-input').value.trim();
            state.signingSecret = el('signing-secret-input').value.trim();
            state.apiBase = el('api-base-input').value.trim();

            try {
                await authenticateAndEnter();
                sessionStorage.setItem(STORAGE_KEY_API, state.apiKey);
                sessionStorage.setItem(STORAGE_KEY_SECRET, state.signingSecret);
                localStorage.setItem(STORAGE_KEY_BASE, state.apiBase);
            } catch (err) {
                el('login-error').textContent = err.message;
                el('login-error').classList.remove('hidden');
            }
        });

        el('logout-btn').addEventListener('click', () => {
            sessionStorage.removeItem(STORAGE_KEY_API);
            sessionStorage.removeItem(STORAGE_KEY_SECRET);
            state.apiKey = '';
            state.signingSecret = '';
            state.me = null;
            el('app-container').classList.add('hidden');
            el('login-screen').classList.remove('hidden');
        });

        document.querySelectorAll('.tab-btn').forEach((btn) => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab));
        });

        el('create-link-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            try {
                const payload = {
                    group_name: el('link-group-select').value,
                    cause_note: el('link-cause-input').value,
                    welcome_message: el('link-welcome-input').value,
                    allow_private_ips: el('link-allow-private-checkbox').checked,
                    whitelist_duration_days: Number(el('link-duration-days-input').value),
                    ttl_hours: Number(el('link-ttl-input').value),
                    max_uses: Number(el('link-max-uses-input').value)
                };
                const created = await apiFetch('/links', { method: 'POST', body: payload });
                el('created-link-url-input').value = fullShareUrl(created.share_path);
                el('created-link-reveal').classList.remove('hidden');
                el('link-cause-input').value = '';
                el('link-welcome-input').value = '';
                el('link-allow-private-checkbox').checked = false;
                if (state.me?.link_limits) {
                    el('link-duration-days-input').value = String(state.me.link_limits.default_whitelist_duration_days);
                }
                showToast('Whitelist link generated');
                loadLinks();
            } catch (err) {
                showToast(err.message, true);
            }
        });

        el('copy-created-link-btn').addEventListener('click', () =>
            copyText(el('created-link-url-input').value, 'Link URL copied')
        );
        el('links-status-filter').addEventListener('change', loadLinks);
        el('refresh-links-btn').addEventListener('click', loadLinks);

        el('grants-status-filter').addEventListener('change', loadGrants);
        el('refresh-grants-btn').addEventListener('click', loadGrants);
        el('run-cleanup-btn').addEventListener('click', async () => {
            try {
                const rep = await apiFetch('/maintenance/cleanup', { method: 'POST' });
                showToast(
                    `Cleanup sweep done: removed ${rep.removed_from_vault}/${rep.checked}, failed ${rep.failed}`
                );
                loadGrants();
            } catch (err) {
                showToast(err.message, true);
            }
        });

        el('create-key-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            const checked = Array.from(
                el('create-key-groups-list').querySelectorAll('input[type="checkbox"]:checked')
            ).map((cb) => cb.value);
            try {
                const boundVal = el('key-bound-ips-input').value.trim();
                const res = await apiFetch('/keys', {
                    method: 'POST',
                    body: {
                        name: el('key-name-input').value.trim(),
                        bound_ips: boundVal || null,
                        allowed_groups: checked
                    }
                });
                el('created-key-token-input').value = res.api_key;
                el('created-key-secret-input').value = res.signing_secret;
                el('created-key-reveal').classList.remove('hidden');
                el('create-key-form').reset();
                showToast('Daughter API key created');
                loadKeys();
            } catch (err) {
                showToast(err.message, true);
            }
        });

        el('copy-created-key-btn').addEventListener('click', () =>
            copyText(el('created-key-token-input').value, 'API key copied')
        );
        el('copy-created-secret-btn').addEventListener('click', () =>
            copyText(el('created-key-secret-input').value, 'Signing secret copied')
        );
        el('refresh-keys-btn').addEventListener('click', loadKeys);

        el('grant-group-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            const groupName = el('grant-group-select').value;
            if (!groupName || !state.activeGroupsKeyId) return;
            try {
                await apiFetch(`/keys/${state.activeGroupsKeyId}/groups`, {
                    method: 'POST',
                    body: { group_name: groupName }
                });
                showToast(`Granted '${groupName}'`);
                await renderKeyGroupsModalBody(state.activeGroupsKeyId);
                loadKeys();
            } catch (err) {
                showToast(err.message, true);
            }
        });

        el('edit-key-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            if (!state.activeEditKeyId) return;
            try {
                const boundRaw = el('edit-key-bound-ips-input').value.trim();
                await apiFetch(`/keys/${state.activeEditKeyId}`, {
                    method: 'PATCH',
                    body: {
                        name: el('edit-key-name-input').value.trim(),
                        bound_ips: boundRaw || null
                    }
                });
                setModalVisible('edit-key-modal', false);
                showToast('API key updated');
                loadKeys();
            } catch (err) {
                showToast(err.message, true);
            }
        });

        el('delete-key-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            if (!state.pendingDeleteKeyId) return;
            const destId = el('reassign-owner-select').value;
            try {
                await apiFetch(`/keys/${state.pendingDeleteKeyId}?reassign_to=${encodeURIComponent(destId)}`, {
                    method: 'DELETE'
                });
                setModalVisible('delete-key-modal', false);
                showToast('Links reassigned and key deleted');
                loadKeys();
            } catch (err) {
                showToast(err.message, true);
            }
        });

        el('audit-action-filter').addEventListener('change', () => {
            state.auditOffset = 0;
            loadAuditLogs();
        });
        el('refresh-audit-btn').addEventListener('click', loadAuditLogs);
        el('audit-prev-btn').addEventListener('click', () => {
            state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
            loadAuditLogs();
        });
        el('audit-next-btn').addEventListener('click', () => {
            state.auditOffset += state.auditLimit;
            loadAuditLogs();
        });
        el('refresh-settings-btn').addEventListener('click', loadSettings);

        el('close-link-details-btn').addEventListener('click', () => setModalVisible('link-details-modal', false));
        el('copy-modal-link-btn').addEventListener('click', () =>
            copyText(el('modal-link-url-input').value, 'Link URL copied')
        );
        el('close-key-groups-btn').addEventListener('click', () => setModalVisible('key-groups-modal', false));
        el('close-edit-key-btn').addEventListener('click', () => setModalVisible('edit-key-modal', false));
        el('cancel-edit-key-btn').addEventListener('click', () => setModalVisible('edit-key-modal', false));
        el('close-delete-key-btn').addEventListener('click', () => setModalVisible('delete-key-modal', false));
        el('cancel-delete-key-btn').addEventListener('click', () => setModalVisible('delete-key-modal', false));
        el('close-secret-reveal-btn').addEventListener('click', () => setModalVisible('secret-reveal-modal', false));
        el('copy-secret-reveal-btn').addEventListener('click', () =>
            copyText(el('secret-reveal-value-input').value, 'Copied to clipboard')
        );

        document.querySelectorAll('.modal-overlay').forEach((overlay) => {
            overlay.addEventListener('click', (ev) => {
                if (ev.target === overlay) overlay.classList.add('hidden');
            });
        });
        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape') {
                document.querySelectorAll('.modal-overlay').forEach((overlay) => {
                    overlay.classList.add('hidden');
                });
            }
        });
    }

    wireEvents();
    if (state.apiKey && state.signingSecret) {
        authenticateAndEnter().catch(() => {
            sessionStorage.removeItem(STORAGE_KEY_API);
            sessionStorage.removeItem(STORAGE_KEY_SECRET);
        });
    }
})();
