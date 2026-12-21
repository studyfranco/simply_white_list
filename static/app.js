'use strict';

(function () {
    const el = (id) => document.getElementById(id);

    const STORAGE_KEY_API = 'swl_api_key';
    const STORAGE_KEY_SECRET = 'swl_signing_secret';
    const STORAGE_KEY_BASE = 'swl_api_base';
    const STORAGE_KEY_TS_GUARD = 'swl_ts_guard';

    function safeStorageGet(storage, key) {
        if (!storage) return null;
        try {
            return storage.getItem(key);
        } catch {
            return null;
        }
    }

    function safeStorageSet(storage, key, value) {
        if (!storage) return;
        try {
            storage.setItem(key, value);
        } catch {
            // Ignore blocked or quota-exhausted browser storage.
        }
    }

    function safeStorageRemove(storage, key) {
        if (!storage) return;
        try {
            storage.removeItem(key);
        } catch {
            // Ignore blocked browser storage.
        }
    }

    const state = {
        apiKey: safeStorageGet(window.sessionStorage, STORAGE_KEY_API) || '',
        signingSecret: safeStorageGet(window.sessionStorage, STORAGE_KEY_SECRET) || '',
        apiBase: safeStorageGet(window.localStorage, STORAGE_KEY_BASE) || '',
        me: null,
        vaultGroups: [],
        allKeys: [],
        auditOffset: 0,
        auditLimit: 50,
        activeTab: 'links',
        editingKey: null,
        selectedKeyIds: new Set(),
        pendingDeleteKeyId: null
    };

    function deriveRequestBase() {
        let p = window.location.pathname || '/';
        if (p.endsWith('/index.html')) {
            p = p.slice(0, -'/index.html'.length);
        }
        return p.replace(/\/+$/, '');
    }

    function requestBase() {
        return deriveRequestBase();
    }

    function signingBase() {
        const override = (state.apiBase || '').trim().replace(/\/+$/, '');
        if (!override) {
            return deriveRequestBase();
        }
        const normalized = override.startsWith('/') ? override : `/${override}`;
        if (normalized === '/api') {
            return '';
        }
        return normalized.endsWith('/api')
            ? normalized.slice(0, -'/api'.length)
            : normalized;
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
        if (window.isSecureContext && window.crypto && window.crypto.subtle) {
            try {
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
            } catch {
                // Fall back to pure-JS HMAC-SHA256 if WebCrypto rejects the origin/context.
            }
        }
        return `sha256=${hmacSha256HexFallback(state.signingSecret, message)}`;
    }

    const lastSignedAt = new Map();
    let lastSignedHydrated = false;

    function signatureScopeId(rawScope) {
        const digest = sha256Bytes(new TextEncoder().encode(rawScope));
        return Array.from(digest.slice(0, 12), (b) => b.toString(16).padStart(2, '0')).join('');
    }

    function mergeStoredTimestamps(storage, wallNow) {
        const raw = safeStorageGet(storage, STORAGE_KEY_TS_GUARD);
        if (!raw) return;
        try {
            const parsed = JSON.parse(raw);
            if (!parsed || typeof parsed !== 'object') return;
            const cutoff = wallNow - 600;
            const maxAllowed = wallNow + 295;
            Object.entries(parsed).forEach(([scopeId, ts]) => {
                if (typeof ts === 'number' && Number.isFinite(ts) && ts >= cutoff && ts <= maxAllowed) {
                    const prev = lastSignedAt.get(scopeId);
                    if (prev === undefined || ts > prev) {
                        lastSignedAt.set(scopeId, ts);
                    }
                }
            });
        } catch {
            // Ignore malformed timestamp cache entries.
        }
    }

    function pruneSignedTimestamps(wallNow) {
        const cutoff = wallNow - 600;
        for (const [scopeId, ts] of lastSignedAt.entries()) {
            if (ts < cutoff) {
                lastSignedAt.delete(scopeId);
            }
        }
        while (lastSignedAt.size > 256) {
            const oldest = lastSignedAt.keys().next().value;
            if (oldest === undefined) break;
            lastSignedAt.delete(oldest);
        }
    }

    function nextUniqueTimestamp(sigKey) {
        const wallNow = Math.floor(Date.now() / 1000);
        if (!lastSignedHydrated) {
            mergeStoredTimestamps(window.sessionStorage, wallNow);
            mergeStoredTimestamps(window.localStorage, wallNow);
            lastSignedHydrated = true;
        } else {
            mergeStoredTimestamps(window.localStorage, wallNow);
        }

        const scopeId = signatureScopeId(sigKey);
        const prev = lastSignedAt.get(scopeId);
        let ts = wallNow;
        if (prev !== undefined && ts <= prev && prev < wallNow + 295) {
            ts = prev + 1;
        }
        lastSignedAt.delete(scopeId);
        lastSignedAt.set(scopeId, ts);
        pruneSignedTimestamps(wallNow);

        const serialized = JSON.stringify(Object.fromEntries(lastSignedAt));
        safeStorageSet(window.sessionStorage, STORAGE_KEY_TS_GUARD, serialized);
        safeStorageSet(window.localStorage, STORAGE_KEY_TS_GUARD, serialized);
        return String(ts);
    }

    async function apiFetch(apiPath, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        const rawBody = options.body !== undefined ? JSON.stringify(options.body) : '';
        const endpointPath = `/api${apiPath}`;
        const signTarget = `${signingBase()}${endpointPath}`;
        const timestamp = nextUniqueTimestamp(`${state.apiKey}\n${method}\n${signTarget}\n${rawBody}`);
        const signature = await signCanonicalV1(method, signTarget, timestamp, rawBody);

        const headers = {
            'X-API-Key': state.apiKey,
            'X-Timestamp': timestamp,
            'X-Signature-256': signature
        };
        if (options.body !== undefined) {
            headers['Content-Type'] = 'application/json';
        }

        const resp = await fetch(`${requestBase()}${endpointPath}`, {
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
        if (!container) return;
        const toast = document.createElement('div');
        toast.className = `toast ${isError ? 'toast-error' : 'toast-success'} visible`;
        toast.setAttribute('role', isError ? 'alert' : 'status');
        toast.setAttribute('aria-live', isError ? 'assertive' : 'polite');
        toast.textContent = msg;
        container.appendChild(toast);
        setTimeout(() => {
            toast.classList.remove('visible');
            setTimeout(() => toast.remove(), 300);
        }, 3500);
    }

    function flashCopyButton(btn) {
        if (!btn) return;
        const original = btn.dataset.originalLabel || btn.textContent;
        btn.dataset.originalLabel = original;
        btn.textContent = 'Copied!';
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(() => {
            btn.textContent = original;
        }, 1500);
    }

    async function copyText(text, label = 'Copied', triggerBtn = null) {
        try {
            await navigator.clipboard.writeText(text);
            flashCopyButton(triggerBtn);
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

    function showError(id, msg) {
        const node = el(id);
        if (!node) return;
        node.textContent = msg;
        node.classList.remove('hidden');
    }

    function hideError(id) {
        const node = el(id);
        if (!node) return;
        node.textContent = '';
        node.classList.add('hidden');
    }

    function renderEmptyTableRow(tbody, colSpan, message) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = colSpan;
        td.className = 'table-empty';
        td.textContent = message;
        tr.appendChild(td);
        tbody.appendChild(tr);
    }

    function renderKvGrid(container, entries, valueClass = 'kv-value') {
        container.replaceChildren();
        entries.forEach(([key, val]) => {
            const item = document.createElement('div');
            item.className = 'kv-item';
            const ks = document.createElement('span');
            ks.className = 'kv-key';
            ks.textContent = key;
            const vs = document.createElement('span');
            vs.className = valueClass;
            if (val instanceof Node) {
                vs.appendChild(val);
            } else {
                vs.textContent = val;
            }
            item.append(ks, vs);
            container.appendChild(item);
        });
    }

    async function runConfirmedAction(confirmOpts, action) {
        const ok = await showConfirmModal(confirmOpts);
        if (!ok) return;
        try {
            await action();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    function makeActionButton(label, className, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = className;
        btn.textContent = label;
        btn.addEventListener('click', onClick);
        return btn;
    }

    function makeConfirmedActionButton({ label, className = 'btn btn-danger btn-sm', confirm, action }) {
        return makeActionButton(label, className, () => runConfirmedAction(confirm, action));
    }

    const modalTriggerFocus = new Map();

    function setModalVisible(id, visible) {
        const modal = el(id);
        if (!modal) return;
        if (visible) {
            const active = document.activeElement;
            if (active instanceof HTMLElement && !modal.contains(active)) {
                modalTriggerFocus.set(id, active);
            }
            modal.classList.remove('hidden');
            modal.removeAttribute('aria-hidden');
        } else {
            const hadFocus = modal.contains(document.activeElement);
            modal.classList.add('hidden');
            modal.setAttribute('aria-hidden', 'true');
            if (hadFocus) {
                const prev = modalTriggerFocus.get(id);
                if (prev && prev.isConnected && typeof prev.focus === 'function') {
                    prev.focus();
                } else if (id === 'create-link-modal') {
                    el('btn-open-create-link').focus();
                }
            }
            modalTriggerFocus.delete(id);
            if (id === 'delete-key-modal') {
                state.pendingDeleteKeyId = null;
            }
        }
    }

    let pendingConfirmResolve = null;

    function resolveConfirmModal(confirmed) {
        setModalVisible('confirm-modal', false);
        const resolver = pendingConfirmResolve;
        pendingConfirmResolve = null;
        if (resolver) resolver(Boolean(confirmed));
    }

    function showConfirmModal({ title, message, confirmText = 'Confirm', danger = true }) {
        if (pendingConfirmResolve) {
            resolveConfirmModal(false);
        }
        el('confirm-modal-title').textContent = title || 'Are you sure?';
        el('confirm-modal-message').textContent = message || '';
        const confirmBtn = el('confirm-modal-confirm');
        confirmBtn.textContent = confirmText;
        confirmBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
        setModalVisible('confirm-modal', true);
        el('confirm-modal-cancel').focus();
        return new Promise((resolve) => {
            pendingConfirmResolve = resolve;
        });
    }

    function switchTab(tabName) {
        state.activeTab = tabName;
        document.querySelectorAll('.tab-btn').forEach((btn) => {
            const active = btn.dataset.tab === tabName;
            btn.classList.toggle('active', active);
            btn.setAttribute('aria-selected', String(active));
        });
        document.querySelectorAll('.tab-panel').forEach((panel) => {
            const active = panel.id === `tab-${tabName}`;
            panel.classList.toggle('active', active);
            panel.setAttribute('aria-hidden', String(!active));
        });

        if (tabName === 'links') loadLinks();
        if (tabName === 'grants' && state.me?.is_master) loadGrants();
        if (tabName === 'keys' && state.me?.is_master) loadKeys();
        if (tabName === 'audit' && state.me?.is_master) loadAuditLogs();
        if (tabName === 'settings' && state.me?.is_master) loadSettings();
    }

    function refreshActiveTab() {
        switch (state.activeTab) {
            case 'links':
                return Promise.all([loadVaultGroups(), loadLinks()]);
            case 'grants':
                return state.me?.is_master ? loadGrants() : Promise.resolve();
            case 'keys':
                return state.me?.is_master ? Promise.all([loadVaultGroups(), loadKeys()]) : Promise.resolve();
            case 'audit':
                return state.me?.is_master ? loadAuditLogs() : Promise.resolve();
            case 'settings':
                return state.me?.is_master ? loadSettings() : Promise.resolve();
            default:
                return loadLinks();
        }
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
                renderEmptyTableRow(tbody, 5, 'No pending Vault whitelist deletions scheduled.');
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
                wrap.appendChild(makeConfirmedActionButton({
                    label: 'Revoke in Vault',
                    confirm: {
                        title: 'Revoke Vault Whitelist Grant',
                        message: `Remove ${g.target_address} from Vault group "${g.vault_group_name}" immediately?`,
                        confirmText: 'Revoke in Vault',
                        danger: true
                    },
                    action: async () => {
                        await apiFetch(`/grants/${g.id}/revoke`, { method: 'POST' });
                        showToast(`Removed ${g.target_address} from ${g.vault_group_name}`);
                        loadGrants();
                    }
                }));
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

            if (state.me?.is_master && !el('create-key-modal').classList.contains('hidden')) {
                renderKeyGroupCheckboxes(state.editingKey);
            }
        } catch (err) {
            const opt = document.createElement('option');
            opt.value = '';
            opt.textContent = `Vault unavailable (${err.message})`;
            groupSelect.appendChild(opt);
        }
    }

    function showMintedKey(title, minted) {
        el('secret-reveal-title').textContent = title;
        const hasKey = Boolean(minted?.api_key);
        const hasSecret = Boolean(minted?.signing_secret);
        el('minted-api-key-row').classList.toggle('hidden', !hasKey);
        el('minted-signing-secret-row').classList.toggle('hidden', !hasSecret);
        el('minted-api-key-val').textContent = minted?.api_key || '';
        el('minted-signing-secret-val').textContent = minted?.signing_secret || '';
        setModalVisible('secret-reveal-modal', true);
        el('secret-reveal-dismiss-btn').focus();
    }

    function renderKeyGroupCheckboxes(existingKey) {
        const container = el('kf-groups-list');
        container.innerHTML = '';
        hideError('kf-groups-error');

        const permMap = new Map();
        const groupNames = new Set(state.vaultGroups.map((g) => g.name));
        if (existingKey?.allowed_groups) {
            existingKey.allowed_groups.forEach((perm) => {
                permMap.set(perm.vault_group_name, perm.id);
                groupNames.add(perm.vault_group_name);
            });
        }

        const sortedNames = Array.from(groupNames).sort();
        if (!sortedNames.length) {
            const span = document.createElement('span');
            span.className = 'text-muted text-sm';
            span.textContent = 'No whitelist groups found in linked Vault.';
            container.appendChild(span);
            return;
        }

        sortedNames.forEach((groupName) => {
            const label = document.createElement('label');
            label.className = 'checkbox-container';
            const input = document.createElement('input');
            input.type = 'checkbox';
            input.value = groupName;
            input.checked = permMap.has(groupName);
            const checkmark = document.createElement('span');
            checkmark.className = 'checkmark';
            const text = document.createTextNode(groupName);
            label.append(input, checkmark, text);

            if (existingKey && !existingKey.is_master) {
                input.addEventListener('change', async () => {
                    hideError('kf-groups-error');
                    if (input.checked) {
                        try {
                            const perm = await apiFetch(`/keys/${existingKey.id}/groups`, {
                                method: 'POST',
                                body: { group_name: groupName }
                            });
                            permMap.set(groupName, perm.id);
                            existingKey.allowed_groups = existingKey.allowed_groups || [];
                            existingKey.allowed_groups.push(perm);
                            showToast(`Granted '${groupName}'`);
                            loadKeys();
                        } catch (err) {
                            input.checked = false;
                            showError('kf-groups-error', err.message);
                        }
                    } else {
                        const permId = permMap.get(groupName);
                        if (!permId) {
                            input.checked = true;
                            return;
                        }
                        try {
                            await apiFetch(`/keys/${existingKey.id}/groups/${permId}`, {
                                method: 'DELETE'
                            });
                            permMap.delete(groupName);
                            existingKey.allowed_groups = (existingKey.allowed_groups || []).filter(
                                (p) => p.id !== permId
                            );
                            showToast(`Revoked '${groupName}'`);
                            loadKeys();
                        } catch (err) {
                            input.checked = true;
                            showError('kf-groups-error', err.message);
                        }
                    }
                });
            }

            container.appendChild(label);
        });
    }

    function showKeyForm(existing = null) {
        state.editingKey = existing;
        hideError('key-form-error');
        hideError('kf-groups-error');

        if (!existing) {
            el('create-key-modal-title').textContent = 'Create API Key';
            el('create-key-modal-subtitle').textContent =
                'Issue a new Daughter API key with network bindings and Vault whitelist group access.';
            el('kf-submit-btn').textContent = 'Create Key';
            el('kf-name').disabled = false;
            el('kf-name').value = '';
            el('kf-bound-ips').value = '';
            el('kf-master-note').classList.add('hidden');
            el('kf-groups-section').classList.remove('hidden');
            el('kf-groups-label').textContent = 'Allowed Vault Whitelist Groups';
            renderKeyGroupCheckboxes(null);
        } else if (existing.is_master) {
            el('create-key-modal-title').textContent = `Edit Key: ${existing.name}`;
            el('create-key-modal-subtitle').textContent =
                'Update IP/domain bindings for the Master key.';
            el('kf-submit-btn').textContent = 'Save Changes';
            el('kf-name').value = existing.name;
            el('kf-name').disabled = true;
            el('kf-bound-ips').value = existing.bound_ips || '';
            el('kf-master-note').classList.remove('hidden');
            el('kf-groups-section').classList.add('hidden');
        } else {
            el('create-key-modal-title').textContent = `Edit Key: ${existing.name}`;
            el('create-key-modal-subtitle').textContent =
                'Update name, IP/domain bindings, and Vault whitelist group permissions.';
            el('kf-submit-btn').textContent = 'Save Changes';
            el('kf-name').value = existing.name;
            el('kf-name').disabled = false;
            el('kf-bound-ips').value = existing.bound_ips || '';
            el('kf-master-note').classList.add('hidden');
            el('kf-groups-section').classList.remove('hidden');
            el('kf-groups-label').textContent = 'Allowed Vault Whitelist Groups (live toggle)';
            renderKeyGroupCheckboxes(existing);
        }

        setModalVisible('create-key-modal', true);
        if (!el('kf-name').disabled) {
            el('kf-name').focus();
        } else {
            el('kf-bound-ips').focus();
        }
    }

    async function loadLinks() {
        const statusFilter = el('links-status-filter').value;
        const query = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
        try {
            const resp = await apiFetch(`/links${query}`);
            const tbody = el('links-table-body');
            tbody.innerHTML = '';
            if (!resp.links.length) {
                renderEmptyTableRow(tbody, 8, 'No whitelist links found.');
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

                wrap.append(
                    makeActionButton('Copy URL', 'btn btn-secondary btn-sm', () =>
                        copyText(fullShareUrl(link.share_path), 'Link URL copied')
                    ),
                    makeActionButton('Details', 'btn btn-secondary btn-sm', () => openLinkDetails(link.id))
                );

                if (link.status === 'active') {
                    wrap.appendChild(makeConfirmedActionButton({
                        label: 'Revoke',
                        confirm: {
                            title: 'Revoke Whitelist Link',
                            message: `Revoke link ${link.token_prefix}... (${link.vault_group_name})? Future visitor submissions will be rejected immediately.`,
                            confirmText: 'Revoke Link',
                            danger: true
                        },
                        action: async () => {
                            await apiFetch(`/links/${link.id}/revoke`, { method: 'POST' });
                            showToast('Link revoked');
                            loadLinks();
                        }
                    }));
                }

                wrap.appendChild(makeConfirmedActionButton({
                    label: 'Delete',
                    confirm: {
                        title: 'Delete Whitelist Link',
                        message: `Permanently delete link ${link.token_prefix}... (${link.vault_group_name}) and its recorded usage history? Existing Vault entries are unaffected.`,
                        confirmText: 'Delete Link',
                        danger: true
                    },
                    action: async () => {
                        await apiFetch(`/links/${link.id}`, { method: 'DELETE' });
                        showToast('Link deleted');
                        loadLinks();
                    }
                }));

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

            const mkBadgeNode = (text, cls) => {
                const span = document.createElement('span');
                span.className = cls;
                span.textContent = text;
                return span;
            };

            const items = [
                ['Vault Group', mkBadgeNode(data.link.vault_group_name, 'badge badge-info')],
                ['Owner Key', data.link.owner_key_name],
                ['Status', statusBadge(data.link.status)],
                ['Uses', data.link.max_uses === 0 ? `${data.link.used_count} / unlimited` : `${data.link.used_count} / ${data.link.max_uses}`],
                ['Whitelist Retention', data.link.whitelist_duration_days === 0 ? 'Infinite (permanent)' : `${data.link.whitelist_duration_days}d + until ${cleanupTimeLabel()}`],
                ['Local / Private IPs', data.link.allow_private_ips ? 'Allowed (RFC1918 / ULA)' : 'Rejected (public IPs only)'],
                ['Cause Note', data.link.cause_note || '(none)'],
                ['Welcome Message', data.link.welcome_message]
            ];
            renderKvGrid(summary, items);

            el('modal-link-url-input').value = fullShareUrl(data.link.share_path);

            const tbody = el('link-usages-body');
            tbody.innerHTML = '';
            if (!data.usages.length) {
                renderEmptyTableRow(tbody, 6, 'No visitor submissions yet.');
            } else {
                data.usages.forEach((u) => {
                    const tr = document.createElement('tr');
                    [
                        [u.visitor_name, ''],
                        [u.detected_ipv4 || '-', 'font-mono text-sm'],
                        [u.detected_ipv6_cidr || '-', 'font-mono text-sm'],
                        [u.applied_cause, ''],
                        [u.client_ip, 'font-mono text-sm'],
                        [formatDate(u.created_at), 'text-sm']
                    ].forEach(([val, cls]) => {
                        const td = document.createElement('td');
                        if (cls) td.className = cls;
                        td.textContent = val;
                        tr.appendChild(td);
                    });
                    tbody.appendChild(tr);
                });
            }
            setModalVisible('link-details-modal', true);
            el('close-link-details-btn').focus();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    function syncKeyBatchUi() {
        const selectAll = el('select-all-keys');
        const batchBar = document.querySelector('.batch-actions-keys');
        const deleteBtn = el('delete-selected-keys');
        const checkboxes = Array.from(document.querySelectorAll('#keys-table-body input.row-select'));

        const validIds = new Set(checkboxes.map((cb) => cb.dataset.id));
        state.selectedKeyIds.forEach((id) => {
            if (!validIds.has(id)) {
                state.selectedKeyIds.delete(id);
            }
        });

        checkboxes.forEach((cb) => {
            cb.checked = state.selectedKeyIds.has(cb.dataset.id);
        });

        const selectedCount = state.selectedKeyIds.size;
        if (selectAll) {
            selectAll.disabled = checkboxes.length === 0;
            selectAll.checked = checkboxes.length > 0 && selectedCount === checkboxes.length;
            selectAll.indeterminate = selectedCount > 0 && selectedCount < checkboxes.length;
        }
        if (batchBar) {
            batchBar.classList.toggle('hidden', selectedCount === 0);
        }
        if (deleteBtn) {
            deleteBtn.disabled = selectedCount === 0;
            deleteBtn.textContent = selectedCount > 0
                ? `Delete Selected (${selectedCount})`
                : 'Delete Selected';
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

                const tdSelect = document.createElement('td');
                tdSelect.className = 'col-checkbox';
                if (!k.is_master) {
                    const cb = document.createElement('input');
                    cb.type = 'checkbox';
                    cb.className = 'row-select';
                    cb.dataset.id = k.id;
                    cb.setAttribute('aria-label', `Select key ${k.name}`);
                    cb.checked = state.selectedKeyIds.has(k.id);
                    cb.addEventListener('change', () => {
                        if (cb.checked) {
                            state.selectedKeyIds.add(k.id);
                        } else {
                            state.selectedKeyIds.delete(k.id);
                        }
                        syncKeyBatchUi();
                    });
                    tdSelect.appendChild(cb);
                }

                const tdName = document.createElement('td');
                tdName.textContent = k.name;

                const tdPrefix = document.createElement('td');
                tdPrefix.className = 'font-mono text-muted text-sm';
                tdPrefix.textContent = `${k.prefix}...`;

                const tdTier = document.createElement('td');
                const badge = document.createElement('span');
                badge.className = k.is_master
                    ? 'badge badge-tier badge-tier-master'
                    : 'badge badge-tier badge-tier-daughter';
                badge.textContent = k.is_master ? 'Master' : 'Daughter';
                tdTier.appendChild(badge);

                const tdGlobalRights = document.createElement('td');
                if (k.is_master) {
                    const rightsWrap = document.createElement('div');
                    rightsWrap.className = 'scope-badges';
                    const masterPill = document.createElement('span');
                    masterPill.className = 'badge badge-scope badge-scope-master';
                    masterPill.textContent = 'Master';
                    rightsWrap.appendChild(masterPill);
                    tdGlobalRights.appendChild(rightsWrap);
                } else {
                    const span = document.createElement('span');
                    span.className = 'text-muted text-sm';
                    span.textContent = 'none';
                    tdGlobalRights.appendChild(span);
                }

                const tdGroups = document.createElement('td');
                if (k.is_master) {
                    const wrap = document.createElement('div');
                    wrap.className = 'scope-badges';
                    const pill = document.createElement('span');
                    pill.className = 'badge badge-scope';
                    pill.textContent = 'all groups';
                    wrap.appendChild(pill);
                    tdGroups.appendChild(wrap);
                } else if (!k.allowed_groups.length) {
                    const span = document.createElement('span');
                    span.className = 'text-muted text-sm';
                    span.textContent = 'none';
                    tdGroups.appendChild(span);
                } else {
                    const wrap = document.createElement('div');
                    wrap.className = 'scope-badges';
                    k.allowed_groups.forEach((g) => {
                        const pill = document.createElement('span');
                        pill.className = 'badge badge-scope';
                        pill.textContent = g.vault_group_name;
                        wrap.appendChild(pill);
                    });
                    tdGroups.appendChild(wrap);
                }

                const tdBound = document.createElement('td');
                tdBound.className = 'font-mono text-sm';
                tdBound.textContent = k.bound_ips || 'any';

                const tdCount = document.createElement('td');
                tdCount.textContent = String(k.owned_link_count);

                const tdActions = document.createElement('td');
                tdActions.className = 'row-actions';
                const wrap = document.createElement('div');
                wrap.className = 'row-actions-group';

                wrap.appendChild(
                    makeActionButton(
                        k.is_master ? 'Edit Bound IPs' : 'Edit',
                        'btn btn-secondary btn-sm',
                        () => showKeyForm(k)
                    )
                );

                if (!k.is_master) {
                    wrap.append(
                        makeConfirmedActionButton({
                            label: 'Rotate Key',
                            className: 'btn btn-secondary btn-sm',
                            confirm: {
                                title: 'Rotate API Key',
                                message: `Issue a new API key and signing secret for "${k.name}"? The previous credentials will stop working immediately.`,
                                confirmText: 'Rotate Key',
                                danger: true
                            },
                            action: async () => {
                                const res = await apiFetch(`/keys/${k.id}/rotate`, { method: 'POST' });
                                showMintedKey(`Rotated API Key (${k.name})`, res);
                                loadKeys();
                            }
                        }),
                        makeConfirmedActionButton({
                            label: 'Rotate Secret',
                            className: 'btn btn-secondary btn-sm',
                            confirm: {
                                title: 'Rotate Signing Secret',
                                message: `Generate a new HMAC signing secret for "${k.name}"? Its API key stays unchanged, but the current signing secret stops working immediately.`,
                                confirmText: 'Rotate Secret',
                                danger: true
                            },
                            action: async () => {
                                const res = await apiFetch(`/keys/${k.id}/rotate-secret`, { method: 'POST' });
                                showMintedKey(`Rotated Signing Secret (${k.name})`, res);
                            }
                        }),
                        makeActionButton('Delete', 'btn btn-danger btn-sm', () => handleDeleteKey(k))
                    );
                }

                tdActions.appendChild(wrap);
                tr.append(tdSelect, tdName, tdPrefix, tdTier, tdGlobalRights, tdGroups, tdBound, tdCount, tdActions);
                tbody.appendChild(tr);
            });

            syncKeyBatchUi();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    function openDeleteReassignModal(k, conflictData) {
        state.pendingDeleteKeyId = k.id;
        hideError('delete-key-error');
        const linkCount = conflictData?.owned_link_count ?? k.owned_link_count ?? 0;
        el('delete-key-warning').textContent =
            `Key '${k.name}' still owns ${linkCount} whitelist link(s). Choose a recipient key to inherit ownership before deletion:`;

        const linksList = el('delete-key-links-list');
        linksList.innerHTML = '';
        const ownedLinks = Array.isArray(conflictData?.owned_links) ? conflictData.owned_links : [];
        if (ownedLinks.length) {
            ownedLinks.forEach((lnk) => {
                const li = document.createElement('li');
                li.className = 'font-mono text-sm';
                const prefix = lnk.token_prefix ? `${lnk.token_prefix}...` : (lnk.id || 'link');
                const grp = lnk.vault_group_name ? ` [${lnk.vault_group_name}]` : '';
                const st = lnk.status ? ` (${lnk.status})` : '';
                li.textContent = `${prefix}${grp}${st}`;
                linksList.appendChild(li);
            });
            linksList.classList.remove('hidden');
        } else {
            linksList.classList.add('hidden');
        }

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
        el('reassign-owner-select').focus();
    }

    async function batchDeleteKeys() {
        const selected = Array.from(state.selectedKeyIds);
        if (!selected.length) return;

        const ok = await showConfirmModal({
            title: 'Delete Selected API Keys',
            message: `Delete ${selected.length} selected Daughter API key(s)? Any key that owns whitelist links will pause for ownership reassignment.`,
            confirmText: `Delete ${selected.length} Key(s)`,
            danger: true
        });
        if (!ok) return;

        let deletedCount = 0;
        let conflict = null;
        for (const keyId of selected) {
            try {
                await apiFetch(`/keys/${keyId}`, { method: 'DELETE' });
                state.selectedKeyIds.delete(keyId);
                deletedCount += 1;
            } catch (err) {
                if (err.status === 409 && err.data?.owned_link_count > 0 && !conflict) {
                    const matchedKey = state.allKeys.find((k) => k.id === keyId);
                    if (matchedKey) {
                        conflict = { key: matchedKey, data: err.data };
                    }
                } else {
                    showToast(err.message, true);
                }
            }
        }

        if (deletedCount > 0) {
            showToast(`Deleted ${deletedCount} key(s)`);
        }
        await loadKeys();
        if (conflict) {
            openDeleteReassignModal(conflict.key, conflict.data);
        }
    }

    async function handleKeyFormSubmit(ev) {
        ev.preventDefault();
        hideError('key-form-error');
        const boundVal = el('kf-bound-ips').value.trim();
        const submitBtn = el('kf-submit-btn');
        submitBtn.disabled = true;

        try {
            if (state.editingKey) {
                const body = { bound_ips: boundVal || null };
                if (!state.editingKey.is_master) {
                    body.name = el('kf-name').value.trim();
                }
                await apiFetch(`/keys/${state.editingKey.id}`, {
                    method: 'PATCH',
                    body
                });
                setModalVisible('create-key-modal', false);
                showToast('API key updated');
                await loadKeys();
            } else {
                const checked = Array.from(
                    el('kf-groups-list').querySelectorAll('input[type="checkbox"]:checked')
                ).map((cb) => cb.value);
                const keyName = el('kf-name').value.trim();
                const res = await apiFetch('/keys', {
                    method: 'POST',
                    body: {
                        name: keyName,
                        bound_ips: boundVal || null,
                        allowed_groups: checked
                    }
                });
                setModalVisible('create-key-modal', false);
                showToast('Daughter API key created');
                await loadKeys();
                showMintedKey(`Created API Key (${res.key?.name || keyName})`, res);
            }
        } catch (err) {
            showError('key-form-error', err.message);
        } finally {
            submitBtn.disabled = false;
        }
    }

    async function handleDeleteKey(k) {
        if (!k.owned_link_count) {
            const ok = await showConfirmModal({
                title: 'Delete API Key',
                message: `Permanently delete Daughter key "${k.name}" (${k.prefix}...)? Active integrations using this key will fail immediately.`,
                confirmText: 'Delete Key',
                danger: true
            });
            if (!ok) return;
        }
        try {
            await apiFetch(`/keys/${k.id}`, { method: 'DELETE' });
            state.selectedKeyIds.delete(k.id);
            showToast(`Key '${k.name}' deleted`);
            loadKeys();
        } catch (err) {
            if (err.status === 409 && err.data?.owned_link_count > 0) {
                openDeleteReassignModal(k, err.data);
            } else {
                showToast(err.message, true);
            }
        }
    }

    function getActionBadgeClass(action) {
        if (!action) return 'badge-info';
        if (action.endsWith('_CREATE') || action.endsWith('_GRANT') || action === 'LINK_USED') {
            return 'badge-action-create';
        }
        if (action.endsWith('_DELETE') || action.endsWith('_REVOKE') || action === 'GRANT_EXPIRED_CLEANUP') {
            return 'badge-action-delete';
        }
        if (action.endsWith('_UPDATE') || action.includes('_ROTATE') || action === 'LINK_OWNER_REASSIGN') {
            return 'badge-action-update';
        }
        if (action.includes('AUTH')) {
            return 'badge-action-auth';
        }
        return 'badge-action-execute';
    }

    function triggerAuditSearch() {
        state.auditOffset = 0;
        loadAuditLogs();
    }

    function clearAuditFilters() {
        el('audit-search-filter').value = '';
        el('audit-action-filter').value = '';
        el('audit-ip-filter').value = '';
        el('audit-key-filter').value = '';
        el('audit-since-filter').value = '';
        el('audit-until-filter').value = '';
        state.auditOffset = 0;
        loadAuditLogs();
    }

    function toIsoOrNull(val) {
        if (!val) return null;
        const d = new Date(val);
        return Number.isNaN(d.getTime()) ? null : d.toISOString();
    }

    async function loadAuditLogs() {
        hideError('audit-error');
        const params = new URLSearchParams({
            limit: String(state.auditLimit),
            offset: String(state.auditOffset)
        });
        const search = el('audit-search-filter').value.trim();
        const action = el('audit-action-filter').value.trim();
        const clientIp = el('audit-ip-filter').value.trim();
        const apiKey = el('audit-key-filter').value.trim();
        const sinceIso = toIsoOrNull(el('audit-since-filter').value);
        const untilIso = toIsoOrNull(el('audit-until-filter').value);

        if (search) params.set('search', search);
        if (action) params.set('action', action);
        if (clientIp) params.set('client_ip', clientIp);
        if (apiKey) params.set('api_key', apiKey);
        if (sinceIso) params.set('since', sinceIso);
        if (untilIso) params.set('until', untilIso);

        try {
            const resp = await apiFetch(`/audit-logs?${params.toString()}`);
            const tbody = el('audit-table-body');
            tbody.innerHTML = '';

            if (!resp.logs.length) {
                renderEmptyTableRow(tbody, 6, 'No audit log entries matching filters.');
            } else {
                resp.logs.forEach((entry) => {
                    const tr = document.createElement('tr');

                    const tdTime = document.createElement('td');
                    const timeStr = formatDate(entry.timestamp);
                    tdTime.textContent = timeStr;
                    tdTime.title = timeStr;

                    const tdActor = document.createElement('td');
                    const actorStr = `${entry.api_key_name} (${entry.api_key_prefix}...)`;
                    tdActor.textContent = actorStr;
                    tdActor.title = actorStr;

                    const tdIp = document.createElement('td');
                    tdIp.className = 'font-mono text-sm';
                    tdIp.textContent = entry.client_ip || '-';
                    tdIp.title = entry.client_ip || '';

                    const tdAction = document.createElement('td');
                    const actionBadge = document.createElement('span');
                    actionBadge.className = `badge ${getActionBadgeClass(entry.action)}`;
                    actionBadge.textContent = entry.action;
                    tdAction.appendChild(actionBadge);
                    tdAction.title = entry.action;

                    const tdTarget = document.createElement('td');
                    tdTarget.className = 'font-mono text-sm';
                    const targetText = entry.target_resource || '-';
                    tdTarget.textContent = targetText;
                    tdTarget.title = targetText;

                    const tdDetails = document.createElement('td');
                    const detailsText = entry.details || '-';
                    tdDetails.textContent = detailsText;
                    tdDetails.title = detailsText;

                    tr.append(tdTime, tdActor, tdIp, tdAction, tdTarget, tdDetails);
                    tbody.appendChild(tr);
                });
            }
            const end = Math.min(state.auditOffset + resp.logs.length, resp.total);
            el('audit-page-info').textContent = `${resp.total === 0 ? 0 : state.auditOffset + 1}–${end} of ${resp.total}`;
            el('audit-prev-btn').disabled = state.auditOffset === 0;
            el('audit-next-btn').disabled = state.auditOffset + state.auditLimit >= resp.total;
        } catch (err) {
            showError('audit-error', err.message);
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
            const proxies = Array.isArray(cfg.trusted_proxies) ? cfg.trusted_proxies : [];
            const proxiesDisplay = proxies.length
                ? `${proxies.length} (${proxies.join(', ')})`
                : (cfg.trusted_proxies_count > 0 ? `${cfg.trusted_proxies_count} configured` : '0 (direct client IP)');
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
                ['Daily Vault Cleanup Time', `${hh}:${mm} (UTC)`],
                ['Master Bypass Limits', cfg.master_bypass_link_limits ? 'Enabled' : 'Disabled'],
                ['Local / Private Visitor IPs', 'Decided per link (loopback/link-local always ignored)'],
                ['Encryption at Rest', cfg.encryption_at_rest ? 'XChaCha20-Poly1305' : 'Disabled (v1.plain)'],
                ['Trusted Proxies', proxiesDisplay]
            ];
            if (cfg.api_key_count !== undefined || cfg.link_count !== undefined) {
                pairs.push([
                    'Stored Inventory',
                    `keys=${cfg.api_key_count ?? '-'}, links=${cfg.link_count ?? '-'}, usages=${cfg.link_usage_count ?? '-'}, grants=${cfg.pending_grant_count ?? '-'}, audits=${cfg.audit_log_count ?? '-'}`
                ]);
            }
            renderKvGrid(grid, pairs, 'kv-value font-mono');
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function authenticateAndEnter() {
        const me = await apiFetch('/auth/me');
        state.me = me;

        const tierBadge = el('caller-tier-badge');
        if (tierBadge) {
            tierBadge.replaceChildren();
            const dot = document.createElement('span');
            dot.className = 'identity-pill-dot';
            const tierLabel = document.createElement('span');
            tierLabel.textContent = me.is_master ? 'Master' : 'Daughter';
            tierBadge.append(dot, tierLabel);
            if (me.name) {
                const nameSpan = document.createElement('span');
                nameSpan.className = 'identity-pill-name';
                nameSpan.textContent = me.name;
                tierBadge.appendChild(nameSpan);
            }
            tierBadge.className = me.is_master
                ? 'identity-pill identity-pill-master'
                : 'identity-pill identity-pill-daughter';
            tierBadge.title = `${me.name} (${me.prefix}...)`;
        }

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
        el('login-screen').setAttribute('aria-hidden', 'true');
        el('app-container').classList.remove('hidden');
        el('app-container').removeAttribute('aria-hidden');

        await loadVaultGroups();
        switchTab('links');
    }

    function wireEvents() {
        el('api-base-input').value = state.apiBase;

        el('login-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            hideError('login-error');
            const submitBtn = el('login-submit-btn');
            const defaultLabel = submitBtn.dataset.defaultLabel || submitBtn.textContent;
            submitBtn.dataset.defaultLabel = defaultLabel;

            const apiKey = el('api-key-input').value.trim();
            const signingSecret = el('signing-secret-input').value.trim();
            const apiBase = el('api-base-input').value.trim();
            if (!apiKey || !signingSecret) {
                showError('login-error', 'API key and signing secret are required.');
                return;
            }

            state.apiKey = apiKey;
            state.signingSecret = signingSecret;
            state.apiBase = apiBase;
            submitBtn.disabled = true;
            submitBtn.textContent = 'Unlocking...';

            try {
                await authenticateAndEnter();
                safeStorageSet(window.sessionStorage, STORAGE_KEY_API, state.apiKey);
                safeStorageSet(window.sessionStorage, STORAGE_KEY_SECRET, state.signingSecret);
                safeStorageSet(window.localStorage, STORAGE_KEY_BASE, state.apiBase);
            } catch (err) {
                state.apiKey = '';
                state.signingSecret = '';
                showError('login-error', err.message);
            } finally {
                submitBtn.disabled = false;
                submitBtn.textContent = defaultLabel;
            }
        });

        el('logout-btn').addEventListener('click', () => {
            safeStorageRemove(window.sessionStorage, STORAGE_KEY_API);
            safeStorageRemove(window.sessionStorage, STORAGE_KEY_SECRET);
            state.apiKey = '';
            state.signingSecret = '';
            state.me = null;
            state.vaultGroups = [];
            state.allKeys = [];
            state.editingKey = null;
            state.selectedKeyIds.clear();
            state.pendingDeleteKeyId = null;
            state.auditOffset = 0;
            state.activeTab = 'links';

            el('api-key-input').value = '';
            el('signing-secret-input').value = '';
            el('created-link-url-input').value = '';
            el('created-link-reveal').classList.add('hidden');
            el('minted-api-key-val').textContent = '';
            el('minted-signing-secret-val').textContent = '';
            el('modal-link-url-input').value = '';
            el('links-table-body').innerHTML = '';
            el('grants-table-body').innerHTML = '';
            el('keys-table-body').innerHTML = '';
            el('audit-table-body').innerHTML = '';
            el('settings-kv-grid').innerHTML = '';
            el('caller-tier-badge').className = 'identity-pill';
            el('caller-tier-badge').replaceChildren();
            el('caller-tier-badge').removeAttribute('title');
            ['login-error', 'link-form-error', 'key-form-error', 'kf-groups-error', 'delete-key-error', 'audit-error'].forEach(hideError);
            ['tab-btn-grants', 'tab-btn-keys', 'tab-btn-audit', 'tab-btn-settings'].forEach((id) => {
                el(id).classList.add('hidden');
            });
            document.querySelectorAll('.modal-overlay').forEach((overlay) => {
                overlay.classList.add('hidden');
                overlay.setAttribute('aria-hidden', 'true');
            });
            modalTriggerFocus.clear();

            el('app-container').classList.add('hidden');
            el('app-container').setAttribute('aria-hidden', 'true');
            el('login-screen').classList.remove('hidden');
            el('login-screen').removeAttribute('aria-hidden');
            el('api-key-input').focus();
        });

        el('refresh-btn').addEventListener('click', refreshActiveTab);

        const topBar = el('top-bar');
        if (topBar) {
            window.addEventListener('scroll', () => {
                topBar.classList.toggle('stuck', window.scrollY > 12);
            }, { passive: true });
        }

        document.querySelectorAll('.tab-btn').forEach((btn) => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab));
            btn.addEventListener('keydown', (ev) => {
                if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
                const visibleTabs = Array.from(document.querySelectorAll('.tab-btn')).filter(
                    (b) => !b.classList.contains('hidden')
                );
                const idx = visibleTabs.indexOf(btn);
                if (idx === -1 || visibleTabs.length < 2) return;
                ev.preventDefault();
                const nextIdx = (idx + (ev.key === 'ArrowRight' ? 1 : -1) + visibleTabs.length) % visibleTabs.length;
                const nextBtn = visibleTabs[nextIdx];
                nextBtn.focus();
                switchTab(nextBtn.dataset.tab);
            });
        });

        el('btn-open-create-link').addEventListener('click', () => {
            hideError('link-form-error');
            setModalVisible('create-link-modal', true);
            el('link-group-select').focus();
        });
        el('close-create-link-btn').addEventListener('click', () => setModalVisible('create-link-modal', false));
        el('cancel-create-link-btn').addEventListener('click', () => setModalVisible('create-link-modal', false));
        el('dismiss-created-link-btn').addEventListener('click', () => {
            el('created-link-url-input').value = '';
            el('created-link-reveal').classList.add('hidden');
            el('btn-open-create-link').focus();
        });

        el('create-link-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            hideError('link-form-error');
            const submitBtn = el('create-link-btn');
            submitBtn.disabled = true;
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
                setModalVisible('create-link-modal', false);
                el('created-link-url-input').value = fullShareUrl(created.share_path);
                el('created-link-reveal').classList.remove('hidden');
                el('link-cause-input').value = '';
                el('link-welcome-input').value = '';
                el('link-allow-private-checkbox').checked = false;
                if (state.me?.link_limits) {
                    el('link-ttl-input').value = String(state.me.link_limits.default_ttl_hours);
                    el('link-max-uses-input').value = String(state.me.link_limits.default_max_uses);
                    el('link-duration-days-input').value = String(state.me.link_limits.default_whitelist_duration_days);
                }
                showToast('Whitelist link generated');
                loadLinks();
            } catch (err) {
                showError('link-form-error', err.message);
                showToast(err.message, true);
            } finally {
                submitBtn.disabled = false;
            }
        });

        el('copy-created-link-btn').addEventListener('click', (ev) =>
            copyText(el('created-link-url-input').value, 'Link URL copied', ev.currentTarget)
        );
        el('links-status-filter').addEventListener('change', loadLinks);

        el('grants-status-filter').addEventListener('change', loadGrants);
        el('run-cleanup-btn').addEventListener('click', () =>
            runConfirmedAction(
                {
                    title: 'Run Vault Cleanup Sweep',
                    message: 'Check all overdue whitelist grants right now and remove expired IPs from Vault?',
                    confirmText: 'Run Cleanup Sweep',
                    danger: false
                },
                async () => {
                    const rep = await apiFetch('/maintenance/cleanup', { method: 'POST' });
                    showToast(
                        `Cleanup sweep done: removed ${rep.removed_from_vault}/${rep.checked}, failed ${rep.failed}`
                    );
                    loadGrants();
                }
            )
        );

        el('btn-open-create-key').addEventListener('click', () => showKeyForm(null));
        el('key-form').addEventListener('submit', handleKeyFormSubmit);
        el('select-all-keys').addEventListener('change', (ev) => {
            const checkboxes = document.querySelectorAll('#keys-table-body input.row-select');
            checkboxes.forEach((cb) => {
                cb.checked = ev.target.checked;
                if (ev.target.checked) {
                    state.selectedKeyIds.add(cb.dataset.id);
                } else {
                    state.selectedKeyIds.delete(cb.dataset.id);
                }
            });
            syncKeyBatchUi();
        });
        el('delete-selected-keys').addEventListener('click', batchDeleteKeys);

        el('delete-key-form').addEventListener('submit', async (ev) => {
            ev.preventDefault();
            if (!state.pendingDeleteKeyId) return;
            hideError('delete-key-error');
            const submitBtn = el('delete-key-form').querySelector('button[type="submit"]');
            if (submitBtn) submitBtn.disabled = true;
            const destId = el('reassign-owner-select').value;
            try {
                await apiFetch(`/keys/${state.pendingDeleteKeyId}?reassign_to=${encodeURIComponent(destId)}`, {
                    method: 'DELETE'
                });
                state.selectedKeyIds.delete(state.pendingDeleteKeyId);
                setModalVisible('delete-key-modal', false);
                showToast('Links reassigned and key deleted');
                loadKeys();
            } catch (err) {
                showError('delete-key-error', err.message);
                showToast(err.message, true);
            } finally {
                if (submitBtn) submitBtn.disabled = false;
            }
        });

        el('audit-search-btn').addEventListener('click', triggerAuditSearch);
        el('audit-clear-btn').addEventListener('click', clearAuditFilters);
        ['audit-search-filter', 'audit-action-filter', 'audit-ip-filter', 'audit-key-filter'].forEach((id) => {
            el(id).addEventListener('keydown', (ev) => {
                if (ev.key === 'Enter') {
                    ev.preventDefault();
                    triggerAuditSearch();
                }
            });
        });
        el('audit-action-filter').addEventListener('change', triggerAuditSearch);
        el('audit-since-filter').addEventListener('change', triggerAuditSearch);
        el('audit-until-filter').addEventListener('change', triggerAuditSearch);
        el('audit-prev-btn').addEventListener('click', () => {
            state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
            loadAuditLogs();
        });
        el('audit-next-btn').addEventListener('click', () => {
            state.auditOffset += state.auditLimit;
            loadAuditLogs();
        });

        el('close-link-details-btn').addEventListener('click', () => setModalVisible('link-details-modal', false));
        el('close-link-details-footer-btn').addEventListener('click', () => setModalVisible('link-details-modal', false));
        el('copy-modal-link-btn').addEventListener('click', (ev) =>
            copyText(el('modal-link-url-input').value, 'Link URL copied', ev.currentTarget)
        );
        el('close-create-key-btn').addEventListener('click', () => setModalVisible('create-key-modal', false));
        el('cancel-create-key-btn').addEventListener('click', () => setModalVisible('create-key-modal', false));
        el('close-delete-key-btn').addEventListener('click', () => setModalVisible('delete-key-modal', false));
        el('cancel-delete-key-btn').addEventListener('click', () => setModalVisible('delete-key-modal', false));
        el('secret-reveal-dismiss-btn').addEventListener('click', () => setModalVisible('secret-reveal-modal', false));
        el('copy-minted-key-btn').addEventListener('click', (ev) =>
            copyText(el('minted-api-key-val').textContent, 'API key copied', ev.currentTarget)
        );
        el('copy-minted-secret-btn').addEventListener('click', (ev) =>
            copyText(el('minted-signing-secret-val').textContent, 'Signing secret copied', ev.currentTarget)
        );

        el('confirm-modal-cancel').addEventListener('click', () => resolveConfirmModal(false));
        el('confirm-modal-confirm').addEventListener('click', () => resolveConfirmModal(true));

        document.querySelectorAll('.modal-overlay').forEach((overlay) => {
            overlay.addEventListener('click', (ev) => {
                if (ev.target === overlay) {
                    if (overlay.id === 'confirm-modal') {
                        resolveConfirmModal(false);
                    } else {
                        setModalVisible(overlay.id, false);
                    }
                }
            });
        });
        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape') {
                if (pendingConfirmResolve) {
                    resolveConfirmModal(false);
                }
                document.querySelectorAll('.modal-overlay').forEach((overlay) => {
                    if (overlay.id !== 'confirm-modal' && !overlay.classList.contains('hidden')) {
                        setModalVisible(overlay.id, false);
                    }
                });
            }
        });
    }

    wireEvents();
    if (window.location.protocol === 'file:') {
        showError('login-error', 'This UI must be opened over http(s) from the simply_white_list server, not via file://.');
    } else if (state.apiKey && state.signingSecret) {
        authenticateAndEnter().catch((err) => {
            safeStorageRemove(window.sessionStorage, STORAGE_KEY_API);
            safeStorageRemove(window.sessionStorage, STORAGE_KEY_SECRET);
            state.apiKey = '';
            state.signingSecret = '';
            el('login-screen').removeAttribute('aria-hidden');
            el('app-container').setAttribute('aria-hidden', 'true');
            showError('login-error', `Saved session could not be restored: ${err.message}`);
        });
    }
})();
