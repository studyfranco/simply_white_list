# `simply_white_list` — WebUI Contract (`UI_CONTRACT.md`)

Maps `REQ-014` and `REQ-015` to exact DOM `#id` / `[data-*]` selectors across the Admin SPA (`static/index.html`) and Public Visitor Portal (`static/link.html`), Breeze Dark layout invariants, and viewport constraints. Use this contract for browser/QA automation without reading `static/`.

---

## 1. Breeze Dark Theme & Surface Invariants (`REQ-014`, `REQ-015`)

- **Palette Tokens**: Background `#232629`, card surface `#31363b`, elevated card/modal/filter surface `#383e45`, elevated border `#565b63`, input background `#17191b`, primary accent `#1cdc9a`, secondary highlight `#3daee9`, border `#4d5057`, danger `#e74c3c`.
- **Container & Transitions**:
  - `.container` spans `max-width: min(2400px, 96vw)` with fluid side padding (`--container-padding-x`) and `#top-bar` sticky header + tab navigation.
  - `@keyframes fadeIn` and `.container` transitions are **opacity-only** (no `transform` animations on containers or modals).
  - `.login-card` and `.modal-card` use `#383e45` backgrounds and `#565b63` borders.
  - Responsive modal widths clamp cleanly within small viewports via `calc(100vw - 2rem)` on `.modal-card-form` and `#secret-reveal-modal .modal-card`, with desktop sizing at `@media (min-width: 720px)` covering `#create-key-modal .modal-card-form`, `#create-link-modal .modal-card-form`, `#link-details-modal .modal-card-form`, and `#delete-key-modal .modal-card-form`.
  - Single-line revealed secrets (`#minted-api-key-val`, `#minted-signing-secret-val`) truncate cleanly with ellipsis and copy controls (`#copy-minted-key-btn`, `#copy-minted-secret-btn`).

---

## 2. Admin SPA Selectors (`static/index.html`)

- **Login (`#login-screen`, `#login-form`)**:
  - `#api-key-input`, `#signing-secret-input`, `#api-base-input`, `#login-error`, `#login-submit-btn`.
- **Dashboard Shell (`#app-container`)**:
  - Header: `#top-bar`, `#header-actions`, `#caller-tier-badge` (`.identity-pill`, `.identity-pill-master` / `.identity-pill-daughter`, `.identity-pill-dot`, `.identity-pill-name`), `#refresh-btn`, `#logout-btn`.
  - Tabs (`[data-tab]`):
    - `links` (`#tab-links`)
    - `grants` (`#tab-btn-grants`, `#tab-grants`; Master-only)
    - `keys` (`#tab-btn-keys`, `#tab-keys`; Master-only)
    - `audit` (`#tab-btn-audit`, `#tab-audit`; Master-only)
    - `settings` (`#tab-btn-settings`, `#tab-settings`; Master-only)
- **Whitelist Links (`#tab-links`)**:
  - `#links-status-filter`, `#btn-open-create-link`, `#created-link-reveal`, `#created-link-url-input`, `#copy-created-link-btn`, `#dismiss-created-link-btn`, `#links-table-body`.
  - Create Link Modal (`#create-link-modal`, `#create-link-form`): `#close-create-link-btn`, `#link-limits-hint`, `#link-group-select`, `#link-cause-input`, `#link-ttl-input`, `#link-max-uses-input`, `#link-duration-days-input`, `#link-allow-private-checkbox`, `#link-welcome-input`, `#cancel-create-link-btn`, `#create-link-btn`.
  - Link Details Modal (`#link-details-modal`): `#close-link-details-btn`, `#link-details-summary`, `#modal-link-url-input`, `#copy-modal-link-btn`, `#link-usages-body`, `#close-link-details-footer-btn`.
- **Vault Expirations (`#tab-grants`)**:
  - `#grants-status-filter`, `#run-cleanup-btn`, `#grants-table-body`.
- **API Keys (`#tab-keys`)**:
  - `#btn-open-create-key`, `#select-all-keys`, `#delete-selected-keys`, `#keys-table-body`.
  - Create/Edit Key Modal (`#create-key-modal`, `#key-form`): `#close-create-key-btn`, `#kf-name`, `#kf-bound-ips`, `#kf-master-note`, `#kf-groups-list`, `#kf-groups-error`, `#kf-submit-btn`, `#cancel-create-key-btn`, `#key-form-error`.
  - Reassign Delete Modal (`#delete-key-modal`, `#delete-key-form`): `#close-delete-key-btn`, `#delete-key-warning`, `#delete-key-links-list`, `#reassign-owner-select`, `#delete-key-error`, `#cancel-delete-key-btn`.
  - Secret Reveal Modal (`#secret-reveal-modal`): `#secret-reveal-title`, `#minted-key-box`, `#minted-api-key-val`, `#copy-minted-key-btn`, `#minted-signing-secret-val`, `#copy-minted-secret-btn`, `#secret-reveal-dismiss-btn`.
- **Audit Logs (`#tab-audit`) & System Settings (`#tab-settings`)**:
  - Filters: `#audit-search-filter`, `#audit-action-filter` (`#audit-action-options`, including `MAINTENANCE_CLEANUP`), `#audit-ip-filter`, `#audit-key-filter`, `#audit-since-filter`, `#audit-until-filter`, `#audit-search-btn`, `#audit-clear-btn`.
  - Table (6 columns: Timestamp, API Key, Client IP, Action, Target, Details): `#audit-table-body`, `#audit-prev-btn`, `#audit-page-info`, `#audit-next-btn`, `#audit-error`.
  - Settings grid: `#settings-kv-grid`.

---

## 3. Public Visitor Portal (`static/link.html`, `/l/{token}`)

- **Containers**: `.visitor-shell`, `.visitor-card`, `#link-loading`, `#link-unavailable`, `#link-form-section`, `#link-success-section`.
- **Probe Status Chips**: `#probe-v4-status`, `#probe-v6-status`, `#probe-lan-warning`.
- **Submission Form (`#visitor-submit-form`)**: `#visitor-name-input`, `#submit-error`, `#submit-btn`.
- **Success View**: `#result-visitor-name`, `#result-ipv4`, `#result-ipv6`, `#result-validity`, `#result-warnings`, `#welcome-message-box`.

---

## 4. Viewport & Error Invariants

- Desktop (`1440x900`) and mobile (`390x844`) viewports on both `/` and `/l/{token}` must keep `document.documentElement.scrollWidth <= window.innerWidth` with `0` uncaught JS exceptions and `0` console errors.
