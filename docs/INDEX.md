# `simply_white_list` — Documentation Index (`docs/INDEX.md`)

Single entry point to durable repository documentation (policy: **strictly 2 root Markdown files** [`README.md`](../README.md) and [`AGENT.MD`](../AGENT.MD), **zero working `.md` files in Git**).

---

## Role-Based Navigation

| Role | Priority Reading | Scope |
| :--- | :--- | :--- |
| **`scout-researcher`** | [`AGENT.MD`](../AGENT.MD) -> [`specs/GOALS.md`](specs/GOALS.md) | Cross-repo/UI discovery (writes off-repo `RESEARCH_BRIEF.md` in session scratch only) |
| **`planner` & `spec-auditor`** | [`specs/GOALS.md`](specs/GOALS.md), [`specs/FEATURES.md`](specs/FEATURES.md) | `isolate`/`ext` boundaries, dual-stack probe security, `REQ-001`..`REQ-015` + Gherkin |
| **`feature-design-back` & `dev-back`** | [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`specs/FEATURES.md`](specs/FEATURES.md) | Axum `/api/*` & `/public/*` routes, `CANONICAL_V1`, RBAC group precedence, IP detection, cleanup |
| **`feature-design-front` & `dev-front`** | [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md), [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) | KDE Breeze Dark admin SPA (`static/index.html`) + visitor portal (`static/link.html`) |
| **`dev-db`** | [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD), [`architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) | SeaORM 2.0 migrations (`sqlite`/`postgres`/`mysql`), `master_marker`, `whitelist_grants` |
| **`contract-verifier`, `qa-test-author` & `feature-verifier`** *(black-box)* | [`specs/FEATURES.md`](specs/FEATURES.md), [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD), [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) | STDD `@req` acceptance suite (`tests_blackbox/`), `verify_req_traceability.sh`, Stage 6a |
| **Operator / Proxy Integrator** | [`../.agents/skills/use-white-list/SKILL.md`](../.agents/skills/use-white-list/SKILL.md), [`../README.md`](../README.md) | `CANONICAL_V1` recipes, dual-stack probe DNS/CORS config, Daughter delegation |

---

## Durable Document Inventory

- [`specs/GOALS.md`](specs/GOALS.md) — Mission, non-goals, `isolate` vs `ext` boundaries, synthetic documentation policy.
- [`specs/FEATURES.md`](specs/FEATURES.md) — Executable functional specification (`REQ-001`..`REQ-015`) with Gherkin scenarios verified by `tests_blackbox/`.
- [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) — Complete HTTP endpoint catalog, public probe/submission rules, and status codes.
- [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md) — `MasterPin` invariants, `Master`/`Daughter`/`public-visitor` authorization matrix, `vault_group_permissions` precedence, and `banlist` prohibition.
- [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD) — SeaORM 2.0 relational tables, indexes, and compact pending-deletion `whitelist_grants` model.
- [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) — Breeze Dark DOM contract for Admin SPA + Public Link visitor portal, `.identity-pill`, modals, and viewports.
- [`architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) — Repository directory and module map.
- [`../.agents/skills/use-white-list/SKILL.md`](../.agents/skills/use-white-list/SKILL.md) — In-repo operator skill and workflow guide.
