#!/usr/bin/env node
// Dispatch Forgejo workflow(s) once all expected peer Layer checks/runs are success.
import { execFileSync } from 'node:child_process';

const {
  GITHUB_SERVER_URL,
  GITHUB_REPOSITORY,
  HEAD_SHA,
  GITHUB_SHA,
  BEFORE_SHA = '',
  EVENT_NAME = '',
  SELF_CONTEXT = '',
  API_TOKEN,
  REG_TOKEN,
  WAIT_CONTEXTS = '',
  WAIT_RUN_TITLES = '',
  DISPATCH_WORKFLOWS = '',
  DISPATCH_TARGET_CONTEXTS = '',
  DISPATCH_TARGET_RUN_TITLES = '',
  DISPATCH_REF = 'master',
} = process.env;

const sha = (HEAD_SHA || GITHUB_SHA || '').trim();
const waitCtxs = WAIT_CONTEXTS.split(',').map((s) => s.trim()).filter(Boolean);
const waitTitles = WAIT_RUN_TITLES.split(',').map((s) => s.trim()).filter(Boolean);
const targets = DISPATCH_WORKFLOWS.split(',').map((s) => s.trim()).filter(Boolean);
const targetCtxs = DISPATCH_TARGET_CONTEXTS.split(',').map((s) => s.trim());
const targetTitles = DISPATCH_TARGET_RUN_TITLES.split(',').map((s) => s.trim());
const tokens = [API_TOKEN, REG_TOKEN].filter(Boolean);

const serverBase = (GITHUB_SERVER_URL || '').trim().replace(/\/+$/, '');
if (!serverBase || !GITHUB_REPOSITORY || !sha || targets.length === 0) {
  console.error('Missing required env vars for ci-dispatch.mjs');
  process.exit(1);
}
if (!/^https:\/\/[\[\]A-Za-z0-9._:-]+$/.test(serverBase)) {
  console.error(`Invalid or non-HTTPS GITHUB_SERVER_URL for ci-dispatch.mjs: ${serverBase}`);
  process.exit(1);
}
if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(GITHUB_REPOSITORY)) {
  console.error(`Invalid GITHUB_REPOSITORY for ci-dispatch.mjs: ${GITHUB_REPOSITORY}`);
  process.exit(1);
}
if (!DISPATCH_REF || /[\s\x00-\x1f\x7f]/.test(DISPATCH_REF)) {
  console.error(`Invalid DISPATCH_REF for ci-dispatch.mjs: ${DISPATCH_REF}`);
  process.exit(1);
}
if (!/^[0-9a-f]{40}$/i.test(sha)) {
  console.error(`Invalid commit SHA for ci-dispatch.mjs: ${sha}`);
  process.exit(1);
}
if (tokens.length === 0) {
  console.error('Missing API_TOKEN / REG_TOKEN for ci-dispatch.mjs');
  process.exit(1);
}
for (const file of targets) {
  if (!/^[A-Za-z0-9._-]+\.yml$/.test(file)) {
    console.error(`Invalid workflow filename: ${file}`);
    process.exit(1);
  }
}

const ACTIVE_OR_DONE = new Set([
  'waiting', 'pending', 'queued', 'running', 'in_progress', 'success', 'blocked',
]);

async function fetchJsonWithFallback(url) {
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      redirect: 'error',
      headers: { Authorization: `token ${tok}`, Accept: 'application/json' },
    });
    if (res.ok) {
      return res.status === 204 ? null : res.json();
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} for ${url}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed GET ${url}`);
}

async function fetchRunsByTitle(targetSha, neededTitles) {
  const shaLower = targetSha.toLowerCase();
  const needed = new Set(neededTitles.filter(Boolean));
  const latest = new Map();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const url = `${serverBase}/api/v1/repos/${GITHUB_REPOSITORY}/actions/runs?limit=50&page=${page}`;
    const body = await fetchJsonWithFallback(url);
    const runs = body.workflow_runs || [];
    for (const r of runs) {
      const rsha = (r.commit_sha || r.head_sha || '').toLowerCase();
      if (rsha !== shaLower) continue;
      const title = (r.title || '').trim();
      if (!title) continue;
      const prev = latest.get(title);
      if (!prev || (r.id || 0) > (prev.id || 0)) {
        latest.set(title, r);
      }
    }
    if (runs.length < 50) break;
    if (needed.size > 0 && [...needed].every((t) => latest.has(t))) break;
  }
  return new Map([...latest.entries()].map(([k, v]) => [k, (v.status || 'missing').toLowerCase()]));
}

async function dispatchOne(file) {
  const url = `${serverBase}/api/v1/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/dispatches`;
  const payload = JSON.stringify({ ref: DISPATCH_REF, inputs: { head_sha: sha } });
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Authorization: `token ${tok}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: payload,
    });
    if (res.ok || res.status === 204) {
      console.log(`Dispatched ${file} for ${sha} (HTTP ${res.status})`);
      return;
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} dispatching ${file}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed to dispatch ${file}`);
}

const ALL_LAYER1_CONTEXTS = [
  'CI Rust / rust (push)',
  'CI Fmt / fmt (push)',
  'CI Audit / audit (push)',
  'CI Web / web (push)',
];

const ZERO_SHA = '0000000000000000000000000000000000000000';
// Keep these regexes strictly synced with `on.push.paths` in .forgejo/workflows/ci-*.yml.
const DOC_ONLY_RE = /^(?:README\.md|AGENT\.MD|docs\/.*|.*\.md|[^/]+\.svg)$/;
const RUST_FMT_RE = /^(?:src\/|tests\/|Cargo\.toml$|Cargo\.lock$|\.cargo\/|vendor\/|\.forgejo\/workflows\/|\.github\/workflows\/|scripts\/|Dockerfile)/;
const AUDIT_RE = /^(?:src\/|tests\/|Cargo\.toml$|Cargo\.lock$|\.cargo\/|vendor\/|\.forgejo\/workflows\/|\.github\/workflows\/|scripts\/|Dockerfile|docker-compose\.yml$|\.githooks\/|README\.md$|AGENT\.MD$|docs\/|.*\.md$|[^/]+\.svg$)/;
const WEB_RE = /^(?:static\/|public\/|frontend\/|.*\.html$|.*\.css$|.*\.js$|scripts\/ci-dispatch\.mjs$|tests_blackbox\/|\.forgejo\/workflows\/|\.github\/workflows\/)/;
const RUST_BUILD_RE = /^(?:src\/|tests\/|static\/|tests_blackbox\/|Cargo\.toml$|Cargo\.lock$|\.cargo\/|vendor\/|\.forgejo\/workflows\/|\.github\/workflows\/|scripts\/|Dockerfile)/;

function resolveExpectedPeers() {
  if (waitCtxs.length > 0) {
    return { shouldDispatch: true, peers: waitCtxs };
  }
  const selfCtx = SELF_CONTEXT.trim();
  const fullPeers = ALL_LAYER1_CONTEXTS.filter((c) => c !== selfCtx);

  if (EVENT_NAME !== 'push' || !/^[0-9a-f]{40}$/i.test(BEFORE_SHA) || BEFORE_SHA === ZERO_SHA) {
    console.log('Full Layer 1 peer check required (non-push or unavailable BEFORE_SHA).');
    return { shouldDispatch: true, peers: fullPeers };
  }

  let files = [];
  try {
    const out = execFileSync(
      'git',
      ['-c', 'core.quotepath=false', 'diff', '--no-renames', '--name-only', BEFORE_SHA, sha],
      {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    files = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } catch (err) {
    console.log(`git diff unavailable (${err.message}); falling back to all Layer 1 peers.`);
    return { shouldDispatch: true, peers: fullPeers };
  }

  if (files.length === 0) {
    console.log('Empty diff; falling back to all Layer 1 peers.');
    return { shouldDispatch: true, peers: fullPeers };
  }

  if (files.every((f) => DOC_ONLY_RE.test(f))) {
    console.log('Docs/SVG-only diff; skipping Layer 2 (CI E2E) dispatch.');
    return { shouldDispatch: false, peers: [] };
  }

  const needRust = files.some((f) => RUST_BUILD_RE.test(f));
  const needFmt = files.some((f) => RUST_FMT_RE.test(f));
  const needWeb = files.some((f) => WEB_RE.test(f));
  const needAudit = files.some((f) => AUDIT_RE.test(f));

  if (!needRust) {
    console.log('No Rust/UI/E2E runtime files changed; skipping Layer 2 (CI E2E) dispatch.');
    return { shouldDispatch: false, peers: [] };
  }

  const expected = [];
  if (needRust) expected.push('CI Rust / rust (push)');
  if (needFmt) expected.push('CI Fmt / fmt (push)');
  if (needAudit) expected.push('CI Audit / audit (push)');
  if (needWeb) expected.push('CI Web / web (push)');
  const peers = expected.filter((c) => c !== selfCtx);
  console.log(`Path-filtered Layer 1 peers for ${files.length} changed file(s): ${peers.join(', ') || '(none)'}`);
  return { shouldDispatch: true, peers };
}

async function main() {
  const { shouldDispatch, peers: expectedCtxs } = resolveExpectedPeers();
  if (!shouldDispatch) {
    return;
  }

  let byCtx = new Map();
  let byTitle = new Map();

  if (expectedCtxs.length > 0 || targetCtxs.some(Boolean)) {
    const statusUrl = `${serverBase}/api/v1/repos/${GITHUB_REPOSITORY}/commits/${sha}/status`;
    const body = await fetchJsonWithFallback(statusUrl);
    byCtx = new Map((body.statuses || []).map((s) => [s.context, (s.status || 'missing').toLowerCase()]));
  }
  if (waitTitles.length > 0 || targetTitles.some(Boolean)) {
    byTitle = await fetchRunsByTitle(sha, [...waitTitles, ...targetTitles]);
  }

  for (const ctx of expectedCtxs) {
    const st = byCtx.get(ctx) || 'missing';
    console.log(`Peer status ${ctx}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer checks are success yet; skipping dispatch.');
      return;
    }
  }
  for (const title of waitTitles) {
    const st = byTitle.get(title) || 'missing';
    console.log(`Peer run ${title}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer workflow_dispatch runs are success yet; skipping dispatch.');
      return;
    }
  }

  for (let i = 0; i < targets.length; i++) {
    const file = targets[i];
    const tctx = targetCtxs[i] || '';
    const ttitle = targetTitles[i] || '';
    if (tctx) {
      const st = byCtx.get(tctx) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (status ${tctx}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    if (ttitle) {
      const st = byTitle.get(ttitle) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (run ${ttitle}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    await dispatchOne(file);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
