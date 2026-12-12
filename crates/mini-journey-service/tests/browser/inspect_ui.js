// Drives the REAL page (served by the real `mininet-journey` binary) in headless
// Chromium. The inspection API answers are canned where a real object would be
// needed; the validation failure (an invalid anchor) is the real service's.
//
//   node inspect_ui.js PATH_TO_mininet-journey
//
// Needs Playwright (PLAYWRIGHT_MODULE, default: global) and a Chromium
// (CHROMIUM, default /opt/pw-browsers/chromium-1243/chrome-linux64/chrome).
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const bin = process.argv[2];
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || '/opt/node22/lib/node_modules/playwright');
const exe = process.env.CHROMIUM || '/opt/pw-browsers/chromium-1243/chrome-linux64/chrome';
const G = 'a'.repeat(32), M = 'b'.repeat(32);
const MAX = '18446744073709551615', BEYOND = '9007199254740993';

function verdict(over) {
  return Object.assign({
    verdict: 'verified', code: 'ok', explain: 'explained', kind: 'permit', digest: 'd'.repeat(64),
    object_id: 'e'.repeat(64), binding: 'verified', bound_to_recipient: true,
    signature: 'verified', signature_checked: true, terms_status: 'verified',
    terms: { limit_micro: MAX, issued_height: BEYOND, valid_through_height: '20', not_after_ms: '4000000000000' },
  }, over || {});
}
function answer(over) {
  return {
    ok: true, kind: 'credit.inspect', request: null,
    inspection: { capability: 'available', output: {
      tool: 'mini-credit-inspect', version: 1, mode: 'open-borrower', delivery: verdict(over),
      settlement: { established: false, state: 'pending', explain: 'This tool consults no ledger.' } } },
  };
}

let failures = 0;
function check(name, cond, detail) {
  if (cond) { console.log('ok   ' + name); } else { failures++; console.log('FAIL ' + name + (detail ? ': ' + detail : '')); }
}

(async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mj-ui-'));
  const svc = spawn(bin, ['--home', home], { stdio: ['ignore', 'pipe', 'inherit'] });
  const url = await new Promise((resolve, reject) => {
    let buf = '';
    svc.stdout.on('data', (d) => { buf += d; const m = buf.match(/http:\/\/127\.0.0.1:\d+\/bootstrap\?t=\w+/); if (m) { resolve(m[0]); } });
    svc.on('exit', () => reject(new Error('service exited')));
  });
  const browser = await chromium.launch({ executablePath: exe, args: ['--no-sandbox'] });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));

  // What the next canned credit_inspect call does.
  let mode = { kind: 'answer', body: answer() };
  let hold = null;
  await page.route('**/api/op', async (route) => {
    const req = route.request();
    let body = {};
    try { body = JSON.parse(req.postData() || '{}'); } catch (e) { /* not ours */ }
    // Invalid anchors go to the REAL service, which refuses them itself.
    if (body.op !== 'credit_inspect' || body.grant !== G || body.borrower_key === 'zz') { return route.continue(); }
    if (hold) { await hold; }
    if (mode.kind === 'abort') { return route.abort(); }
    if (mode.kind === 'garbage') { return route.fulfill({ status: 200, contentType: 'application/json', body: 'this is not json' }); }
    if (mode.kind === 'text500') { return route.fulfill({ status: 500, contentType: 'text/plain', body: 'boom' }); }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mode.body) });
  });

  await page.goto(url);
  await page.waitForSelector('#inspect-form');
  const delivery = () => page.textContent('#delivery-out');
  const settlement = () => page.textContent('#settlement-out');
  async function submit(fields) {
    await page.fill('#insp-grant', fields.grant || G);
    await page.fill('#insp-message', fields.message || M);
    await page.selectOption('#insp-mode', fields.mode || 'structure');
    for (const [k, v] of Object.entries(fields.anchors || {})) { await page.fill('#inspect-form [name=' + k + ']', v); }
    await page.click('#inspect-form button:not([type=button])');
  }
  const settle = async (pred) => { for (let i = 0; i < 100; i++) { if (await pred()) { return true; } await page.waitForTimeout(50); } return false; };

  // 1. A verified inspection renders, tagged with the request it answers.
  await submit({ mode: 'structure' });
  check('verified result renders', await settle(async () => (await delivery()).includes('Verdict: verified')), await delivery());
  let d = await delivery();
  check('result is tagged with its request', d.includes(G) && d.includes(M) && d.includes('structure'), d);
  check('u64 values render exactly', d.includes(MAX) && d.includes(BEYOND), d);
  check('settlement stays not established', (await settlement()).includes('Not established (pending)'));

  // 2. Submitting clears the panel at once: a held request shows no stale verdict.
  let release;
  hold = new Promise((r) => { release = r; });
  await submit({ mode: 'structure', message: 'c'.repeat(32) });
  await page.waitForTimeout(150);
  d = await delivery();
  check('pending request clears the stale verdict', !d.includes('Verdict: verified') && d.includes('c'.repeat(32)), d);
  release(); hold = null;
  await settle(async () => (await delivery()).includes('Verdict'));

  // 3. A REAL validation failure (invalid anchor) never leaves the old verdict.
  await submit({ mode: 'borrower', anchors: { borrower_key: 'zz', issuer_key: 'a'.repeat(64), network_id: 'b'.repeat(64), max_height_span: '10' } });
  check('validation failure is shown in this request context',
    await settle(async () => (await delivery()).includes('NOT INSPECTED')), await delivery());
  d = await delivery();
  check('no stale verification beside the failed request',
    !d.includes('Verdict: verified') && d.includes(G) && d.includes('borrower'), d);
  check('settlement box is not stale either', (await settlement()).includes('Not established (pending)'));

  // 4. Transport error, malformed response, server error, not installed.
  for (const [name, m, expect] of [
    ['network error', { kind: 'abort' }, 'NOT INSPECTED'],
    ['malformed response', { kind: 'garbage' }, 'NOT INSPECTED'],
    ['server error', { kind: 'text500' }, 'NOT INSPECTED'],
    ['not installed', { kind: 'answer', body: { ok: true, kind: 'credit.inspect', inspection: { capability: 'not_installed', output: null } } }, 'not installed'],
  ]) {
    mode = m;
    await submit({ mode: 'structure' });
    const done = await settle(async () => (await delivery()).includes(expect));
    d = await delivery();
    check(name + ' is shown for this request, not a stale verdict', done && !d.includes('Verdict: verified') && d.includes(G), d);
  }

  // 5. Each binding state reads differently, and a refusal never says "yes".
  for (const [name, over, must, mustNot] of [
    ['verified', {}, 'Addressed to you: yes', 'NOT'],
    ['refused', { verdict: 'refused', code: 'wrong_recipient', binding: 'refused', bound_to_recipient: false, signature: 'not_checked', signature_checked: false, terms_status: 'none', terms: null, object_id: null }, 'Addressed to you: NO, refused', 'Addressed to you: yes'],
    ['not checked', { verdict: 'verified', binding: 'not_checked', bound_to_recipient: false, signature: 'not_checked', signature_checked: false, terms_status: 'unverified' }, 'Addressed to you: not checked', 'Addressed to you: yes'],
  ]) {
    mode = { kind: 'answer', body: answer(over) };
    await submit({ mode: 'structure' });
    await settle(async () => (await delivery()).includes('Verdict'));
    d = await delivery();
    check('binding ' + name, d.includes(must) && !(mustNot !== 'NOT' && d.includes(mustNot)), d);
  }
  mode = { kind: 'answer', body: answer({ binding: 'not_checked', bound_to_recipient: false, signature: 'not_checked', signature_checked: false, terms_status: 'unverified' }) };
  await submit({ mode: 'structure' });
  await settle(async () => (await delivery()).includes('Verdict'));
  check('unverified contents are labelled', (await delivery()).includes('UNVERIFIED'), await delivery());

  check('no page errors', errors.length === 0, errors.join('; '));
  await browser.close();
  svc.kill();
  fs.rmSync(home, { recursive: true, force: true });
  console.log(failures === 0 ? 'ALL OK' : failures + ' FAILED');
  process.exit(failures === 0 ? 0 : 1);
})().catch((e) => { console.error('script error: ' + e.stack); process.exit(2); });
