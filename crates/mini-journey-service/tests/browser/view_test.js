// Unit tests of the pure render logic (no DOM, no browser): node view_test.js
'use strict';
const assert = require('assert');
const V = require('../../assets/inspect_view.js');
const req = { grant: 'a'.repeat(32), message: 'b'.repeat(32), mode: 'borrower' };
const MAX = '18446744073709551615', BEYOND = '9007199254740993';

function delivery(over) {
  return Object.assign({
    verdict: 'verified', code: 'ok', explain: 'explained', kind: 'permit', digest: 'd'.repeat(64),
    object_id: 'e'.repeat(64), binding: 'verified', bound_to_recipient: true,
    signature: 'verified', signature_checked: true, terms_status: 'verified',
    terms: { limit_micro: MAX, issued_height: BEYOND },
  }, over || {});
}
function response(over) {
  return { state: 'response', status: 200, body: { ok: true, kind: 'credit.inspect', inspection: { capability: 'available', output: {
    delivery: delivery(over), settlement: { established: false, state: 'pending', explain: 'No ledger consulted.' } } } } };
}
const text = (o) => V.describe(req, o).delivery;

// Every state carries the request it answers, and settlement is never established.
for (const o of [{ state: 'pending' }, { state: 'transport_error' }, { state: 'bad_response', status: 500 },
  { state: 'response', status: 400, body: { ok: false, kind: 'service.refused', message: 'bad hex' } },
  { state: 'response', status: 200, body: { ok: true, kind: 'credit.inspect', inspection: { capability: 'not_installed', output: null } } },
  response()]) {
  const v = V.describe(req, o);
  assert.ok(v.delivery.includes(req.grant) && v.delivery.includes(req.message) && v.delivery.includes('borrower'), v.delivery);
  assert.ok(v.settlement.includes('Not established (pending)'), v.settlement);
  assert.ok(!/final|conflicted/i.test(v.settlement.replace('No ledger consulted.', '')), v.settlement);
}

// Failures never show a verdict.
for (const o of [{ state: 'pending' }, { state: 'transport_error' }, { state: 'bad_response', status: 502 },
  { state: 'response', status: 400, body: { ok: false, kind: 'service.refused', message: 'bad hex' } },
  { state: 'response', status: 200, body: { ok: false, kind: 'credit.inspect', message: 'no such object' } },
  { state: 'response', status: 200, body: { ok: true, kind: 'credit.inspect', inspection: { capability: 'available', output: null } } },
  { state: 'response', status: 200, body: {} }]) {
  assert.ok(!text(o).includes('Verdict'), text(o));
}
assert.ok(text({ state: 'response', status: 400, body: { ok: false, kind: 'service.refused', message: 'bad hex' } }).includes('NOT INSPECTED: bad hex'));
assert.ok(text({ state: 'response', status: 200, body: { ok: true, kind: 'credit.inspect', inspection: { capability: 'not_installed', output: null } } }).includes('Credit inspector not installed'));

// Binding states read differently; only a verified one says yes.
const yes = 'Addressed to you: yes';
assert.ok(text(response()).includes(yes));
const refused = text(response({ verdict: 'refused', code: 'wrong_recipient', binding: 'refused', bound_to_recipient: false, signature: 'not_checked', signature_checked: false, terms_status: 'none', terms: null, object_id: null }));
assert.ok(refused.includes('Addressed to you: NO, refused') && !refused.includes(yes) && !refused.includes('Contents'), refused);
const unchecked = text(response({ binding: 'not_checked', bound_to_recipient: false, signature: 'not_checked', signature_checked: false, terms_status: 'unverified' }));
assert.ok(unchecked.includes('Addressed to you: not checked') && !unchecked.includes(yes), unchecked);
assert.ok(unchecked.includes('Signature: not checked') && unchecked.includes('UNVERIFIED'), unchecked);
const badsig = text(response({ verdict: 'refused', code: 'payload_bad_signature', binding: 'not_checked', bound_to_recipient: false, signature: 'refused', signature_checked: false, terms_status: 'none', terms: null, object_id: null }));
assert.ok(badsig.includes('Signature: REFUSED') && !badsig.includes(yes), badsig);

// u64 values stay exact: strings are shown as given, never through Number().
const big = text(response());
assert.ok(big.includes('limit_micro: ' + MAX) && big.includes('issued_height: ' + BEYOND), big);
assert.strictEqual(String(Number(BEYOND)), '9007199254740992', 'the hazard is real');
console.log('view_test: all ok');
