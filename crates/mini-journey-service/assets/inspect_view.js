// The pure part of the credit-inspection panel: given the request that was made
// and what came back, say what to show. No DOM, no network, no Number(): every
// value from the inspector is a string and stays one, so a u64 above 2^53 is
// shown exactly. Loaded by the page and by the node tests.
(function (root) {
  'use strict';

  var NOT_INSTALLED = 'Credit inspector not installed. This build cannot inspect credit objects.';
  var SETTLEMENT_DEFAULT = 'Nothing on this page checks settlement.';

  function tag(req) {
    return 'Request: grant ' + req.grant + ', object ' + req.message + ', check ' + req.mode;
  }

  function bindingLine(d) {
    if (d.binding === 'verified') { return 'Addressed to you: yes (checked against the anchors you gave)'; }
    if (d.binding === 'refused') { return 'Addressed to you: NO, refused (this object is not addressed as your anchors say)'; }
    return 'Addressed to you: not checked';
  }

  function signatureLine(d) {
    if (d.signature === 'verified') { return 'Signature: verified'; }
    if (d.signature === 'refused') { return 'Signature: REFUSED (it does not verify under the key you gave)'; }
    return 'Signature: not checked';
  }

  function termsLines(d) {
    if (!d.terms) { return []; }
    var head = d.terms_status === 'verified'
      ? 'Contents (verified):'
      : 'Contents (UNVERIFIED: read from the object, not tied to you and not signature-checked):';
    var lines = [head];
    Object.keys(d.terms).forEach(function (k) { lines.push('  ' + k + ': ' + String(d.terms[k])); });
    return lines;
  }

  function settlementText(req, explain) {
    return tag(req) + '\nNot established (pending).\n' + (explain || SETTLEMENT_DEFAULT);
  }

  function failure(req, why) {
    return {
      cls: 'failed',
      delivery: tag(req) + '\nNOT INSPECTED: ' + why,
      settlement: settlementText(req, null),
    };
  }

  // outcome: {state:'pending'} | {state:'transport_error'} |
  //          {state:'bad_response', status} | {state:'response', status, body}
  function describe(req, outcome) {
    if (outcome.state === 'pending') {
      return { cls: 'pending', delivery: tag(req) + '\nInspecting...', settlement: settlementText(req, null) };
    }
    if (outcome.state === 'transport_error') {
      return failure(req, 'the request could not be sent or the connection was lost');
    }
    if (outcome.state === 'bad_response') {
      return failure(req, 'the service answered with something this page cannot read (status ' + outcome.status + ')');
    }
    var r = outcome.body || {};
    if (r.kind !== 'credit.inspect') {
      return failure(req, r.message || ('the service refused this request (status ' + outcome.status + ')'));
    }
    if (r.ok === false) { return failure(req, r.message || 'refused'); }
    var ins = r.inspection;
    if (!ins || ins.capability === 'not_installed') {
      return { cls: 'not_installed', delivery: tag(req) + '\n' + NOT_INSTALLED, settlement: settlementText(req, null) };
    }
    if (!ins.output || !ins.output.delivery) {
      return failure(req, 'the inspector gave no answer');
    }
    var d = ins.output.delivery;
    var lines = [tag(req), 'Verdict: ' + d.verdict + ' (' + d.code + ')', d.explain];
    lines.push('Kind: ' + (d.kind || 'unknown') + '; digest: ' + (d.digest || 'not shown'));
    if (d.object_id) { lines.push('Object id: ' + d.object_id); }
    lines.push(bindingLine(d));
    lines.push(signatureLine(d));
    Array.prototype.push.apply(lines, termsLines(d));
    var st = ins.output.settlement;
    return {
      cls: d.verdict === 'verified' ? 'verified' : 'refused',
      delivery: lines.join('\n'),
      settlement: settlementText(req, st && st.explain),
    };
  }

  var api = { describe: describe, tag: tag };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; } else { root.InspectView = api; }
})(typeof window !== 'undefined' ? window : this);
