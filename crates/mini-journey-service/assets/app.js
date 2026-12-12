(function () {
  'use strict';
  var cap = (location.hash || '').slice(1);
  var csrf = '';
  var lastLimit = 50;
  var out = document.getElementById('out');
  function show(text, cls) { out.className = cls || ''; out.textContent = text; }
  function api(body) {
    return fetch('/api/op', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Csrf-Token': csrf, 'X-Capability': cap },
      body: JSON.stringify(body),
    }).then(function (r) {
      return r.json().catch(function () { return { ok: false, message: 'the service refused the request (' + r.status + ')' }; });
    });
  }
  function hex(buf) {
    var a = new Uint8Array(buf), s = '';
    for (var i = 0; i < a.length; i++) { s += (a[i] < 16 ? '0' : '') + a[i].toString(16); }
    return s;
  }
  function unhex(h) {
    var a = new Uint8Array(h.length / 2);
    for (var i = 0; i < a.length; i++) { a[i] = parseInt(h.substr(i * 2, 2), 16); }
    return a;
  }
  function render(r) {
    var t = [];
    if (r.ok === false) { t.push('NOT DONE: ' + (r.message || 'refused')); }
    else { t.push('Done: ' + (r.kind || 'ok')); }
    var res = r.result;
    if (res && typeof res === 'object') {
      Object.keys(res).forEach(function (k) {
        if (k === 'ok' || k === 'kind' || k === 'hex') { return; }
        var v = res[k];
        t.push(k + ': ' + (typeof v === 'object' ? JSON.stringify(v) : String(v)));
      });
    }
    (r.lines || []).forEach(function (l) { t.push(l); });
    (r.messages || []).forEach(function (m) {
      t.push('[' + m.name + '] from ' + m.from + ' at ' + m.sent_at_ms + ': ' + m.text);
    });
    if (r.files) { r.files.forEach(function (f) { t.push(f.name + ' (' + f.bytes + ' bytes)'); }); }
    renderCredit(r);
    var pager = document.getElementById('pager');
    pager.textContent = '';
    if (r.total !== undefined && r.total !== null) {
      pager.appendChild(document.createTextNode('Showing ' + r.shown + ' of ' + r.total + (r.kind === 'credit.list' ? ' received credit objects. ' : ' received messages. ')));
      if (r.next) {
        var more = document.createElement('button');
        more.textContent = 'Older messages';
        more.addEventListener('click', function () {
          api({ op: 'msg_list', after: r.next, limit: lastLimit }).then(function (x) { render(x); });
        });
        pager.appendChild(more);
      }
    }
    ['profile', 'mode', 'relay'].forEach(function (k) { if (r[k]) { t.push(r[k]); } });
    show(t.join('\n'), r.ok === false ? 'err' : 'ok');
  }
  function renderCredit(r) {
    if (r.kind === 'credit.list') {
      var ul = document.getElementById('credit');
      ul.textContent = '';
      (r.credit || []).forEach(function (c) {
        var li = document.createElement('li');
        li.appendChild(document.createTextNode(c.label + ' (' + c.bytes + ' bytes) from ' + c.from + ' at ' + c.sent_at_ms + ' sequence ' + c.signing_sn + ' sha256 ' + c.sha256.slice(0, 16) + '... '));
        var b = document.createElement('button');
        b.textContent = 'Inspect';
        b.addEventListener('click', function () {
          document.getElementById('insp-grant').value = c.grant_id;
          document.getElementById('insp-message').value = c.message_id;
        });
        li.appendChild(b);
        ul.appendChild(li);
      });
    }
    if (r.kind === 'credit.inspect') {
      var d = document.getElementById('delivery-out');
      var s = document.getElementById('settlement-out');
      var ins = r.inspection;
      if (r.ok === false) {
        d.textContent = 'NOT INSPECTED: ' + (r.message || 'refused');
      } else if (!ins || ins.capability === 'not_installed') {
        d.textContent = 'Credit inspector not installed. This build cannot inspect credit objects.';
      } else if (ins.output) {
        var dl = ins.output.delivery, t = [];
        t.push('Verdict: ' + dl.verdict + ' (' + dl.code + ')');
        t.push(dl.explain);
        t.push('Kind: ' + (dl.kind || 'unknown') + '; digest: ' + (dl.digest || 'none'));
        t.push('Addressed to you (checked): ' + (dl.bound_to_recipient ? 'yes, against the anchors you gave' : 'NOT CHECKED'));
        t.push('Signature checked: ' + (dl.signature_checked ? 'yes' : 'NOT CHECKED'));
        if (dl.terms) {
          Object.keys(dl.terms).forEach(function (k) { t.push('  ' + k + ': ' + dl.terms[k]); });
        }
        d.textContent = t.join('\n');
      }
      var st = ins && ins.output ? ins.output.settlement : null;
      s.textContent = 'Not established (pending).\n' + (st ? st.explain : 'Nothing on this page checks settlement.');
    }
  }
  function refreshFiles() {
    return api({ op: 'exchange_list' }).then(function (r) {
      var files = r.files || [];
      var ul = document.getElementById('files');
      ul.textContent = '';
      files.forEach(function (f) {
        var li = document.createElement('li');
        li.appendChild(document.createTextNode(f.name + ' (' + f.bytes + ' bytes) '));
        var b = document.createElement('button');
        b.textContent = 'Download';
        b.addEventListener('click', function () { download(f.name); });
        li.appendChild(b);
        ul.appendChild(li);
      });
      Array.prototype.forEach.call(document.querySelectorAll('select.file'), function (sel) {
        var keep = sel.value;
        sel.textContent = '';
        files.forEach(function (f) {
          var o = document.createElement('option');
          o.value = f.name; o.textContent = f.name;
          sel.appendChild(o);
        });
        if (keep) { sel.value = keep; }
      });
    });
  }
  function download(name) {
    api({ op: 'exchange_export', name: name }).then(function (r) {
      if (!r.ok) { return render(r); }
      var blob = new Blob([unhex(r.hex)], { type: 'application/octet-stream' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      show('Downloaded ' + name + ' (' + r.bytes + ' bytes).', 'ok');
    });
  }
  Array.prototype.forEach.call(document.querySelectorAll('form[data-op]'), function (form) {
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var body = { op: form.dataset.op };
      Array.prototype.forEach.call(form.querySelectorAll('input,select'), function (el) {
        if (!el.name) { return; }
        if (el.dataset.optional && el.value === '') { return; }
        body[el.name] = el.dataset.num ? Number(el.value) : el.value;
        if (body.op === 'msg_list' && el.name === 'limit') { lastLimit = body[el.name]; }
      });
      api(body).then(function (r) {
        render(r);
        if (body.op === 'stop') { return; }
        return refreshFiles();
      });
    });
  });
  function syncAnchors() {
    var mode = document.getElementById('insp-mode').value;
    Array.prototype.forEach.call(document.querySelectorAll('.anchors'), function (el) {
      var on = el.dataset.modes.split(' ').indexOf(mode) >= 0;
      el.style.display = on ? '' : 'none';
      Array.prototype.forEach.call(el.querySelectorAll('input'), function (i) { i.disabled = !on; });
    });
  }
  document.getElementById('insp-mode').addEventListener('change', syncAnchors);
  syncAnchors();
  document.getElementById('inspect-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var body = { op: 'credit_inspect' };
    Array.prototype.forEach.call(ev.target.querySelectorAll('input,select'), function (el) {
      if (!el.name || el.disabled) { return; }
      body[el.name] = el.dataset.num ? Number(el.value) : el.value;
    });
    api(body).then(function (r) { render(r); });
  });
  document.getElementById('import-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var f = document.getElementById('import-file').files[0];
    if (!f) { return; }
    var reader = new FileReader();
    reader.onload = function () {
      api({ op: 'exchange_import', name: document.getElementById('import-name').value, hex: hex(reader.result) })
        .then(function (r) { render(r); return refreshFiles(); });
    };
    reader.readAsArrayBuffer(f);
  });
  document.getElementById('import-file').addEventListener('change', function (ev) {
    var f = ev.target.files[0];
    var n = document.getElementById('import-name');
    if (f && !n.value) { n.value = f.name.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '').slice(0, 64); }
  });
  fetch('/api/session', { headers: { 'X-Capability': cap } })
    .then(function (r) { return r.json(); })
    .then(function (s) { csrf = s.csrf; return api({ op: 'status' }); })
    .then(function (st) {
      if (st.profile) { document.getElementById('profile').textContent = st.profile; }
      if (st.mode) { document.getElementById('mode').textContent = st.mode; }
      if (st.relay) { document.getElementById('relay').textContent = st.relay; }
      return refreshFiles();
    })
    .catch(function () { show('The session is not open. Use the single-use link printed by "mininet journeys".', 'err'); });
})();
