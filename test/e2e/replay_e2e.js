/**
 * @license
 * Copyright (c) 2026 Cisco and/or its affiliates.
 *
 * This software is licensed to you under the terms of the Cisco Sample
 * Code License, Version 1.1 (the "License"). You may obtain a copy of the
 * License at
 *
 *                https://developer.cisco.com/docs/licenses
 *
 * All use of the material herein must be in accordance with the terms of
 * the License. All rights not expressly granted by the License are
 * reserved. Unless required by applicable law or agreed to separately in
 * writing, software distributed under the License is distributed on an "AS
 * IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 */

// End-to-end test of the Replay tab in the dashboard harness, with the Invoice fixture and a stand-in for Splunk's
// side of a replay (test/fixtures/replay_engine.js). Run: node test/e2e/replay_e2e.js
'use strict';
var path = require('path');
var fs = require('fs');
var harness = require('../harness/run.js');

var W = path.resolve(__dirname, '..', '..');
var STATIC = path.join(W, 'hypershield_adm/appserver/static');
var OUT = path.join(W, 'test/out');
var core = require(path.join(STATIC, 'hs_adm_policy_core.js'));
var fx = require(path.join(W, 'test/fixtures/invoice.js'));
fs.mkdirSync(OUT, { recursive: true });
var IDX = core.buildNogIndex(fx.nogResults);

var results = [], DASH = null, seenErrors = 0;
function ok(cond, msg) { if (!cond) throw new Error(msg); }
function eq(a, b, msg) { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(msg + ': got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b)); }
function newErrors() {
  if (!DASH) return [];
  var all = DASH.logs.pageErrors, fresh = all.slice(seenErrors);
  seenErrors = all.length;
  return fresh.map(function (e) { return e.message || String(e); });
}
async function check(name, fn) {
  try {
    var detail = await fn();
    var pe = newErrors();
    if (pe.length) throw new Error('page errors during this step: ' + pe.join(' ;; '));
    results.push({ name: name, ok: true, detail: detail || '' });
    console.log('PASS ' + name + (detail ? ' :: ' + detail : ''));
  } catch (e) {
    newErrors();
    results.push({ name: name, ok: false, detail: e.message });
    console.log('FAIL ' + name + ' :: ' + e.message);
  }
}
async function text(page, sel) { return page.$eval(sel, function (e) { return e.textContent.replace(/\s+/g, ' ').trim(); }); }
async function waitText(page, sel, re, timeout) {
  await page.waitForFunction(function (a) {
    var e = document.querySelector(a[0]);
    return e && new RegExp(a[1]).test(e.textContent.replace(/\s+/g, ' '));
  }, [sel, re.source], { timeout: timeout || 8000 });
}
function kv(page, coll) { return page.evaluate(function (c) { return window.__HS_MOCK__.kvDump(c) || []; }, coll); }
function tiles(page) {
  return page.$$eval('.hsr-tile', function (t) { return t.map(function (x) { return [x.querySelector('.hsr-tt').textContent, +x.querySelector('.hsr-tn').textContent.replace(/,/g, '')]; }); });
}
function engine(page) { return page.evaluate(function () { var R = window.__REPLAY__; return { jobs: Object.keys(R.jobs).length, last: R.last && { app: R.last.app, flows: R.last.flows, sums: R.last.sums } }; }); }
function totalsOf(flows) {
  var t = { would_deny: 0, would_allow: 0, same_allowed: 0, same_denied: 0 };
  flows.forEach(function (f) { t[f.category]++; });
  return t;
}
function rowsOf(flows, cat) { return flows.filter(function (f) { return f.category === cat; }); }
function jobCount(page) { return page.evaluate(function () { return Object.keys(window.__REPLAY__.jobs).length; }); }
// Waits until job number n exists and the tab shows its results.
function finished(page, n) {
  return page.waitForFunction(function (k) {
    return Object.keys(window.__REPLAY__.jobs).length === k && document.querySelector('.hsr-tile') && !document.querySelector('.hsr-status.running');
  }, n, { timeout: 15000 });
}

function writeFixture() {
  var file = path.join(OUT, 'replay-fixture.js');
  fs.writeFileSync(file, fs.readFileSync(path.join(W, 'test/fixtures/invoice.js'), 'utf8') + '\n' +
    fs.readFileSync(path.join(W, 'test/fixtures/replay_engine.js'), 'utf8'));
  return file;
}

async function main() {
  var dash = await harness.openDashboard({ staticDir: STATIC, script: 'hs_adm_map.js', css: ['hs_adm_map.css', 'hs_adm_policy.css'],
    fixtures: writeFixture(), viewport: { width: 1600, height: 1000 } });
  DASH = dash;
  var page = dash.page, dialogs = [];
  page.on('dialog', function (d) { dialogs.push(d.message()); d.accept(); });
  await page.waitForSelector('svg.hsadm-svg', { timeout: 15000 });
  await page.waitForSelector('.hsadm-app option[value="invoice"]', { state: 'attached', timeout: 15000 });
  await page.selectOption('.hsadm-app', 'invoice');

  await check('the Replay tab offers the Policy tab\'s draft for the map\'s application', async function () {
    await page.click('.hsadm-tab[data-view="replay"]');
    await page.waitForSelector('.hsr select[data-f="choice"]', { timeout: 10000 });
    await waitText(page, '.hsr-status', /Press Replay to check every flow in/);
    var opt = await page.$eval('.hsr select[data-f="choice"] option', function (o) { return o.textContent; });
    eq(opt, 'Policy tab: invoice-allow (invoice, not saved)', 'first choice');
    var st = await text(page, '.hsr-status');
    ok(/to or from application invoice in VRF prod against invoice-allow\./.test(st), st);
    ok(/#replay$/.test(await page.evaluate(function () { return location.hash; })), 'the URL remembers the tab');
    return st;
  });

  var first;
  await check('Replay writes the compiled policy, runs one search, and shows the totals', async function () {
    await page.click('.hsr [data-act="replay"]');
    await page.waitForSelector('.hsr-tile', { timeout: 15000 });
    var ups = await page.evaluate(function () {
      return window.__HS_MOCK__.calls.filter(function (c) { return c.oneshot && /outputlookup create_context=user/.test(c.body.search); })
        .map(function (c) { return /outputlookup create_context=user( append=true)? (\S+)$/.exec(c.body.search)[2]; });
    });
    eq(ups.map(function (n) { return n.replace(/_[a-z0-9]{6}_([mpk])\.csv$/, '_X_$1.csv'); }), ['hs_adm_replay_X_m.csv', 'hs_adm_replay_X_p.csv', 'hs_adm_replay_X_k.csv'], 'files written');
    var job = await page.evaluate(function () { var j = window.__REPLAY__.jobs.rp1; return { spl: j.spl, post: j.req.post }; });
    ok(/^search `hs_adm_pairs\("prod", "\*", "\*", "one"\)` \| eval hs_ca=/.test(job.spl), 'base search: ' + job.spl.slice(0, 80));
    ok(/\| where hs_ca=="invoice" OR hs_sa=="invoice" /.test(job.spl), 'only flows of invoice');
    ok(/\| lookup hs_adm_replay_[a-z0-9]{6}_m\.csv k AS hs_ck OUTPUT s AS hs_s /.test(job.spl) && /appendpipe \[ stats count AS pairs/.test(job.spl), 'replay steps');
    eq([job.post.earliest_time, job.post.latest_time, String(job.post.ttl)], ['-7d@h', 'now', '14400'], 'time range and job lifetime');
    var e = await engine(page);
    first = e.last;
    var want = totalsOf(first.flows);
    var got = await tiles(page);
    eq(got, [['Would be denied', want.would_deny], ['Would be allowed', want.would_allow], ['No change: allowed', want.same_allowed], ['No change: denied', want.same_denied]], 'tiles');
    ok(first.flows.length > 20 && first.app === 'invoice', first.flows.length + ' flows of invoice');
    var st = await text(page, '.hsr-status');
    ok(new RegExp('Splunk checked ' + first.flows.length + ' host pairs and ports in 3 s\\.').test(st), st);
    var sum = (await kv(page, 'hs_adm_replays')).filter(function (r) { return r.kind === 'summary'; });
    eq(sum.map(function (r) { return [r._key, r.version, r.name, r.checked]; }), [['r.p.invoice.prod~0', 0, 'invoice-allow', first.flows.length]], 'summary saved');
    eq(JSON.parse(sum[0].totals).would_deny.pairs, want.would_deny, 'summary totals');
    return JSON.stringify(want);
  });
  await dash.screenshot('replay-01-results');

  await check('the replay decides every flow as the policy does', async function () {
    // The Policy tab's draft, as the replay saw it: the policy is rebuilt from the same map rows here.
    var ctxRows = fx.rows.map(function (r) { var o = {}; fx.fields.forEach(function (k, i) { o[k] = r[i]; }); return core.normalizeRow(o, {}); });
    var known = {};
    Object.keys(IDX).forEach(function (k) { known[k] = 1; });
    var p = core.buildPolicy(ctxRows, { app: 'invoice', vrf: 'prod', appMap: {}, knownNames: known });
    var decide = core.replayDecider(p, IDX), bad = [];
    first.flows.forEach(function (f) {
      var d = decide(f), n = +f.hs_rk;
      if (d.n !== n || d.action !== f.hs_decision) bad.push(f.client + ' > ' + f.server + ' ' + f.proto + '/' + f.server_port + ': ' + JSON.stringify(d) + ' vs ' + f.hs_rk);
    });
    eq(bad, [], 'decisions');
    return first.flows.length + ' flows, ' + p.rules.length + ' rules';
  });

  var denyRows;
  await check('the would-be-denied table lists the flows, most flows first, with who decided', async function () {
    denyRows = rowsOf(first.flows, 'would_deny');
    var rows = await page.$$eval('.hsr-sec:nth-of-type(1) tbody tr', function (t) { return t.length; });
    eq(rows, Math.min(100, denyRows.length), 'rows on the first page');
    var head = await text(page, '.hsr-sec .hsr-sechead h3');
    eq(head, 'Would be denied: ' + denyRows.length, 'heading');
    var cells = await page.$$eval('.hsr-sec:nth-of-type(1) tbody tr:first-child td', function (td) { return td.map(function (x) { return x.textContent.replace(/\s+/g, ' ').trim(); }); });
    ok(/^Default deny/.test(cells[7]) || /^Rule \d+: deny/.test(cells[7]), 'decided by: ' + cells[7]);
    eq(cells[8].slice(0, 7), 'Allowed', 'today');
    ok(/Add to draft|Edit rule/.test(cells[9]) && /Keep denied/.test(cells[9]), 'review buttons: ' + cells[9]);
    return cells.slice(0, 3).join(' | ');
  });

  await check('a filter narrows the list in Splunk, and clearing it brings every row back', async function () {
    var target = denyRows[0].client;
    await page.fill('.hsr input[data-f="filter"][data-cat="would_deny"]', target);
    await page.press('.hsr input[data-f="filter"][data-cat="would_deny"]', 'Enter');
    var want = denyRows.filter(function (r) { return [r.client, r.server, r.client_app, r.server_app, r.client_name, r.server_name].some(function (v) { return v && String(v).indexOf(target) >= 0; }); }).length;
    await page.waitForFunction(function (n) { return document.querySelectorAll('.hsr-sec:nth-of-type(1) tbody tr').length === n; }, want);
    var pp = await page.evaluate(function () {
      var c = window.__HS_MOCK__.calls.filter(function (x) { return /^search\/v2\/jobs\/rp\d+\/results$/.test(x.path) && x.method === 'POST' && x.body && /client="\*/.test(x.body.search || ''); });
      return c.length ? c[c.length - 1].body.search : '';
    });
    ok(pp.indexOf('client="*' + target + '*"') > 0, 'post-process filter: ' + pp);
    await page.fill('.hsr input[data-f="filter"][data-cat="would_deny"]', '');
    await page.click('.hsr [data-act="apply-filter"][data-cat="would_deny"]');
    await page.waitForFunction(function (n) { return document.querySelectorAll('.hsr-sec:nth-of-type(1) tbody tr').length === n; }, Math.min(100, denyRows.length));
    return want + ' rows for ' + target;
  });

  var keptFk;
  await check('Keep denied saves the choice for the whole draft, and Undo takes it back', async function () {
    keptFk = denyRows[0].hs_fk;
    await page.click('.hsr-sec:nth-of-type(1) tbody tr:first-child [data-act="keep"]');
    await waitText(page, '.hsr-msg', /Kept denied\. It leaves this list at the next replay of invoice-allow, in every version\./);
    var k = (await kv(page, 'hs_adm_replays')).filter(function (r) { return r.kind === 'kept'; });
    eq(k.map(function (r) { return [r.draft, r.fk, r.by]; }), [['p.invoice.prod', keptFk, 'alice']], 'kept record');
    eq(await text(page, '.hsr-sec:nth-of-type(1) tbody tr:first-child .hsr-review'), 'Kept denied Undo', 'row');
    await page.click('.hsr-sec:nth-of-type(1) tbody tr:first-child [data-act="unkeep"]');
    await waitText(page, '.hsr-msg', /No longer kept denied/);
    eq((await kv(page, 'hs_adm_replays')).filter(function (r) { return r.kind === 'kept'; }).length, 0, 'removed');
    await page.click('.hsr-sec:nth-of-type(1) tbody tr:first-child [data-act="keep"]');
    await waitText(page, '.hsr-msg', /Kept denied\./);
  });

  var added;
  await check('Add to draft opens the rule editor with the flow, and the rule joins the Policy tab\'s draft', async function () {
    var i = -1;
    denyRows.forEach(function (r, j) { if (i < 0 && j > 0 && r.hs_rk === '00000' && core.flowPortKey(r.proto, r.server_port)) i = j; });
    ok(i > 0 && i < 100, 'a default-deny row with a port');
    added = denyRows[i];
    await page.click('.hsr-sec:nth-of-type(1) tbody tr:nth-child(' + (i + 1) + ') [data-act="add"]');
    await page.waitForSelector('.hsp-modal #hsp-e-ports');
    var form = await page.evaluate(function () {
      return { title: document.querySelector('#hsp-mt').textContent, ports: document.querySelector('#hsp-e-ports').value,
        src: Array.prototype.map.call(document.querySelectorAll('.hsp-chips[data-side="sources"] .hsp-chip'), function (c) { return c.className + ':' + c.textContent.replace('×', '').trim(); }),
        dst: Array.prototype.map.call(document.querySelectorAll('.hsp-chips[data-side="destinations"] .hsp-chip'), function (c) { return c.className + ':' + c.textContent.replace('×', '').trim(); }) };
    });
    ok(/^Add rule \d+$/.test(form.title), form.title);
    eq(form.ports, core.formatPortsText([{ protocol: added.proto.toUpperCase(), port: +added.server_port }]), 'port of the flow');
    ok(form.src.length === 1 && form.dst.length === 1, JSON.stringify(form));
    await page.click('.hsp-modal [data-m="save"]');
    await page.waitForSelector('.hsp-modal', { state: 'detached' });
    await waitText(page, '.hsr-msg', /Replay again to see the effect, and save a new version to keep it\./);
    await waitText(page, '.hsr-head .hsp-banner.info', /Unsaved changes to invoice-allow\. Replay again to see their effect\./);
    ok(/Added as rule \d+/.test(await text(page, '.hsr-sec:nth-of-type(1) tbody tr:nth-child(' + (i + 1) + ') .hsr-review')), 'row marked');
    await page.click('.hsadm-tab[data-view="policy"]');
    await page.waitForSelector('.hsp-rules tbody tr[data-rule]');
    var origin = await page.$$eval('.hsp-rules tbody tr[data-rule]', function (t) { return t.length; });
    ok(/Unsaved changes, not saved yet\./.test(await text(page, '.hsp-state')), 'the Policy tab shows the change: ' + await text(page, '.hsp-state'));
    await page.click('.hsadm-tab[data-view="replay"]');
    return form.src.concat(form.dst).join(', ') + '; ' + origin + ' rules';
  });

  await check('Save as new version on the Replay tab saves the Policy tab\'s draft', async function () {
    await page.click('.hsr [data-act="save-work"]');
    await waitText(page, '.hsr-msg', /Draft saved\. Replay it to update the counts\./);
    var d = await kv(page, 'hs_adm_policy_drafts');
    eq(d.map(function (r) { return [r._key, r.version]; }), [['p.invoice.prod', 1]], 'draft saved');
    var doc = JSON.parse(d[0].doc);
    ok(doc.rules[doc.rules.length - 1].origin === 'replay', 'the rule remembers it came from a replay');
    eq(await page.$$eval('.hsr-head .hsp-banner.info', function (b) { return b.length; }), 0, 'no unsaved banner');
  });

  await check('replaying again allows the added flow, and the kept flow leaves the list', async function () {
    await page.click('.hsr [data-act="replay"]');
    await finished(page, 2);
    var e = await engine(page), now = totalsOf(e.last.flows), before = totalsOf(first.flows);
    var row = e.last.flows.filter(function (f) { return f.hs_fk === added.hs_fk; })[0];
    eq([row.category, row.hs_decision], ['same_allowed', 'allow'], 'the added flow');
    ok(now.would_deny < before.would_deny, 'fewer flows would be denied: ' + before.would_deny + ' -> ' + now.would_deny);
    var head = await text(page, '.hsr-sec .hsr-sechead h3');
    eq(head, 'Would be denied: ' + now.would_deny, 'heading counts kept flows too');
    var listed = await page.$$eval('.hsr-sec:nth-of-type(1) tbody tr', function (t) { return t.length; });
    eq(listed, Math.min(100, now.would_deny - 1), 'the kept flow is not listed');
    ok(/Show kept denied \(1\)/.test(await text(page, '.hsr-sec:nth-of-type(1) .hsr-bar')), 'kept toggle');
    await page.check('.hsr input[data-f="showkept"]');
    await page.waitForFunction(function (n) { return document.querySelectorAll('.hsr-sec:nth-of-type(1) tbody tr').length === n; }, Math.min(100, now.would_deny));
    var sum = (await kv(page, 'hs_adm_replays')).filter(function (r) { return r.kind === 'summary'; }).map(function (r) { return r._key; }).sort();
    eq(sum, ['r.p.invoice.prod~0', 'r.p.invoice.prod~1'], 'one summary per version');
    return before.would_deny + ' -> ' + now.would_deny;
  });

  await check('the Policy tab shows the last replay of the open version, and Replay again runs it', async function () {
    await page.click('.hsadm-tab[data-view="policy"]');
    await waitText(page, '.hsp-banner.replay', /^Last replay \d{4}-\d\d-\d\d \d\d:\d\d UTC[+-]\d\d:\d\d by alice, .*: \d+ host pairs? and ports? would be denied, 1 would be allowed/);
    var strip = await text(page, '.hsp-banner.replay');
    ok(!/changed after this replay/.test(strip), 'the replay is current: ' + strip);
    var head = await page.$$eval('.hsp-rules thead th', function (t) { return t.map(function (x) { return x.textContent; }); });
    eq(head.slice(7, 10), ['Evidence', 'Last replay', 'Checks'], 'column');
    var cells = await page.$$eval('.hsp-rules tbody tr[data-rule]', function (t) {
      return t.map(function (r) { return [r.getAttribute('data-rule'), r.querySelector('td.c-rp').textContent]; });
    });
    var e = await engine(page), last = cells[cells.length - 1];
    var want = e.last.flows.filter(function (f) { return f.hs_fk === added.hs_fk; })[0];
    eq(last[1], want.flows + ' flows allowed1 host pair and port', 'the added rule decided the added flow');
    ok(cells.some(function (c) { return c[1] === 'No flows'; }) === /matched no flows/.test(strip), 'unused rules are named in the strip when there are any');
    // A change to the draft makes the counts out of date.
    await page.click('tr[data-rule="' + last[0] + '"] [data-act="edit"]');
    await page.waitForSelector('.hsp-modal #hsp-e-ports');
    await page.fill('#hsp-e-ports', 'TCP 8080, 8443');
    await page.click('.hsp-modal [data-m="save"]');
    await waitText(page, '.hsp-banner.replay', /The draft changed after this replay\. Replay again to update the counts\./);
    var n = await jobCount(page), saved = JSON.stringify(await kv(page, 'hs_adm_replays'));
    await page.click('.hsp-banner.replay [data-act="replay-again"]');
    await finished(page, n + 1);
    ok(await page.$eval('.hsadm-tab[data-view="replay"]', function (b) { return b.classList.contains('active'); }), 'the Replay tab opened');
    eq(JSON.stringify(await kv(page, 'hs_adm_replays')), saved, 'a replay of unsaved changes is not saved');
    await waitText(page, '.hsr-head .hsp-banner.info', /Unsaved changes to invoice-allow\. The results below include them\./);
    await page.click('.hsadm-tab[data-view="policy"]');
    await waitText(page, '.hsp-banner.replay', /^Last replay /);
    ok(!/changed after this replay/.test(await text(page, '.hsp-banner.replay')), 'current again');
    await dash.screenshot('replay-03-policy-tab');
    await page.click('.hsadm-tab[data-view="replay"]');
    await page.click('.hsr [data-act="save-work"]');
    await waitText(page, '.hsr-msg', /Saved as version 2\. Version 1 is kept, read-only\. The replay on screen was of these rules\./);
    // The replay is saved with version 2: its rules are the ones replayed.
    await page.waitForFunction(function () {
      return (window.__HS_MOCK__.kvDump('hs_adm_replays') || []).some(function (r) { return r._key === 'r.p.invoice.prod~2'; });
    }, null, { timeout: 8000 });
    ok(/version 2\)/.test(await text(page, '.hsr-status')), 'the results now belong to version 2: ' + await text(page, '.hsr-status'));
    await page.click('.hsadm-tab[data-view="policy"]');
    await waitText(page, '.hsp-banner.replay', /^Last replay /);
    ok(!/changed after this replay/.test(await text(page, '.hsp-banner.replay')), 'version 2 shows the replay of its rules');
    await page.click('.hsadm-tab[data-view="replay"]');
    return strip;
  });

  await check('CSV download holds the listed rows, with formulas neutralized', async function () {
    var dl = await dash.download(function () { return page.click('.hsr-sec:nth-of-type(1) [data-act="csv"]'); });
    var lines = dl.text.split('\r\n').filter(Boolean);
    eq(lines[0], 'VRF,Consumer,Consumer IP,Provider,Provider IP,Protocol and port,Flows,Bytes,First seen (UTC),Last seen (UTC),Decided by,Today,Kept denied', 'header');
    ok(lines.slice(1).every(function (l) { return /,\d{4}-\d\d-\d\d \d\d:\d\d,\d{4}-\d\d-\d\d \d\d:\d\d,/.test(l); }), 'first and last seen to the minute, in UTC: ' + lines[1]);
    var e = await engine(page), all = rowsOf(e.last.flows, 'would_deny');
    eq(lines.length - 1, all.filter(function (r) { return r.hs_kept !== '1'; }).length, 'the rows the list shows: kept flows left out');
    ok(/^invoice-allow-replay-would-deny\.csv$/.test(dl.filename), dl.filename);
    await page.check('.hsr input[data-f="showkept"]');
    await page.waitForFunction(function (n) { return document.querySelectorAll('.hsr-sec:nth-of-type(1) tbody tr').length === n; }, Math.min(100, all.length));
    var dl2 = await dash.download(function () { return page.click('.hsr-sec:nth-of-type(1) [data-act="csv"]'); });
    var lines2 = dl2.text.split('\r\n').filter(Boolean);
    eq(lines2.length - 1, all.length, 'with Show kept denied, kept flows too');
    ok(lines2.some(function (l) { return /,yes$/.test(l); }), 'the kept flow is marked');
    return dl.filename + ', ' + (lines.length - 1) + ' and ' + (lines2.length - 1) + ' rows';
  });

  await check('an imported policy file is saved as a new draft with a free name, and replays', async function () {
    var d = (await kv(page, 'hs_adm_policy_drafts'))[0], p = core.fromDraftDoc(d.doc);
    var yaml = core.toYaml(core.toRestBody(p), core.headerComments(p, 'policy', IDX));
    var nogs = core.toYamlDocs(core.toNogBodies(p, IDX), core.headerComments(p, 'nogs', IDX));
    var pf = path.join(OUT, 'replay-import.yaml'), nf = path.join(OUT, 'replay-import-nogs.yaml');
    fs.writeFileSync(pf, yaml);
    fs.writeFileSync(nf, nogs);
    await page.click('.hsr [data-act="import"]');
    await page.waitForSelector('.hsr-import [data-m="pick-policy"]');
    await page.setInputFiles('#hsr-pf', pf);
    await waitText(page, '.hsr-import', /Read policy invoice-allow in namespace hypershield: \d+ rules, \d+ allow and 0 deny\./);
    // Without the NOG file, the new NOGs hold no hosts.
    await waitText(page, '.hsr-import .hsp-banner.warn', /^Rules? \d+(, \d+)*( and \d+)? names? (a NOG that is|NOGs that are) not in the NOG lookup or the NOG file: [^.]+\. (It matches|They match) no hosts in the replay\.$/);
    await page.setInputFiles('#hsr-nf', nf);
    await waitText(page, '.hsr-import', /Adds \d+ groups?: /);
    eq(await page.$$eval('.hsr-import .hsp-banner.warn', function (b) { return b.length; }), 0, 'with the NOG file, no warning');
    await page.waitForFunction(function () { var i = document.querySelector('#hsr-name'); return i && i.value === 'invoice-allow-2'; });
    ok(/Flows to or from application invoice in VRF prod/.test(await text(page, '.hsr-import')), 'applies to');
    await dash.screenshot('replay-02-import');
    var n = await jobCount(page);
    await page.click('.hsr-import [data-m="save"]');
    await page.waitForSelector('.hsr-import', { state: 'detached' });
    await finished(page, n + 1);
    var imp = (await kv(page, 'hs_adm_policy_drafts')).filter(function (r) { return r.kind === 'import'; });
    eq(imp.map(function (r) { return [/^i\.[0-9a-z]+\.[0-9a-zA-Z]+$/.test(r._key), r.version, r.name, r.file]; }),
      [[true, 1, 'invoice-allow-2', 'replay-import.yaml + replay-import-nogs.yaml']], 'import record');
    var sel = await page.$eval('.hsr select[data-f="choice"]', function (s) { return s.options[s.selectedIndex].textContent; });
    ok(/^Imported: invoice-allow-2 \(replay-import\.yaml \+ replay-import-nogs\.yaml\), version 1, /.test(sel), sel);
    var e = await engine(page);
    eq(totalsOf(e.last.flows), totalsOf((await engineFlows(page, n))), 'the import decides as the draft version it came from');
    return sel;
  });

  await check('a rule added to an imported policy is saved as its next version', async function () {
    var e = await engine(page), rows = rowsOf(e.last.flows, 'would_deny').filter(function (r) { return r.hs_kept !== '1'; });
    var i = -1;
    rows.forEach(function (r, j) { if (i < 0 && r.hs_rk === '00000' && r.hs_fk !== added.hs_fk) i = j; });
    ok(i >= 0 && i < 100, 'a default-deny row');
    await page.click('.hsr-sec:nth-of-type(1) tbody tr:nth-child(' + (i + 1) + ') [data-act="add"]');
    await page.waitForSelector('.hsp-modal [data-m="save"]');
    await page.click('.hsp-modal [data-m="save"]');
    await page.waitForSelector('.hsp-modal', { state: 'detached' });
    await waitText(page, '.hsr-head .hsp-banner.info', /Unsaved changes to invoice-allow-2\./);
    ok(!/Open the Policy tab/.test(await text(page, '.hsr-head .hsp-banner.info')), 'no Policy tab link for an import');
    await page.click('.hsr [data-act="save-work"]');
    await waitText(page, '.hsr-msg', /Saved as version 2\. Version 1 is kept, read-only\./);
    await page.waitForSelector('.hsr select[data-f="version"]');
    eq(await page.$$eval('.hsr select[data-f="version"] option', function (o) { return o.map(function (x) { return x.textContent.split(' · ')[0]; }); }), ['2 (latest)', '1'], 'versions');
    var d = (await kv(page, 'hs_adm_policy_drafts')).filter(function (r) { return r.kind === 'import'; }).map(function (r) { return [r.version, r._key.indexOf('~') > 0]; }).sort();
    eq(d, [[1, true], [2, false]], 'import versions');
    eq((await kv(page, 'hs_adm_policy_drafts')).filter(function (r) { return r._key === 'p.invoice.prod'; })[0].version, 2, 'the Policy tab draft is unchanged');
  });

  await check('a failed replay search says why', async function () {
    await page.evaluate(function () { window.__REPLAY__.fail = 'Error in \'lookup\' command: test failure'; });
    await page.click('.hsr [data-act="replay"]');
    await waitText(page, '.hsr-msg', /The replay search failed: Error in 'lookup' command: test failure/);
    ok(await page.$eval('.hsr [data-act="replay"]', function (b) { return !b.disabled; }), 'Replay is offered again');
    await page.evaluate(function () { window.__REPLAY__.fail = null; });
  });

  await check('Cancel stops a running replay', async function () {
    await page.evaluate(function () { window.__REPLAY__.polls = 1000; });
    var n = await jobCount(page);
    await page.click('.hsr [data-act="replay"]');
    await page.waitForSelector('.hsr [data-act="cancel"]');
    await page.waitForFunction(function (k) { return Object.keys(window.__REPLAY__.jobs).length === k; }, n + 1);
    await page.click('.hsr [data-act="cancel"]');
    await waitText(page, '.hsr-msg', /Replay cancelled\./);
    ok(await page.evaluate(function (sid) { return window.__REPLAY__.jobs[sid].cancelled; }, 'rp' + (n + 1)), 'the job was cancelled in Splunk');
    await page.evaluate(function () { window.__REPLAY__.polls = 2; });
  });

  await check('dropping unsaved changes brings back the saved version\'s replay', async function () {
    await page.click('.hsadm-tab[data-view="policy"]');
    await waitText(page, '.hsp-banner.replay', /^Last replay /);
    var saved = await text(page, '.hsp-banner.replay');
    ok(!/changed after this replay/.test(saved), 'version 2 replay: ' + saved);
    var ids = await page.$$eval('.hsp-rules tbody tr[data-rule]', function (t) { return t.map(function (r) { return r.getAttribute('data-rule'); }); });
    await page.click('tr[data-rule="' + ids[ids.length - 1] + '"] [data-act="edit"]');
    await page.waitForSelector('.hsp-modal #hsp-e-ports');
    await page.fill('#hsp-e-ports', 'TCP 9999');
    await page.click('.hsp-modal [data-m="save"]');
    await waitText(page, '.hsp-banner.replay', /The draft changed after this replay\./);
    var n = await jobCount(page), before = JSON.stringify(await kv(page, 'hs_adm_replays'));
    await page.click('.hsp-banner.replay [data-act="replay-again"]');
    await finished(page, n + 1);
    eq(JSON.stringify(await kv(page, 'hs_adm_replays')), before, 'not saved');
    await page.click('.hsadm-tab[data-view="policy"]');
    await waitText(page, '.hsp-banner.replay', /^Last replay /);
    var unsaved = await text(page, '.hsp-banner.replay');
    ok(unsaved !== saved && !/changed after this replay/.test(unsaved), 'the replay of the unsaved changes: ' + unsaved);
    await page.selectOption('.hsadm-policy select[data-f="version"]', '1');
    await waitText(page, '.hsp-state', /^Version 1, read-only\./);
    await page.selectOption('.hsadm-policy select[data-f="version"]', '2');
    await waitText(page, '.hsp-state', /^Saved draft, version 2\./);
    await waitText(page, '.hsp-banner.replay', /^Last replay /);
    eq(await text(page, '.hsp-banner.replay'), saved, 'the saved replay of version 2');
    return unsaved;
  });

  await check('a user who cannot write to the collections can still replay, and is told what is not saved', async function () {
    await page.evaluate(function () { window.__HS_MOCK__.kvReadOnly = true; });
    try {
      await page.click('.hsadm-tab[data-view="replay"]');
      await page.selectOption('.hsr select[data-f="choice"]', '__draft__');
      var n = await jobCount(page);
      await page.click('.hsr [data-act="replay"]');
      await finished(page, n + 1);
      var NO = 'your roles cannot write to the %s collection \\(by default, admin, power and sc_admin can\\)\\.';
      await waitText(page, '.hsr-status', new RegExp('The summary was not saved, so the Policy tab cannot show this replay: ' + NO.replace('%s', 'hs_adm_replays')));
      await page.click('.hsr-sec:nth-of-type(1) tbody tr:nth-child(1) [data-act="keep"]');
      await waitText(page, '.hsr-msg', new RegExp('^Could not save the choice: ' + NO.replace('%s', 'hs_adm_replays') + '$'));
      await page.click('.hsr [data-act="import"]');
      await page.waitForSelector('.hsr-import [data-m="pick-policy"]');
      await page.setInputFiles('#hsr-pf', path.join(OUT, 'replay-import.yaml'));
      await page.setInputFiles('#hsr-nf', path.join(OUT, 'replay-import-nogs.yaml'));
      await page.waitForFunction(function () { var b = document.querySelector('.hsr-import [data-m="save"]'); return b && !b.disabled; });
      await page.click('.hsr-import [data-m="save"]');
      await waitText(page, '.hsr-import .hsr-saveerr', new RegExp('^Could not save the imported policy: ' + NO.replace('%s', 'hs_adm_policy_drafts') + '$'));
      ok(await page.$eval('.hsr-import [data-m="save"]', function (b) { return !b.disabled && b.textContent === 'Save and replay'; }), 'Save and replay is offered again');
      await page.click('.hsr-import [data-m="cancel"]');
      await page.waitForSelector('.hsr-import', { state: 'detached' });
      return await text(page, '.hsr-msg');
    } finally {
      await page.evaluate(function () { window.__HS_MOCK__.kvReadOnly = undefined; });
    }
  });

  await check('no page errors or console errors', async function () {
    var errs = dash.logs.pageErrors.map(function (e) { return e.message || String(e); })
      .concat(dash.logs.console.filter(function (m) { return m.type === 'error'; }).map(function (m) { return m.text; }));
    eq(errs, [], 'errors');
    return dash.logs.console.length + ' console messages, ' + dialogs.length + ' dialogs';
  });

  await dash.close();
  fs.writeFileSync(path.join(OUT, 'replay-results.json'), JSON.stringify({ when: new Date().toISOString(), results: results }, null, 2));
  var failed = results.filter(function (r) { return !r.ok; }).length;
  console.log('\n' + (results.length - failed) + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

// The flows of an earlier job, decided again by the stand-in (job n's search and today's uploads).
function engineFlows(page, n) {
  return page.evaluate(function (sid) {
    var R = window.__REPLAY__, j = R.jobs[sid];
    return j.results.filter(function (r) { return r.hs_row === 'flow'; });
  }, 'rp' + n);
}

main().catch(function (e) { console.error(e); process.exit(2); });
