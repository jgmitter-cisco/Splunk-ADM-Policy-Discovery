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

// The Source prefixes, Destination prefixes, Direction and Row limit inputs on ADM Map, in the dashboard harness with
// the Invoice App fixture: the search text they produce, what the map draws, how a wrong entry or a crafted VRF is
// stopped before any search, the Submit button, the searching banner, the Application list after a change, and how
// the Policy tab, the YAML, the PDF report and the print header carry the prefixes.
// The rows for each scoped search come from the fixture filtered with core.scopeMatch, which matches the macro's
// results on Splunk 10.6.2.5 (test/unit/core.test.js).
// Run: node test/e2e/scope_e2e.js   Writes test/out/scope-results.json and test/out/scope-*.png.
'use strict';
var path = require('path');
var fs = require('fs');
var cp = require('child_process');
var harness = require('../harness/run.js');

var W = path.resolve(__dirname, '..', '..');
var STATIC = path.join(W, 'hypershield_adm/appserver/static');
var FIX = path.join(W, 'test/fixtures/invoice.js');
var OUT = path.join(W, 'test/out');
fs.mkdirSync(OUT, { recursive: true });
var core = require(path.join(STATIC, 'hs_adm_policy_core.js'));
var fx = require(FIX);
var results = [];

function ok(cond, msg) { if (!cond) throw new Error(msg); }
function eq(a, b, msg) { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(msg + ': got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b)); }
function escRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// The scopes the test types in, with the search text each must produce and the fixture rows Splunk would return.
var SCOPES = [
  { from: '10.20.0.0/16', to: '', dir: 'one' },
  { from: '10.20.0.0/16', to: '', dir: 'both' },
  { from: '10.20.0.0/16 !10.20.4.0/24', to: '', dir: 'both' },
  { from: '10.20.2.21/16', to: '', dir: 'both' }
];
var I = { client: fx.fields.indexOf('client'), server: fx.fields.indexOf('server'), capp: fx.fields.indexOf('client_app'),
  sapp: fx.fields.indexOf('server_app'), deny: fx.fields.indexOf('deny') };
var KNOWN = core.buildNogIndex(fx.nogResults);
// The box labels Group view draws for these rows with All applications: NOGs and lone hosts by name, hosts outside
// NOGs as the Policy tab proposes them (a proposed name, or the subnet), cut to fit a box as the map cuts them.
function boxLabels(rows, s, vrf) {
  var objs = rows.map(function (r) { var o = {}; fx.fields.forEach(function (k, i) { o[k] = r[i]; }); return core.normalizeRow(o, {}); });
  var sc = s && s.active ? s : null;
  var d = core.deriveRules(objs, { app: '', scope: sc, base: core.scopeBase(vrf || 'prod', sc), vrf: vrf || 'prod', appMap: {}, knownNames: KNOWN });
  var byHost = {}, out = {};
  d.groups.forEach(function (g) { if (g.kind !== 'one') g.hosts.forEach(function (h) { byHost[g.vrf + '|' + h.ip] = g; }); });
  objs.forEach(function (r) {
    if (r.deny) return;
    [[r.client, r.client_app, r.client_kind], [r.server, r.server_app, r.server_kind]].forEach(function (x) {
      var g = x[2] !== 'nog' && byHost[r.vrf_name + '|' + x[0]];
      var label = g ? (g.kind === 'net' ? g.cidr : g.name) : x[1];
      out[label.length <= 28 ? label : g && g.kind !== 'net' ? '\u2026' + label.slice(-27) : label.slice(0, 27) + '\u2026'] = 1;
    });
  });
  return Object.keys(out).sort();
}
SCOPES.forEach(function (sc) {
  var s = core.scopeOf(sc.from, sc.to, sc.dir);
  sc.call = core.pairsCall('prod', s);
  sc.rows = fx.rows.filter(function (r) { return core.scopeMatch(s, r[I.client], r[I.server]); });
  sc.groups = boxLabels(sc.rows, s);
  sc.text = s.text;
});
var WHOLE = core.pairsCall('prod', null);

// The fixture: the Invoice data, plus one search entry per scope ahead of the catch-all entry, and the idle search.
// With a Row limit of 25,000 the Both directions search takes 1.5 s, so the banner can be read while it runs.
function writeFixture(name, tokens) {
  var entries = [{ match: escRe(SCOPES[1].call) + '.*\\| head 25000$', fields: fx.fields, rows: SCOPES[1].rows, delayMs: 1500 }].concat(SCOPES.map(function (sc) {
    return { match: escRe(sc.call), fields: fx.fields, rows: sc.rows };
  })).concat([{ match: '^\\| makeresults count=0$', fields: fx.fields, rows: [] }]);
  var file = path.join(OUT, name);
  fs.writeFileSync(file, fs.readFileSync(FIX, 'utf8') + '\n;(function (f) {\n' +
    'f.searches = ' + JSON.stringify(entries) + '.concat(f.searches);\n' +
    (tokens ? 'Object.keys(' + JSON.stringify(tokens) + ').forEach(function (k) { f.tokens[k] = ' + JSON.stringify(tokens) + '[k]; });\n' : '') +
    '}(window.__HS_FIXTURES__));\n');
  return file;
}

var DASH = null, seenErrors = 0;
async function check(name, fn) {
  try {
    var detail = await fn();
    var pe = DASH ? DASH.logs.pageErrors.slice(seenErrors) : [];
    if (DASH) seenErrors = DASH.logs.pageErrors.length;
    if (pe.length) throw new Error('page errors: ' + pe.map(function (e) { return e.message; }).join(' ;; '));
    results.push({ name: name, ok: true, detail: detail || '' });
    console.log('PASS ' + name + (detail ? ' :: ' + detail : ''));
  } catch (e) {
    if (DASH) seenErrors = DASH.logs.pageErrors.length;
    results.push({ name: name, ok: false, detail: e.message });
    console.log('FAIL ' + name + ' :: ' + e.message);
  }
}

// setToken: an input changed and was submitted. setInput: an input changed, Submit not pressed yet.
async function setToken(page, k, v) { await page.evaluate(function (a) { window.__HS_MOCK__.setToken(a[0], a[1]); }, [k, v]); }
async function setInput(page, k, v) { await page.evaluate(function (a) { window.__HS_MOCK__.setInput(a[0], a[1]); }, [k, v]); }
async function appValue(page) { return page.$eval('.hsadm-app', function (x) { return x.value; }); }
async function appOptions(page) {
  return page.$$eval('.hsadm-app option', function (o) { return o.map(function (x) { return x.value; }).filter(function (v) { return v !== '__all__'; }); });
}
// A click that does not wait for animation frames, which can stall in headless Chromium after a very large draw.
async function press(page, sel) { await page.evaluate(function (s) { document.querySelector(s).click(); }, sel); }
async function shown(page, sel) { return page.$eval(sel, function (e) { return getComputedStyle(e).display !== 'none'; }); }
async function mapSearches(page) {
  return page.evaluate(function () {
    return window.__HS_MOCK__.searches.filter(function (s) { return s.id === 'hs_adm_map_search'; }).map(function (s) { return s.search; });
  });
}
async function lastMapSearch(page) { var s = await mapSearches(page); return s[s.length - 1] || ''; }
async function settle(page, timeout) {
  // Polled by time rather than by animation frame: after a large map is drawn, frame-based polling can stall.
  await page.waitForFunction(function () { return window.__HS_MOCK__.isIdle(); }, null, { timeout: timeout || 10000, polling: 100 });
  await page.waitForTimeout(50);
}
async function text(page, sel) { return page.$eval(sel, function (e) { return e.textContent.replace(/\s+/g, ' ').trim(); }); }
async function groupsDrawn(page) {
  return page.$$eval('.hsadm-svg .node-label', function (t) { return t.map(function (x) { return x.textContent; }).sort(); });
}
function readPdf(file) {
  function out(cmd, args) { return cp.spawnSync(cmd, args, { encoding: 'utf8' }).stdout || ''; }
  var q = cp.spawnSync('qpdf', ['--check', file], { encoding: 'utf8' });
  if (q.status !== 0) throw new Error('qpdf --check: ' + q.stdout + q.stderr);
  return { text: function (page) { return out('pdftotext', ['-layout'].concat(page ? ['-f', String(page), '-l', String(page)] : []).concat([file, '-'])); } };
}

async function main() {
  var dash = await harness.openDashboard({ staticDir: STATIC, script: 'hs_adm_map.js', css: ['hs_adm_map.css', 'hs_adm_policy.css'],
    fixtures: writeFixture('scope-fixture.js'), viewport: { width: 1600, height: 1000 }, splunkStatic: 'harness-7' });
  DASH = dash;
  var page = dash.page;
  page.on('dialog', function (d) { d.accept(); });

  await check('with empty prefix fields the map searches the whole VRF, up to 5,000 rows, on All applications', async function () {
    await page.waitForSelector('svg.hsadm-svg', { timeout: 15000 });
    await settle(page);
    var s = await lastMapSearch(page);
    ok(s.indexOf(WHOLE + ' | table vrf_name') === 0, 'search: ' + s.slice(0, 120));
    ok(/ \| head 5000$/.test(s), 'row limit: ' + s.slice(-30));
    eq(await appValue(page), '__all__', 'All applications');
    eq(await page.$eval('.hsadm-note', function (x) { return x.style.display; }), 'none', 'no note');
    eq([await shown(page, '.hsadm-busy'), await shown(page, '.hsadm-pending')], [false, false], 'no banner and no Submit hint');
    return s.slice(0, 50);
  });

  await check('a source prefix narrows the search and the map shows all applications in it', async function () {
    var sc = SCOPES[0], before = (await mapSearches(page)).length;
    await setToken(page, 'src_prefixes', sc.from);
    await settle(page);
    var all = await mapSearches(page);
    eq(all.length, before + 1, 'one new search');
    ok(all[all.length - 1].indexOf(sc.call) === 0, 'search: ' + all[all.length - 1].slice(0, 100));
    eq(await page.$eval('.hsadm-app', function (x) { return x.value; }), '__all__', 'All applications');
    eq(await groupsDrawn(page), sc.groups, 'groups drawn');
    var head = await text(page, '.hsadm-printhead');
    ok(head.indexOf('Prefixes: source 10.20.0.0/16, destination any') > 0, 'print header: ' + head);
    await dash.screenshot('scope-01-source', { deviceScaleFactor: 1 });
    return sc.groups.length + ' groups: ' + sc.groups.join(', ');
  });

  await check('Both directions adds the traffic into the prefixes', async function () {
    var sc = SCOPES[1];
    await setToken(page, 'prefix_dir', 'both');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(sc.call) === 0, 'search');
    eq(await groupsDrawn(page), sc.groups, 'groups drawn');
    ok(sc.groups.length > SCOPES[0].groups.length, 'more groups than one way');
    ok(sc.groups.indexOf('prod-10-20-0-0-16-clients') >= 0, 'the two campus hosts outside NOGs share a proposed NOG box');
    return sc.groups.length + ' groups';
  });

  await check('an entry with ! leaves its range out', async function () {
    var sc = SCOPES[2];
    await setToken(page, 'src_prefixes', '10.20.0.0/16, !10.20.4.0/24');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(sc.call) === 0, 'search: ' + (await lastMapSearch(page)).slice(0, 110));
    eq(await groupsDrawn(page), sc.groups, 'groups drawn');
    // The rows the exclusion drops are the ones whose only end inside 10.20.0.0/16 is in 10.20.4.0/24.
    var kept = {};
    sc.rows.forEach(function (r) { kept[r[I.client] + '>' + r[I.server] + '>' + r[fx.fields.indexOf('port')]] = 1; });
    var dropped = SCOPES[1].rows.filter(function (r) { return !kept[r[I.client] + '>' + r[I.server] + '>' + r[fx.fields.indexOf('port')]]; });
    ok(dropped.length > 0, 'some rows dropped');
    dropped.forEach(function (r) {
      var inner = [r[I.client], r[I.server]].filter(function (ip) { return /^10\.20\./.test(ip); });
      ok(inner.length && inner.every(function (ip) { return /^10\.20\.4\./.test(ip); }), 'dropped ' + r[I.client] + ' > ' + r[I.server]);
    });
    return dropped.length + ' rows left out: ' + dropped.map(function (r) { return r[I.client] + ' > ' + r[I.server]; }).join(', ');
  });

  await check('an entry with host bits set is read as its network, and the map says so', async function () {
    var sc = SCOPES[3];
    await setToken(page, 'src_prefixes', sc.from);
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(sc.call) === 0, 'search');
    var note = await text(page, '.hsadm-note');
    eq(note, 'Source prefixes: "10.20.2.21/16" is read as 10.20.0.0/16.', 'note');
    return note;
  });

  await check('a wrong entry stops the map before any search and names the entry', async function () {
    var before = (await mapSearches(page)).filter(function (s) { return /hs_adm_pairs/.test(s); }).length;
    await setToken(page, 'src_prefixes', '10.20.0.0/33');
    await settle(page);
    var after = await mapSearches(page);
    eq(after.filter(function (s) { return /hs_adm_pairs/.test(s); }).length, before, 'no new map search');
    eq(after[after.length - 1], '| makeresults count=0', 'the idle search replaced it');
    var msg = await text(page, '.hsadm-canvas');
    ok(/^Source prefixes: "10\.20\.0\.0\/33" has a prefix length that does not fit: use \/0 to \/32\. The map searches again/.test(msg), msg);
    eq(await text(page, '.hsadm-status'), 'Not searched', 'status');
    await page.click('.hsadm-btn[data-dl="pdf"]');
    await page.waitForFunction(function () { return /The map is not searching/.test((document.querySelector('.hsadm-status') || {}).textContent || ''); }, null, { timeout: 5000 });
    await page.click('.hsadm-tab[data-view="policy"]');
    await page.waitForFunction(function () { return /The map is not searching: Source prefixes/.test((document.querySelector('.hsadm-policy') || {}).textContent || ''); }, null, { timeout: 5000 });
    await page.click('.hsadm-tab[data-view="map"]');
    await dash.screenshot('scope-02-error', { deviceScaleFactor: 1 });
    return msg.slice(0, 90);
  });

  await check('changing the time range while an entry is wrong runs no map search', async function () {
    var before = (await mapSearches(page)).filter(function (s) { return /hs_adm_pairs/.test(s); }).length;
    await setToken(page, 'tr.earliest', '-30d@d');
    await settle(page);
    eq((await mapSearches(page)).filter(function (s) { return /hs_adm_pairs/.test(s); }).length, before, 'no map search');
    ok(/does not fit/.test(await text(page, '.hsadm-canvas')), 'message stays');
  });

  await check('fixing the entry searches again', async function () {
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(SCOPES[1].call) === 0, 'search');
    eq(await groupsDrawn(page), SCOPES[1].groups, 'groups drawn');
  });

  await check('while the search runs, a banner says what is searched and the map underneath is dimmed', async function () {
    await setToken(page, 'row_limit', '25000');
    await page.waitForFunction(function () {
      var b = document.querySelector('.hsadm-busy');
      return b && b.style.display !== 'none' && /50%/.test(b.textContent);
    }, null, { timeout: 3000, polling: 50 });
    var banner = await text(page, '.hsadm-busy');
    ok(/^Searching VRF prod · prefixes: source 10\.20\.0\.0\/16, destination any, both directions · up to 25,000 rows · 50% · \d+ s$/.test(banner), 'banner: ' + banner);
    var dim = await page.evaluate(function () {
      return [document.getElementById('hs-adm').classList.contains('hsadm-searching'), getComputedStyle(document.querySelector('.hsadm-main')).opacity];
    });
    eq(dim[0], true, 'searching class');
    await dash.screenshot('scope-05-searching', { deviceScaleFactor: 1 });
    await settle(page);
    ok(/ \| head 25000$/.test(await lastMapSearch(page)), 'row limit 25,000 in the search');
    eq(await shown(page, '.hsadm-busy'), false, 'banner gone when the search is done');
    eq(await page.evaluate(function () { return document.getElementById('hs-adm').classList.contains('hsadm-searching'); }), false, 'map not dimmed');
    eq(await groupsDrawn(page), SCOPES[1].groups, 'groups drawn');
    await setToken(page, 'row_limit', '5000');
    await settle(page);
    return banner;
  });

  await check('a Row limit outside the list stops the map before any search', async function () {
    var before = (await mapSearches(page)).filter(function (s) { return /hs_adm_pairs/.test(s); }).length;
    await setToken(page, 'row_limit', '5000 | delete');
    await settle(page);
    eq((await mapSearches(page)).filter(function (s) { return /hs_adm_pairs/.test(s); }).length, before, 'no new map search');
    var msg = await text(page, '.hsadm-canvas');
    eq(msg, 'Row limit "5000 | delete" is not one of 5,000, 10,000, 25,000, 50,000. The map searches again when the inputs above are valid.', 'message');
    await setToken(page, 'row_limit', '10000');
    await settle(page);
    ok(/ \| head 10000$/.test(await lastMapSearch(page)), 'row limit 10,000');
    await setToken(page, 'row_limit', '5000');
    await settle(page);
    return msg.slice(0, 60);
  });

  await check('a changed input waits for Submit, and the map says so', async function () {
    var before = (await mapSearches(page)).length;
    await setInput(page, 'src_prefixes', '10.20.0.0/16, !10.20.4.0/24');
    await settle(page);
    eq((await mapSearches(page)).length, before, 'no search before Submit');
    eq(await shown(page, '.hsadm-pending'), true, 'hint shown');
    var hint = await text(page, '.hsadm-pending');
    eq(hint, 'The inputs above have changed. Press Submit to search with them.', 'hint');
    eq(await groupsDrawn(page), SCOPES[1].groups, 'the map still shows the submitted prefixes');
    await dash.screenshot('scope-06-submit-hint', { deviceScaleFactor: 1 });
    await page.evaluate(function () { window.__HS_MOCK__.submit(); });
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(SCOPES[2].call) === 0, 'searched after Submit');
    eq(await shown(page, '.hsadm-pending'), false, 'hint gone after Submit');
    eq(await groupsDrawn(page), SCOPES[2].groups, 'groups drawn');
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await settle(page);
    return hint;
  });

  await check('Enter in a prefix box submits, like the Submit button', async function () {
    // The harness has no Splunk inputs, so the check adds a prefix box and a Submit button like Splunk's.
    await page.evaluate(function () {
      var box = document.createElement('div');
      box.id = 'hs_src_prefixes';
      box.innerHTML = '<input type="text">';
      var sub = document.createElement('div');
      sub.className = 'dashboard-form-submit';
      sub.innerHTML = '<button type="button">Submit</button>';
      sub.firstChild.addEventListener('click', function () { window.__HS_MOCK__.submit(); });
      document.body.insertBefore(sub, document.body.firstChild);
      document.body.insertBefore(box, document.body.firstChild);
    });
    var before = (await mapSearches(page)).length;
    await setInput(page, 'src_prefixes', '10.20.0.0/16, !10.20.4.0/24');
    await settle(page);
    eq((await mapSearches(page)).length, before, 'no search yet');
    await page.focus('#hs_src_prefixes input');
    await page.keyboard.press('Enter');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(SCOPES[2].call) === 0, 'searched after Enter');
    eq(await shown(page, '.hsadm-pending'), false, 'hint gone');
    await page.evaluate(function () {
      ['hs_src_prefixes'].forEach(function (id) { var e = document.getElementById(id); e.parentNode.removeChild(e); });
      var s = document.querySelector('.dashboard-form-submit'); s.parentNode.removeChild(s);
    });
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await settle(page);
  });

  await check('a crafted VRF value never reaches the search', async function () {
    var evil = 'x")` | eval hs_probe=1 | `hs_adm_pairs("x';
    await setToken(page, 'vrf', evil);
    await settle(page);
    var all = await page.evaluate(function () { return window.__HS_MOCK__.searches.map(function (s) { return s.search; }); });
    ok(!all.some(function (s) { return s.indexOf('hs_probe') >= 0; }), 'no search holds the probe');
    var msg = await text(page, '.hsadm-canvas');
    ok(/^The VRF "x"\)` \| eval hs_probe=1 \| `hs_adm_pair\.\.\." has characters the map does not search for\./.test(msg), msg);
    await setToken(page, 'vrf', 'prod');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(SCOPES[1].call) === 0, 'back to prod');
    return msg.slice(0, 80);
  });

  await check('clearing the prefixes goes back to the whole VRF, still on All applications', async function () {
    await setToken(page, 'src_prefixes', '');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf(WHOLE) === 0, 'search');
    eq(await appValue(page), '__all__', 'All applications');
    eq((await text(page, '.hsadm-printhead')).indexOf('Prefixes'), -1, 'no prefixes in the header');
  });

  await check('the Application list goes back to All applications after a change of VRF, or when the picked one has no rows', async function () {
    var whole = await appOptions(page);
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await settle(page);
    var scoped = await appOptions(page);
    var gone = whole.filter(function (a) { return scoped.indexOf(a) < 0; })[0];
    ok(gone, 'an application with no rows inside 10.20.0.0/16 among ' + whole.join(', '));
    await setToken(page, 'src_prefixes', '');
    await settle(page);
    await page.selectOption('.hsadm-app', gone);
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await settle(page);
    eq(await appValue(page), '__all__', gone + ' has no rows inside the prefixes');
    await page.selectOption('.hsadm-app', 'invoice');
    await setToken(page, 'vrf', 'green');
    await settle(page);
    ok((await lastMapSearch(page)).indexOf('`hs_adm_pairs("green", ') === 0, 'VRF green searched');
    eq(await appValue(page), '__all__', 'after the change to VRF green');
    await page.selectOption('.hsadm-app', 'invoice');
    await setToken(page, 'vrf', 'prod');
    await settle(page);
    eq(await appValue(page), '__all__', 'after the change back to prod');
    await setToken(page, 'src_prefixes', '');
    await settle(page);
    return gone + ' left the list inside the prefixes; invoice went back to All on each VRF change';
  });

  await check('a policy built inside prefixes says so in the tab, the checks, the YAML and the draft', async function () {
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await settle(page);
    await page.selectOption('.hsadm-app', 'invoice');
    await page.click('.hsadm-tab[data-view="policy"]');
    await page.waitForSelector('.hsp-rules tbody tr[data-rule]', { timeout: 8000 });
    var state = await text(page, '.hsp-state');
    ok(state.indexOf('inside the prefixes source 10.20.0.0/16, destination any, both directions') > 0, 'state line: ' + state);
    var checks = await text(page, '.hsp-checks');
    ok(checks.indexOf('The map was limited to prefixes (source 10.20.0.0/16, destination any, both directions)') >= 0, 'checks: ' + checks.slice(0, 300));
    var y = await dash.download(function () { return page.click('.hsp-btn[data-act="dl-yaml"]'); });
    ok(/^# Only flows inside the map prefixes: source 10\.20\.0\.0\/16, destination any, both directions\.$/m.test(y.text), 'YAML header');
    await page.click('.hsp-btn[data-act="save"]');
    await page.waitForFunction(function () { return /Saved draft/.test((document.querySelector('.hsp-state') || {}).textContent || ''); }, null, { timeout: 8000 });
    var rec = await page.evaluate(function () { return window.__HS_MOCK__.kvDump('hs_adm_policy_drafts'); });
    var doc = JSON.parse(rec[0].doc);
    eq(doc.source.scope, { from: '10.20.0.0/16', to: '*', dir: 'both', text: 'source 10.20.0.0/16, destination any, both directions' }, 'saved scope');
    await dash.screenshot('scope-03-policy', { deviceScaleFactor: 1 });
    return y.filename;
  });

  await check('the tab says when the map now shows other prefixes than the saved draft', async function () {
    await setToken(page, 'prefix_dir', 'one');
    await settle(page);
    await page.waitForFunction(function () { var e = document.querySelector('.hsp-state'); return e && /The map now shows the prefixes source 10\.20\.0\.0\/16, destination any\./.test(e.textContent); }, null, { timeout: 8000 });
    await setToken(page, 'src_prefixes', '');
    await settle(page);
    await page.waitForFunction(function () { var e = document.querySelector('.hsp-state'); return e && /The map now shows the whole VRF\./.test(e.textContent); }, null, { timeout: 8000 });
    eq(await page.$eval('.hsadm-app', function (x) { return x.value; }), 'invoice', 'the application picked stays');
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await setToken(page, 'prefix_dir', 'both');
    await settle(page);
  });

  await check('the PDF report names the prefixes on the map page and in the policy', async function () {
    await page.click('.hsadm-tab[data-view="map"]');
    if (await page.$eval('.hsadm-app', function (x) { return x.value; }) !== 'invoice') await page.selectOption('.hsadm-app', 'invoice');
    var f = await dash.download(function () { return page.click('.hsadm-btn[data-dl="pdf"]'); });
    var pdf = readPdf(f.path), p1 = pdf.text(1).replace(/\s+/g, ' '), all = pdf.text().replace(/\s+/g, ' ');
    ok(p1.indexOf('Prefixes: source 10.20.0.0/16, destination any, both directions') > 0, 'page 1: ' + p1.slice(0, 300));
    ok(all.indexOf('inside the prefixes source 10.20.0.0/16, destination any, both directions') > 0, 'policy info');
    ok(all.indexOf('# Only flows inside the map prefixes') > 0, 'YAML appendix');
    return f.filename;
  });

  await check('with All applications the Policy tab offers a policy for the VRF and prefixes, saved as its own draft', async function () {
    await page.selectOption('.hsadm-app', '__all__');
    await page.click('.hsadm-tab[data-view="policy"]');
    await page.waitForSelector('.hsp-prompt [data-act="buildscope"]', { timeout: 8000 });
    eq(await text(page, '.hsp-prompt p'), 'Build a policy from the VRF, prefixes and time range on the map, or choose one application in the Application list.', 'prompt');
    eq(await text(page, '.hsp-prompt [data-act="buildscope"]'), 'Build policy for VRF prod, source 10.20.0.0/16, destination any, both directions', 'button');
    await dash.screenshot('scope-07-vrf-prompt', { deviceScaleFactor: 1 });
    await page.click('.hsp-prompt [data-act="buildscope"]');
    await page.waitForFunction(function () { var i = document.querySelector('input[data-f="name"]'); return i && i.value === 'prod-10-20-0-0-16-allow'; }, null, { timeout: 8000 });
    eq(await page.$eval('input[data-f="labels"]', function (i) { return i.value; }), 'scope=prod-10-20-0-0-16, generated-by=hypershield-adm', 'labels');
    var st = await text(page, '.hsp-state');
    ok(/Policy for every dependency in VRF prod\. Rules built from flows seen .*, inside the prefixes source 10\.20\.0\.0\/16, destination any, both directions\./.test(st), 'state: ' + st);
    ok((await text(page, '.hsp-checks')).indexOf('The map was limited to prefixes') < 0, 'no warning about the prefixes');
    eq(await page.$$eval('input[data-f="nogname"]', function (i) { return i.map(function (x) { return x.value; }); }),
      ['prod-10-20-0-0-16-clients', 'prod-10-20-0-0-16-clients-2', 'prod-10-20-0-0-16-internet'], 'proposed NOGs');
    var y = await dash.download(function () { return page.click('.hsp-btn[data-act="dl-yaml"]'); });
    eq(y.filename, 'prod-10-20-0-0-16-allow.yaml', 'file name');
    ok(/^# Built by Hypershield ADM [\d.]+ for every dependency on the map in VRF prod, from flows seen /m.test(y.text), 'YAML header');
    ok(/^# Only flows inside the map prefixes: source 10\.20\.0\.0\/16, destination any, both directions\.$/m.test(y.text), 'prefixes in the header');
    await page.click('.hsp-btn[data-act="save"]');
    await page.waitForFunction(function () { return /Saved draft/.test((document.querySelector('.hsp-state') || {}).textContent || ''); }, null, { timeout: 8000 });
    var rec = (await page.evaluate(function () { return window.__HS_MOCK__.kvDump('hs_adm_policy_drafts'); }))
      .filter(function (r) { return r.kind === 'scope'; })[0];
    ok(rec && /^s\.prod\.[0-9a-f]{16}$/.test(rec._key), 'key: ' + (rec && rec._key));
    eq([rec.app, rec.vrf, rec.scope_key, rec.scope, rec.name], ['', 'prod', '10.20.0.0/16|*|both',
      'source 10.20.0.0/16, destination any, both directions', 'prod-10-20-0-0-16-allow'], 'record');
    await dash.screenshot('scope-08-vrf-policy', { deviceScaleFactor: 1 });
    return rec._key;
  });

  await check('the saved VRF policy opens again after a reload, and picking an application overrides it', async function () {
    await dash.reload();
    await page.waitForSelector('svg.hsadm-svg', { state: 'attached', timeout: 15000 });
    await setToken(page, 'src_prefixes', '10.20.0.0/16');
    await setToken(page, 'prefix_dir', 'both');
    await settle(page);
    await page.waitForSelector('.hsp-prompt [data-act="buildscope"]', { timeout: 8000 });
    await page.waitForFunction(function () { return /^Open the saved policy/.test((document.querySelector('.hsp-prompt [data-act="buildscope"]') || {}).textContent || ''); }, null, { timeout: 8000 });
    eq(await text(page, '.hsp-prompt [data-act="buildscope"]'), 'Open the saved policy for VRF prod, source 10.20.0.0/16, destination any, both directions', 'button');
    ok(/^Saved .* by alice\./.test(await text(page, '.hsp-prompt p.muted')), 'who saved it');
    await page.click('.hsp-prompt [data-act="buildscope"]');
    await page.waitForFunction(function () { var s = document.querySelector('.hsp-state'); return s && /Saved draft, version 1\./.test(s.textContent); }, null, { timeout: 8000 });
    eq(await page.$eval('input[data-f="name"]', function (i) { return i.value; }), 'prod-10-20-0-0-16-allow', 'name');
    await page.selectOption('.hsadm-app', 'invoice');
    await page.waitForFunction(function () { var i = document.querySelector('input[data-f="name"]'); return i && i.value === 'invoice-allow'; }, null, { timeout: 8000 });
    // Other prefixes are another VRF policy: the tab offers it again.
    await page.selectOption('.hsadm-app', '__all__');
    await setToken(page, 'prefix_dir', 'one');
    await settle(page);
    await page.waitForFunction(function () {
      var b = document.querySelector('.hsp-prompt [data-act="buildscope"]');
      return b && b.textContent === 'Build policy for VRF prod, source 10.20.0.0/16, destination any';
    }, null, { timeout: 8000 });
  });
  await dash.close();
  DASH = null;

  // A link that carries the inputs: the first search already holds the prefixes.
  var linked = await harness.openDashboard({ staticDir: STATIC, script: 'hs_adm_map.js', css: ['hs_adm_map.css', 'hs_adm_policy.css'],
    fixtures: writeFixture('scope-fixture-url.js', { src_prefixes: '10.20.0.0/16', prefix_dir: 'both' }), viewport: { width: 1400, height: 900 } });
  DASH = linked; seenErrors = 0;
  await check('prefixes set in the page URL are in the first search', async function () {
    await linked.page.waitForSelector('svg.hsadm-svg', { timeout: 15000 });
    await settle(linked.page);
    var all = await mapSearches(linked.page);
    eq(all.length, 1, 'one search');
    ok(all[0].indexOf(SCOPES[1].call) === 0, 'search: ' + all[0].slice(0, 100));
    eq(await groupsDrawn(linked.page), SCOPES[1].groups, 'groups drawn');
  });
  await linked.close();

  // A search that fills the 5,000-row limit says so on the map, not only in the Policy tab.
  var bigRows = [];
  for (var n = 0; n < 5000; n++) {
    var ip = '10.70.' + Math.floor(n / 250) + '.' + (n % 250 + 1);
    var row = fx.fields.map(function () { return ''; });
    row[0] = 'big'; row[I.client] = ip; row[I.capp] = ip; row[fx.fields.indexOf('client_kind')] = 'ip';
    row[I.server] = '10.71.0.1'; row[I.sapp] = '10.71.0.1'; row[fx.fields.indexOf('server_kind')] = 'ip';
    row[fx.fields.indexOf('server_port')] = '443'; row[fx.fields.indexOf('proto')] = 'TCP'; row[fx.fields.indexOf('port')] = '443/tcp';
    row[fx.fields.indexOf('pair')] = ip + ' > 10.71.0.1'; row[fx.fields.indexOf('flows')] = '0'; row[fx.fields.indexOf('bytes')] = '0';
    row[I.deny] = '0'; row[fx.fields.indexOf('seen')] = 'syslog only'; row[fx.fields.indexOf('decision')] = 'permit';
    bigRows.push(row);
  }
  var bigFile = writeFixture('scope-fixture-big.js', { vrf: 'big', 'tr.earliest': '-30d@d' });
  var narrow = core.scopeOf('10.70.0.0/24', '', 'one');
  var bigEntries = [
    { match: escRe(core.pairsCall('big', narrow)), fields: fx.fields, rows: bigRows.filter(function (r) { return core.scopeMatch(narrow, r[I.client], r[I.server]); }) },
    { match: 'hs_adm_pairs\\("big", ', fields: fx.fields, rows: bigRows }
  ];
  fs.appendFileSync(bigFile, ';(function (f) { f.searches = ' + JSON.stringify(bigEntries) + '.concat(f.searches); }(window.__HS_FIXTURES__));\n');
  var big = await harness.openDashboard({ staticDir: STATIC, script: 'hs_adm_map.js', css: ['hs_adm_map.css', 'hs_adm_policy.css'],
    fixtures: bigFile, viewport: { width: 1400, height: 900 } });
  DASH = big; seenErrors = 0;
  await check('5,000 hosts outside NOGs with one dependency draw as one box, and the row limit is named', async function () {
    await big.page.waitForSelector('svg.hsadm-svg', { timeout: 60000 });
    await settle(big.page, 60000);
    eq(await text(big.page, '.hsadm-status'), '2 nodes, 1 dependencies', 'status');
    eq(await groupsDrawn(big.page), ['10.71.0.1', 'big-clients'], 'boxes');
    eq(await big.page.$eval('.hsadm-svg .node.proposed .node-sub', function (t) { return t.textContent; }), 'Proposed NOG · 5,000 hosts', 'box text');
    eq(await text(big.page, '.hsadm-note'), 'The search stopped at its 5,000-row limit, so some dependencies are missing. ' +
      'Raise the Row limit, narrow the prefixes, pick one VRF or shorten the time range.', 'note');
    await big.page.evaluate(function () { document.querySelector('.hsadm-svg g.node.proposed').dispatchEvent(new MouseEvent('click', { bubbles: true })); });
    var side = await text(big.page, '.hsadm-side');
    ok(/5,000 hosts outside any NOG with exactly the same dependencies\. The Policy tab proposes them as NOG big-clients\./.test(side), side.slice(0, 200));
    ok(/Members \(5,000\)/.test(side) && /and 4,800 more/.test(side), 'members list cut at 200');
  });

  await check('a view with more boxes than the map draws at once waits for Draw anyway', async function () {
    await press(big.page, '.hsadm-btn[data-mode="host"]');
    eq(await text(big.page, '.hsadm-status'), '5001 nodes, 5000 dependencies (not drawn)', 'status');
    var msg = await text(big.page, '.hsadm-canvas');
    ok(/^This view has 5,001 boxes and 5,000 lines\. The map draws up to 1,500 boxes and 3,000 lines at once/.test(msg), msg);
    eq(await big.page.$$eval('svg.hsadm-svg', function (x) { return x.length; }), 0, 'nothing drawn');
    await press(big.page, '.hsadm-btn[data-dl="svg"]');
    eq(await text(big.page, '.hsadm-status'), 'The map is not drawn: 5,001 boxes. Press Draw anyway first, or narrow the map.', 'download refused with the reason');
    await press(big.page, '.hsadm-drawanyway');
    await big.page.waitForSelector('svg.hsadm-svg', { state: 'attached', timeout: 60000 });
    eq(await text(big.page, '.hsadm-status'), '5001 nodes, 5000 dependencies', 'drawn');
    eq(await big.page.$$eval('.hsadm-svg g.node', function (x) { return x.length; }), 5001, 'boxes');
    await press(big.page, '.hsadm-btn[data-mode="group"]');
    eq(await text(big.page, '.hsadm-status'), '2 nodes, 1 dependencies', 'Group view');
  });

  await check('raising the row limit or narrowing the prefixes clears the note', async function () {
    await setToken(big.page, 'row_limit', '10000');
    await settle(big.page, 60000);
    ok(/ \| head 10000$/.test(await lastMapSearch(big.page)), 'row limit 10,000 in the search');
    eq(await text(big.page, '.hsadm-status'), '2 nodes, 1 dependencies', 'status at 10,000');
    eq(await big.page.$eval('.hsadm-note', function (x) { return x.style.display; }), 'none', 'no note under the raised limit');
    await setToken(big.page, 'row_limit', '5000');
    await setToken(big.page, 'src_prefixes', '10.70.0.0/24');
    await settle(big.page, 60000);
    // The clients are inside the prefixes now, so they are the policy's own hosts.
    eq(await groupsDrawn(big.page), ['10.71.0.1', 'big-10-70-0-0-24-hosts'], 'boxes after narrowing');
    eq(await big.page.$eval('.hsadm-svg .node.proposed .node-sub', function (t) { return t.textContent; }), 'Proposed NOG · 250 hosts', 'box text');
    eq(await big.page.$eval('.hsadm-note', function (x) { return x.style.display; }), 'none', 'note gone once the rows fit');
  });
  await big.close();

  // Without hs_adm_policy_core.js the map still searches whole VRFs, and a prefix entry stops it with the reason.
  var broken = path.join(OUT, 'static-scope-without-core');
  fs.rmSync(broken, { recursive: true, force: true });
  fs.mkdirSync(broken, { recursive: true });
  fs.readdirSync(STATIC).forEach(function (f) { if (f !== 'hs_adm_policy_core.js') fs.copyFileSync(path.join(STATIC, f), path.join(broken, f)); });
  var nocore = await harness.openDashboard({ staticDir: broken, script: 'hs_adm_map.js', css: ['hs_adm_map.css', 'hs_adm_policy.css'],
    fixtures: writeFixture('scope-fixture-nocore.js', { src_prefixes: '10.20.0.0/16' }), viewport: { width: 1400, height: 900 } });
  DASH = nocore; seenErrors = 0;
  await check('without the core file a prefix entry stops the map and says why; cleared, the map works', async function () {
    var pg = nocore.page;
    await pg.waitForFunction(function () { return /need hs_adm_policy_core\.js, which did not load/.test((document.querySelector('.hsadm-canvas') || {}).textContent || ''); }, null, { timeout: 15000 });
    await settle(pg);
    eq((await mapSearches(pg)).filter(function (s) { return /hs_adm_pairs/.test(s); }).length, 0, 'no map search');
    await setToken(pg, 'src_prefixes', '');
    await pg.waitForSelector('svg.hsadm-svg', { timeout: 10000 });
    ok((await lastMapSearch(pg)).indexOf(WHOLE) === 0, 'whole VRF search');
    await setToken(pg, 'vrf', 'a b');
    await settle(pg);
    ok(/^The VRF "a b" has characters the map does not search for\./.test(await text(pg, '.hsadm-canvas')), 'VRF checked without the core');
  });
  await nocore.close();
  fs.rmSync(broken, { recursive: true, force: true });

  fs.writeFileSync(path.join(OUT, 'scope-results.json'), JSON.stringify({ when: new Date().toISOString(), results: results }, null, 2));
  var failed = results.filter(function (r) { return !r.ok; }).length;
  console.log('\n' + (results.length - failed) + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch(function (e) { console.error(e); process.exit(2); });
