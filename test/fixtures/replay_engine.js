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

// A stand-in for Splunk's side of a replay, for the harness. Appended to test/fixtures/invoice.js. It reads the
// lookup files the Replay tab wrote (the oneshot upload searches in __HS_MOCK__.calls), takes the masks, the
// all-traffic and deny tokens, the application and the file names from the replay search, and decides each map row
// with core.replayDecideCompiled: the same tables and steps as the search on the container. Results answer the
// post-process searches the tab sends: hs_row="sum", or one category's flows with the kept and text filters.
// window.__REPLAY__ exposes the jobs and the last decisions to the test.
(function (f) {
  var core = null;
  window.require(['../app/hypershield_adm/hs_adm_policy_core'], function (c) { core = c; });
  var R = window.__REPLAY__ = { jobs: {}, seq: 0, polls: 2, last: null, fail: null };
  // Flows the replay finds beyond the map's rows (a longer time range has more): two that no rule allows, one from a
  // host outside any NOG, and one the DPU denied that the draft allows.
  function extra(c, ca, cn, ck, s, sa, sn, sk, port, proto, flows, deny, decision, policy) {
    return ['prod', c, ca, cn, ck, s, sa, sn, sk, String(port), proto, port + '/' + proto.toLowerCase(), c + ' > ' + s, String(flows),
      String(flows * 9000 + 1200), deny ? '1' : '0', 'ipfix', decision, policy, null, null, null, null];
  }
  R.extra = [
    extra('10.10.4.21', 'campus-users', 'pc-4021', 'nog', '10.20.2.21', 'invoice-app', 'inv-app-01', 'nog', 8080, 'TCP', 425, false, 'permit', 'redvrf-allow'),
    extra('10.30.9.14', '10.30.9.14', null, 'ip', '10.20.1.10', 'invoice-app-lb', 'inv-vip-web', 'nog', 443, 'TCP', 61, false, null, null),
    extra('10.99.5.4', 'jumphost-admins', 'jump01', 'nog', '10.20.4.31', 'invoice-db', 'inv-db-01', 'nog', 3389, 'TCP', 9, false, 'permit', 'redvrf-allow'),
    extra('10.10.4.22', 'campus-users', 'pc-4022', 'nog', '10.20.1.10', 'invoice-app-lb', 'inv-vip-web', 'nog', 443, 'TCP', 5, true, 'deny', 'old-deny')
  ];

  function uploads() {
    var out = {};
    window.__HS_MOCK__.calls.forEach(function (c) {
      if (!c.oneshot) return;
      var q = String(c.body && c.body.search || '');
      var m = /\| fields ([a-z_ ]+) \| outputlookup create_context=user( append=true)? (\S+)$/.exec(q);
      var d = /^\| makeresults \| eval hs_r=split\("((?:[^"\\]|\\.)*)", "\n"\)/.exec(q);
      if (!m || !d) return;
      var fields = m[1].split(' '), name = m[3];
      var rows = d[1].replace(/\\(.)/g, '$1').split('\n').filter(Boolean).map(function (line) {
        var p = line.split('\t'), o = {};
        fields.forEach(function (k, i) { o[k] = p[i] || ''; });
        return o;
      });
      out[name] = m[2] ? (out[name] || []).concat(rows) : rows;
    });
    return out;
  }

  function appOf(o, side) {
    if (o[side + '_kind'] === 'ip') return null;
    var app = o[side + '_app'], re = core.ROLE_RE;
    return o[side + '_map_app'] || (re.test(app) ? app.replace(re, '$1') : app);
  }

  function run(spl) {
    var lens = [];
    spl.replace(/hs_n0_\d+=ipmask\("([\d.]+)", client\)\."\/(\d+)"/g, function (all, mask, len) { lens.push({ len: +len, mask: mask }); return all; });
    var v6 = [];
    spl.replace(/if\(cidrmatch\("([^"]+)", (client|server)\)(?: AND vrf_name=="([^"]*)")?, "([0-9,]*)", null\(\)\)/g, function (all, cidr, side, vrf, toks) {
      var e = { vrf: vrf || '*', cidr: cidr, s: '', d: '' };
      e[side === 'client' ? 's' : 'd'] = toks;
      v6.push(e);
      return all;
    });
    var allT = (/coalesce\(hs_pl, "([^"]*)"\)/.exec(spl) || [])[1] || '';
    var deny = (/split\(",([0-9,]*),", ",".hs_rule/.exec(spl) || [])[1] || '';
    var app = (/where hs_ca=="([^"]*)"/.exec(spl) || [])[1] || null;
    var files = uploads();
    var mf = /lookup (\S+) k AS hs_ck/.exec(spl)[1], pf = /lookup (\S+) pk AS hs_pk/.exec(spl)[1], kf = (/lookup (\S+) fk AS hs_fk/.exec(spl) || [])[1];
    var comp = { members: files[mf] || [], ports: files[pf] || [], lens: lens, v6: v6, allTraffic: allT, deny: deny };
    var kept = {};
    (files[kf] || []).forEach(function (r) { kept[r.fk] = 1; });
    var fx = f.searches.filter(function (s) { return s.match === 'hs_adm_pairs'; })[0];
    var flows = [], sums = {};
    fx.rows.concat(R.extra).forEach(function (r, i) {
      var o = {};
      fx.fields.forEach(function (k, j) { o[k] = r[j]; });
      if (app && appOf(o, 'client') !== app && appOf(o, 'server') !== app) return;
      var d = core.replayDecideCompiled(comp, o), tok = d.n ? ('0000' + d.n).slice(-5) : '00000';
      var today = String(o.deny) === '1' || o.deny === true ? 'denied' : 'allowed';
      var cat = today === 'allowed' ? (d.action === 'allow' ? 'same_allowed' : 'would_deny') : (d.action === 'allow' ? 'would_allow' : 'same_denied');
      var fk = core.replayFlowKey(o);
      var row = { vrf_name: o.vrf_name, client: o.client, client_app: o.client_app, client_name: o.client_name || null, client_kind: o.client_kind,
        server: o.server, server_app: o.server_app, server_name: o.server_name || null, server_kind: o.server_kind, server_port: o.server_port, proto: o.proto,
        flows: String(o.flows || 0), bytes: String(o.bytes || 0), first_seen: String(1796376000 + i * 3600), last_seen: String(1796900000 + i * 60),
        seen: o.seen, policy: o.policy, hs_fk: fk, hs_kept: kept[fk] ? '1' : null, hs_rk: tok, hs_decision: d.action, category: cat, hs_row: 'flow' };
      flows.push(row);
      var key = cat + '|' + tok, s = sums[key] || (sums[key] = { hs_row: 'sum', category: cat, hs_rk: tok, pairs: 0, flows: 0, bytes: 0, kept: 0 });
      s.pairs++; s.flows += +o.flows || 0; s.bytes += +o.bytes || 0; s.kept += kept[fk] ? 1 : 0;
    });
    flows.sort(function (a, b) { return (+b.flows) - (+a.flows); });
    var sumRows = Object.keys(sums).map(function (k) {
      var s = sums[k];
      return { hs_row: 'sum', category: s.category, hs_rk: s.hs_rk, pairs: String(s.pairs), flows: String(s.flows), bytes: String(s.bytes), kept: String(s.kept) };
    });
    R.last = { comp: comp, app: app, flows: flows, sums: sumRows };
    return sumRows.concat(flows);
  }

  function post(rows, pp) {
    pp = String(pp || '');
    var count = /\| stats count$/.test(pp);
    var out = rows.filter(function (r) {
      var row = (/hs_row="(\w+)"/.exec(pp) || [])[1];
      if (row && r.hs_row !== row) return false;
      var cat = (/category="(\w+)"/.exec(pp) || [])[1];
      if (cat && r.category !== cat) return false;
      if (/ NOT hs_kept=1/.test(pp) && r.hs_kept === '1') return false;
      var term = (/client="\*([^*"]+)\*"/.exec(pp) || [])[1];
      if (term) {
        var hit = ['client', 'server', 'client_app', 'server_app', 'client_name', 'server_name'].some(function (k) { return r[k] && String(r[k]).indexOf(term) >= 0; }) ||
          (/^\d+$/.test(term) && r.server_port === term);
        if (!hit) return false;
      }
      return true;
    });
    return count ? [{ count: String(out.length) }] : out;
  }

  f.oneshot = (f.oneshot || []).concat([{ match: 'outputlookup create_context=user', results: [] }]);
  f.rest = (f.rest || []).concat([
    { method: 'GET', match: '^storage/collections/config/hs_adm_replays$', data: { entry: [{ name: 'hs_adm_replays' }] } },
    { method: 'GET', match: 'data/lookup-table-files$', data: { entry: [] } },
    { method: 'POST', match: '^search/jobs$', data: function (req) {
      var spl = (req.post && req.post.search) || (req.body && req.body.search) || '';
      var sid = 'rp' + (++R.seq);
      R.jobs[sid] = { spl: spl, polls: 0, req: req, results: R.fail ? null : run(spl), cancelled: false };
      return { sid: sid };
    } },
    { method: 'GET', match: '^search/jobs/rp\\d+$', data: function (req) {
      var sid = req.path.split('/')[2], j = R.jobs[sid];
      j.polls++;
      var done = j.polls >= R.polls;
      if (R.fail) {
        return { entry: [{ content: { dispatchState: 'FAILED', isFailed: true, isDone: true, doneProgress: 1, messages: [{ type: 'FATAL', text: R.fail }] } }] };
      }
      return { entry: [{ content: { dispatchState: done ? 'DONE' : 'RUNNING', isDone: done, doneProgress: done ? 1 : 0.4, scanCount: 1234,
        runDuration: done ? 3.25 : 1.1, resultCount: j.results.length } }] };
    } },
    { method: 'POST', match: '^search/v2/jobs/rp\\d+/results$', data: function (req) {
      var sid = req.path.split('/')[3], j = R.jobs[sid], q = req.post || {};
      R.v2 = (R.v2 || 0) + 1;
      var rows = post(j.results, q.search), off = +q.offset || 0, n = +q.count;
      return { results: n ? rows.slice(off, off + n) : rows.slice(off) };
    } },
    { method: 'GET', match: '^search/jobs/rp\\d+/results$', data: function (req) {
      var sid = req.path.split('/')[2], j = R.jobs[sid], q = req.query || {};
      var rows = post(j.results, q.search), off = +q.offset || 0, n = +q.count;
      return { results: n ? rows.slice(off, off + n) : rows.slice(off) };
    } },
    { method: 'POST', match: '^search/jobs/rp\\d+/control$', data: function (req) {
      var sid = req.path.split('/')[2];
      R.jobs[sid].cancelled = true;
      return { messages: [] };
    } }
  ]);
}(window.__HS_FIXTURES__));
