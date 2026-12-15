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

// Hypershield ADM policy replay: the Replay tab on ADM Map. Checks every flow in the map's time range against one
// policy, as Hypershield would decide it, and lists the flows whose outcome would change. The matching runs in Splunk:
// the browser compiles the policy into two small lookup files (hs_adm_policy_core.js compileReplay), writes them to
// files private to the user, and runs one search job over the map's host pairs (replaySpl). Only the totals and the
// rows of one page come back to the browser. Summaries and Keep denied choices are saved in the KV store collection
// hs_adm_replays. The rule editor and the drafts come from the Policy tab (hs_adm_policy.js, replayHost).
define(['./hs_adm_policy_core', './js-yaml'], function (core, jsyaml) {
  'use strict';

  var REPLAYS = 'hs_adm_replays';
  var DRAFTS = 'hs_adm_policy_drafts';  // the Policy tab's collection, where imported policies are saved too
  var DRAFT = '__draft__';          // the Policy to replay value for the Policy tab's draft
  var ALL = '__all__';              // All applications on the map
  var PAGE = 100;                   // rows per page in the review tables
  var BLOCK = 50000;                // rows per CSV file: Splunk's REST API returns at most 50,000 rows per request
  var JOB_TTL = 14400;              // seconds a finished replay keeps its rows in Splunk (4 hours)
  var FILES = 'hs_adm_replay_';     // lookup files, private to the user, that hold a replay's compiled policy
  var FILE_AGE = 6 * 3600;          // older files of this user, from other pages, are deleted when a replay starts
  var CATS = {
    would_deny: { title: 'Would be denied', sub: 'Allowed today, denied by this policy', cls: 'deny' },
    would_allow: { title: 'Would be allowed', sub: 'Denied today, allowed by this policy', cls: 'allow' },
    same_allowed: { title: 'No change: allowed', sub: 'Allowed today and by this policy', cls: 'same' },
    same_denied: { title: 'No change: denied', sub: 'Denied today and by this policy', cls: 'same' }
  };
  var ORDER = ['would_deny', 'would_allow', 'same_allowed', 'same_denied'];

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function num(n) { return (+n || 0).toLocaleString('en-US'); }
  function fmtBytes(b) {
    var u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'], i = 0;
    b = +b || 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1) : b) + ' ' + u[i];
  }
  function fmtCount(n) {
    n = +n || 0;
    if (n >= 1e9) return (n / 1e9).toFixed(1) + ' B';
    if (n >= 1e6) return (n / 1e6).toFixed(1) + ' M';
    return num(n);
  }
  function plural(n, w, many) { return num(n) + ' ' + (n === 1 ? w : many || w + 's'); }
  function dict() { return Object.create(null); }
  function clone(x) { return JSON.parse(JSON.stringify(x)); }
  function p2(x) { return (x < 10 ? '0' : '') + x; }
  function fmtDay(sec) {
    if (!sec) return '';
    var d = new Date(+sec * 1000);
    return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate());
  }
  // For the CSV: UTC to the minute, which spreadsheets read as a date and time. Flow records come from 15-minute
  // summary buckets, so a time is the start of its bucket; a policy log keeps its own time.
  function fmtUtc(sec) {
    if (!sec) return '';
    var d = new Date(+sec * 1000);
    return d.getUTCFullYear() + '-' + p2(d.getUTCMonth() + 1) + '-' + p2(d.getUTCDate()) + ' ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes());
  }
  // "2, 7 and 12"; past max, "2, 7, 12 and 3 more".
  function andList(list, max) {
    if (list.length > max) return list.slice(0, max).join(', ') + ' and ' + (list.length - max) + ' more';
    return list.length > 1 ? list.slice(0, -1).join(', ') + ' and ' + list[list.length - 1] : String(list[0] || '');
  }
  function fmtDur(sec) {
    sec = Math.round(+sec || 0);
    if (sec < 60) return sec + ' s';
    var m = Math.floor(sec / 60), s = sec % 60;
    if (m < 60) return m + ' min' + (s ? ' ' + s + ' s' : '');
    return Math.floor(m / 60) + ' h ' + (m % 60) + ' min';
  }
  function first(v) { return Array.isArray(v) ? v[0] : v; }
  function list(v) { return v == null ? [] : [].concat(v).filter(function (x) { return x != null && x !== ''; }); }
  // Text typed into a filter: letters, digits and the characters of names and addresses only, so it can go into SPL.
  function filterTerm(s) { return String(s || '').replace(/[^A-Za-z0-9_.:\/@+-]/g, '').slice(0, 80); }
  function csvCell(v) {
    var s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;   // spreadsheets do not run a cell that starts like a formula
    return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function create(opts) {
    var host = opts.host, service = host.service, root = opts.container, getContext = opts.getContext;
    var tabId = (Math.random().toString(36).replace(/[^a-z0-9]/g, '') + 'xxxxxx').slice(0, 6);
    var st = {
      visible: false,
      choice: DRAFT, openScope: false,
      imports: null, importsErr: '', versions: [], version: 0,
      work: null,          // the import under review: { key, version, rec, policy, dirty }
      run: null,           // a replay that is running
      res: null,           // the last replay on this page
      tables: dict(),      // per category: { offset, filter, showKept, rows, total, loading, error, open }
      kept: dict(), unkept: dict(), touched: dict(),   // Keep denied choices and rule changes made on this page
      msg: null, msgTimer: null, dialog: null, draft: null
    };
    root.classList.add('hsp', 'hsr');
    root.addEventListener('click', onClick);
    root.addEventListener('change', onChange);
    root.addEventListener('keydown', function (ev) {
      var t = ev.target;
      if (ev.key === 'Enter' && t.getAttribute && t.getAttribute('data-f') === 'filter') { ev.preventDefault(); applyFilter(t); }
    });

    // ---------- Splunk REST ----------

    function errText(err) { return host.errText(err); }
    // Why a KV write failed. Without write access Splunk answers with the collection's whole ACL; this says it plainly.
    function writeError(err, coll) {
      if (err && (err.status === 403 || /cannot write/i.test(errText(err)))) {
        return 'your roles cannot write to the ' + coll + ' collection (by default, admin, power and sc_admin can)';
      }
      return errText(err);
    }
    function rest(path, method, query, post, cb) {
      service.request(path, method, query || {}, post || {}, undefined, {}, function (err, resp) { cb(err, resp && resp.data); });
    }
    function kvReq(method, key, body, query, cb) {
      var path = 'storage/collections/data/' + REPLAYS + (key ? '/' + encodeURIComponent(key) : '');
      service.request(path, method, query || {}, {}, body == null ? undefined : JSON.stringify(body),
        { 'Content-Type': 'application/json' }, function (err, resp) { cb(err, resp && resp.data); });
    }
    function kvQuery(q, params, cb) {
      var query = { query: JSON.stringify(q), output_mode: 'json' };
      Object.keys(params || {}).forEach(function (k) { query[k] = params[k]; });
      kvReq('GET', '', null, query, function (err, data) { cb(err, err ? [] : (Array.isArray(data) ? data : [])); });
    }
    // Searches that write the compiled tables, one after another. Each runs as a oneshot search.
    function runSeq(searches, cb) {
      var i = 0;
      (function next() {
        if (i >= searches.length) { cb(null); return; }
        service.oneshotSearch(searches[i++], { output_mode: 'json', count: 1 }, function (err) {
          if (err) { cb(err); return; }
          next();
        });
      }());
    }
    // Rows of a finished replay, filtered in Splunk by pp (a post-process search). Splunk 10 refuses a post-process
    // search on the v1 results endpoint and on GET, so this POSTs to v2; a Splunk without v2 gets the v1 GET.
    var v1Results = false;
    function results(sid, pp, offset, count, cb) {
      var q = { output_mode: 'json', offset: offset || 0, count: count == null ? PAGE : count };
      if (pp) q.search = pp;
      function done(err, data) { cb(err, err ? [] : ((data && data.results) || [])); }
      if (v1Results) { rest('search/jobs/' + encodeURIComponent(sid) + '/results', 'GET', q, null, done); return; }
      rest('search/v2/jobs/' + encodeURIComponent(sid) + '/results', 'POST', {}, q, function (err, data) {
        if (err && err.status === 404 && !/job/i.test(errText(err))) {
          v1Results = true;
          rest('search/jobs/' + encodeURIComponent(sid) + '/results', 'GET', q, null, done);
          return;
        }
        done(err, data);
      });
    }

    // Lookup files of this user from earlier pages: deleted once they are FILE_AGE old, so they do not pile up.
    function cleanFiles() {
      var user = host.user();
      if (!user) return;
      var base = '/servicesNS/' + encodeURIComponent(user) + '/' + encodeURIComponent(opts.app || 'hypershield_adm') + '/data/lookup-table-files';
      rest(base, 'GET', { output_mode: 'json', search: FILES, count: 200 }, null, function (err, data) {
        if (err || !data || !data.entry) return;
        var now = Date.now() / 1000;
        data.entry.forEach(function (e) {
          var name = String(e.name || ''), acl = e.acl || {};
          var m = /^hs_adm_replay_([a-z0-9]{6})_[mpk]\.csv$/.exec(name);
          var age = now - (Date.parse(e.updated) / 1000 || now);
          if (!m || m[1] === tabId || acl.sharing !== 'user' || acl.owner !== user || age < FILE_AGE) return;
          rest(base + '/' + encodeURIComponent(name), 'DELETE', {}, null, function () { /* best effort */ });
        });
      });
    }

    // ---------- what to replay ----------

    function loadImports(then) {
      host.listDrafts('import', function (err, recs) {
        st.imports = recs || [];
        st.importsErr = err ? 'Imported policies could not be listed (' + errText(err) + ').' : '';
        if (then) then();
        render();
      });
    }

    function importRec(key) {
      var out = null;
      (st.imports || []).forEach(function (r) { if (r._key === key) out = r; });
      return out;
    }

    // Opens version n (0: the latest) of an import as the policy under review.
    function openImport(key, n) {
      if (st.work && st.work.dirty && !(st.work.key === key && st.work.version === n) &&
        !window.confirm('Drop your unsaved changes to ' + st.work.policy.name + '?')) { render(); return; }
      st.work = { key: key, version: n, loading: true, policy: null, rec: null, dirty: false };
      st.versions = [];
      render();
      host.loadVersion(key, n, function (err, rec, pol) {
        if (!st.work || st.work.key !== key) return;
        if (err) { st.work = null; flash('Could not open the imported policy: ' + errText(err) + '.', 'err'); return; }
        st.work = { key: key, version: core.draftVersion(rec), loading: false, policy: pol, rec: rec, dirty: false };
        host.versionsOf(key, function (err2, vs) {
          if (st.work && st.work.key === key) { st.versions = vs; render(); }
        });
        render();
      });
    }

    // The Policy tab's draft for the map's inputs. Asked again when the map changes, not on every redraw: building
    // the rules from a large map takes a moment.
    function refreshDraft() { st.draft = host.draft(st.openScope); }

    // The policy that Replay checks: { kind, key, version, policy, name, label, dirty, cur } or { text } with the reason.
    function selected() {
      if (st.choice === DRAFT) {
        if (!st.draft) refreshDraft();
        var d = st.draft;
        if (!d.cur) return { text: d.text || 'The Policy tab has no policy for the map\'s inputs yet.', prompt: d.prompt, wait: d.wait };
        var cur = d.cur, p = cur.policy;
        var version = cur.viewing || (cur.latest ? core.draftVersion(cur.latest) : 0);
        return { kind: 'draft', key: cur.key, version: version, policy: p, name: p.name, cur: cur, dirty: cur.dirty,
          label: cur.label + (version ? ', version ' + version : ', not saved') + (cur.dirty ? ', unsaved changes' : '') };
      }
      if (!st.work || st.work.key !== st.choice) return { text: 'Loading the imported policy...', wait: true };
      if (st.work.loading) return { text: 'Loading the imported policy...', wait: true };
      var w = st.work;
      return { kind: 'import', key: w.key, version: w.version, policy: w.policy, name: w.policy.name, dirty: w.dirty,
        label: (w.policy.source.file || 'imported') + ', version ' + w.version + (w.dirty ? ', unsaved changes' : '') };
    }

    // Which flows a replay checks. A draft keeps its own application, or its VRF and prefixes; an imported policy
    // takes the application, VRF and prefixes set on the map. The time range is always the map's.
    function coverage(sel, ctx) {
      var p = sel.policy, vrf, scope = null, app = null;
      if (sel.kind === 'draft' && p.kind === 'app') { vrf = sel.cur.vrf || '*'; app = p.app; }
      else if (sel.kind === 'draft' && p.kind === 'scope') { vrf = sel.cur.vrf || '*'; scope = core.scopeLists(p.source.scope); }
      else { vrf = ctx.vrf || '*'; app = ctx.app && ctx.app !== ALL ? ctx.app : null; scope = ctx.scope || null; }
      var call = core.pairsCall(vrf, scope);
      if (!call) return { error: 'The VRF or prefixes on the map are not valid, so there is nothing to replay. Fix the inputs above the map.' };
      var where = (app ? 'to or from application ' + app : 'every flow') + ' in ' + (vrf === '*' ? 'every VRF' : 'VRF ' + vrf) +
        (scope && scope.active ? ', inside the prefixes ' + core.scopeText(scope) : '');
      return { vrf: vrf, app: app, scope: scope && scope.active ? core.scopeRecord(scope) : null, base: 'search ' + call, where: where,
        earliest: ctx.earliest, latest: ctx.latest, range: core.rangeText({ from: ctx.from, to: ctx.to, earliest: ctx.earliest, latest: ctx.latest }) };
    }

    // ---------- replay ----------

    function replay() {
      if (st.run) return;
      if (st.choice === DRAFT) refreshDraft();
      var sel = selected();
      if (!sel.policy) { flash(sel.text, 'err'); return; }
      var ctx = getContext();
      if (ctx.block) { flash('The map is not searching: ' + ctx.block, 'err'); return; }
      var cov = coverage(sel, ctx);
      if (cov.error) { flash(cov.error, 'err'); return; }
      var idx = host.nogIndex();
      if (!idx || host.nogState() !== 'ok') {
        flash(host.nogState() === 'error' ? 'The NOG lookup hs_nog_members could not be read (' + host.nogError() + '). The replay needs it to know the hosts of each NOG.'
          : 'The NOG lookup is still loading. Try again in a moment.', 'err');
        return;
      }
      if (!sel.policy.rules.some(function (r) { return r.enabled; })) { flash('The policy has no rules that are on, so every flow would be denied.', 'err'); return; }
      var comp = core.compileReplay(sel.policy, idx);
      var files = { members: FILES + tabId + '_m.csv', ports: FILES + tabId + '_p.csv', kept: FILES + tabId + '_k.csv' };
      var run = st.run = { phase: 'upload', started: Date.now(), sel: sel, cov: cov, comp: comp, hash: core.replayHash(sel.policy),
        progress: 0, scanned: 0, runDuration: 0, sid: null };
      st.kept = dict(); st.unkept = dict(); st.touched = dict();
      render();
      cleanFiles();
      kvQuery({ draft: sel.key, kind: 'kept' }, { fields: 'fk', limit: 100000 }, function (err, kept) {
        if (st.run !== run) return;
        var fk = err ? [] : kept.map(function (k) { return k.fk; }).filter(Boolean);
        var ups = [
          core.replayUploads(comp.members.length ? comp.members : [{ k: '-' }], ['k', 's', 'd'], files.members),
          core.replayUploads(comp.ports.length ? comp.ports : [{ pk: '-' }], ['pk', 'r'], files.ports),
          core.replayUploads((fk.length ? fk : ['-']).map(function (k) { return { fk: k, kept: '1' }; }), ['fk', 'kept'], files.kept)
        ];
        var bad = ups.filter(function (u) { return u.error; })[0];
        if (bad) { fail(bad.error); return; }
        runSeq([].concat(ups[0].searches, ups[1].searches, ups[2].searches), function (err2) {
          if (st.run !== run) return;
          if (err2) {
            fail('Could not write the replay\'s lookup files (' + errText(err2) + '). A replay writes lookup files private to you with outputlookup, which needs ' +
              'the output_file capability (the user role has it by default).');
            return;
          }
          var spl = core.replaySpl(comp, { base: cov.base, app: cov.app, members: files.members, ports: files.ports, kept: files.kept }) + core.replayOutputSpl();
          rest('search/jobs', 'POST', {}, { search: spl, earliest_time: cov.earliest || '0', latest_time: cov.latest || 'now', output_mode: 'json',
            ttl: JOB_TTL, auto_cancel: 0, status_buckets: 0 }, function (err3, data) {
            if (st.run !== run) return;
            if (err3 || !data || !data.sid) { fail('Splunk did not start the replay search (' + (err3 ? errText(err3) : 'no search id') + ').'); return; }
            run.sid = data.sid;
            run.phase = 'search';
            render();
            poll(run);
          });
        });
      });
    }

    function poll(run) {
      if (st.run !== run) return;
      rest('search/jobs/' + encodeURIComponent(run.sid), 'GET', { output_mode: 'json' }, null, function (err, data) {
        if (st.run !== run) return;
        var c = !err && data && data.entry && data.entry[0] && data.entry[0].content;
        if (!c) { fail('Lost the replay search (' + (err ? errText(err) : 'no status') + ').'); return; }
        run.progress = Math.round((+c.doneProgress || 0) * 100);
        run.scanned = +c.scanCount || 0;
        run.runDuration = +c.runDuration || 0;
        if (c.dispatchState === 'FAILED' || c.isFailed) {
          var m = (c.messages || []).filter(function (x) { return x.type === 'FATAL' || x.type === 'ERROR'; }).map(function (x) { return x.text; });
          fail('The replay search failed' + (m.length ? ': ' + m[0] : '.'));
          return;
        }
        if (c.isDone || c.dispatchState === 'DONE') { finish(run); return; }
        render();
        setTimeout(function () { poll(run); }, 1500);
      });
    }

    function cancel() {
      var run = st.run;
      if (!run) return;
      st.run = null;
      if (run.sid) rest('search/jobs/' + encodeURIComponent(run.sid) + '/control', 'POST', {}, { action: 'cancel', output_mode: 'json' }, function () { /* gone */ });
      flash('Replay cancelled.', 'ok');
    }

    function fail(text) {
      st.run = null;
      flash(text, 'err');
    }

    // Totals per category, and per rule: the "sum" rows of the search (category, hs_rk, pairs, flows, bytes, kept).
    function finish(run) {
      results(run.sid, 'search hs_row="sum"', 0, 0, function (err, rows) {
        if (st.run !== run) return;
        if (err) { fail('Could not read the replay\'s totals (' + errText(err) + ').'); return; }
        var totals = {}, byToken = dict();
        ORDER.forEach(function (c) { totals[c] = { pairs: 0, flows: 0, bytes: 0, kept: 0 }; });
        rows.forEach(function (r) {
          var c = first(r.category), t = totals[c];
          if (!t) return;
          var pairs = +first(r.pairs) || 0, flows = +first(r.flows) || 0;
          t.pairs += pairs; t.flows += flows; t.bytes += +first(r.bytes) || 0; t.kept += +first(r.kept) || 0;
          var tok = first(r.hs_rk);
          var b = byToken[tok] || (byToken[tok] = { pairs: 0, flows: 0 });
          b.pairs += pairs; b.flows += flows;
        });
        var rules = {}, unused = [];
        run.comp.rules.forEach(function (x) {
          var b = byToken[x.token] || { pairs: 0, flows: 0 };
          rules[x.id] = { n: x.n, action: x.action, pairs: b.pairs, flows: b.flows };
          if (!b.pairs) unused.push(x.n);
        });
        var checked = ORDER.reduce(function (n, c) { return n + totals[c].pairs; }, 0);
        st.run = null;
        st.res = {
          sid: run.sid, at: Math.floor(Date.now() / 1000), by: host.user(), sel: { kind: run.sel.kind, key: run.sel.key, version: run.sel.version,
            name: run.sel.name, label: run.sel.label, dirty: run.sel.dirty }, policy: clone(run.sel.policy), cov: run.cov,
          tokens: run.comp.rules, totals: totals, rules: rules, unused: unused, deflt: byToken[core.DEFAULT_TOKEN] || { pairs: 0, flows: 0 },
          checked: checked, duration: run.runDuration, hash: run.hash, unknown: run.comp.unknown
        };
        st.tables = dict();
        ['would_deny', 'would_allow'].forEach(function (c) {
          st.tables[c] = { offset: 0, filter: '', showKept: false, rows: [], total: totals[c].pairs - (c === 'would_deny' ? totals[c].kept : 0),
            loading: false, error: '', open: c === 'would_deny' || totals[c].pairs <= 20 };
        });
        saveSummary(st.res);
        render();
        loadPage('would_deny');
        if (st.tables.would_allow.open) loadPage('would_allow');
      });
    }

    // The summary the Policy tab shows in its Last replay strip and column, for version (default: the one replayed).
    function summaryRecord(res, version) {
      var v = version == null ? res.sel.version : version;
      return {
        _key: 'r.' + res.sel.key + '~' + v, kind: 'summary', draft: res.sel.key, version: v, name: res.sel.name,
        ran_at: res.at, ran_by: res.by || '', sid: res.sid, earliest: res.cov.earliest || '', latest: res.cov.latest || '', range: res.cov.range,
        vrf: res.cov.vrf, app: res.cov.app || '', scope: res.cov.scope ? res.cov.scope.text : '', where: res.cov.where, checked: res.checked,
        duration: res.duration, hash: res.hash, totals: JSON.stringify(res.totals), rules: JSON.stringify(res.rules)
      };
    }
    // A replay of a saved version is kept with that version. A replay of unsaved changes is not: after a reload the
    // changes are gone, and a summary of them would describe rules nobody can open. The Policy tab shows it while the
    // changes are open, and it is kept when they are saved as they were replayed.
    function saveSummary(res) {
      var rec = summaryRecord(res);
      if (res.sel.dirty) {
        if (opts.onSummary) opts.onSummary(res.sel.key, rec);
        return;
      }
      kvReq('POST', 'batch_save', [rec], null, function (err) {
        if (err) {
          res.saveError = 'The summary was not saved, so the Policy tab cannot show this replay: ' + writeError(err, REPLAYS) + '.';
        }
        if (opts.onSummary) opts.onSummary(res.sel.key);
        render();
      });
    }

    // ---------- review tables ----------

    function pp(cat) {
      var t = st.tables[cat], q = 'search hs_row="flow" category="' + cat + '"';
      if (cat === 'would_deny' && !t.showKept) q += ' NOT hs_kept=1';
      var term = filterTerm(t.filter);
      if (term) {
        q += ' (' + ['client', 'server', 'client_app', 'server_app', 'client_name', 'server_name'].map(function (f) { return f + '="*' + term + '*"'; }).join(' OR ') +
          (/^\d+$/.test(term) ? ' OR server_port=' + term : '') + ')';
      }
      return q;
    }

    function loadPage(cat) {
      var res = st.res, t = st.tables[cat];
      if (!res || !t) return;
      t.loading = true;
      t.error = '';
      var seq = t.seq = (t.seq || 0) + 1;
      render();
      results(res.sid, pp(cat), t.offset, PAGE, function (err, rows) {
        if (st.res !== res || t.seq !== seq) return;
        t.loading = false;
        if (err) {
          t.error = err.status === 404 ? 'The replay\'s rows are no longer in Splunk (a replay keeps them ' + (JOB_TTL / 3600) + ' hours). Replay again to see them.'
            : 'Could not read the rows (' + errText(err) + ').';
          render();
          return;
        }
        t.rows = rows;
        render();
      });
      if (t.filter || (cat === 'would_deny' && t.showKept)) {
        results(res.sid, pp(cat) + ' | stats count', 0, 1, function (err, rows) {
          if (st.res !== res || t.seq !== seq || err) return;
          t.total = +first(rows[0] && rows[0].count) || 0;
          render();
        });
      } else {
        t.total = res.totals[cat].pairs - (cat === 'would_deny' ? res.totals[cat].kept : 0);
      }
    }

    function applyFilter(input) {
      var cat = input.getAttribute('data-cat'), t = st.tables[cat];
      if (!t) return;
      t.filter = filterTerm(input.value);
      t.offset = 0;
      loadPage(cat);
    }

    function rowOf(cat, i) { var t = st.tables[cat]; return t && t.rows[+i]; }
    function tokenRule(tok) {
      var out = null;
      (st.res ? st.res.tokens : []).forEach(function (x) { if (x.token === tok) out = x; });
      return out;
    }
    function ruleById(p, id) {
      for (var i = 0; i < p.rules.length; i++) if (p.rules[i].id === id) return { r: p.rules[i], n: i + 1 };
      return null;
    }

    // The policy that review changes go to: the Policy tab's draft (the same object), or the import under review.
    function target() {
      var sel = selected();
      if (!sel.policy) return null;
      if (st.res && (st.res.sel.key !== sel.key || st.res.sel.version !== sel.version)) return null;
      return sel;
    }

    function editTarget(sel, fk) {
      return {
        policy: sel.policy,
        onSave: function (r, unknown) {
          if (sel.kind === 'draft') host.changed(sel.cur);
          else if (st.work) st.work.dirty = true;
          if (fk) st.touched[fk] = r.id;
          flash((unknown.length ? 'Saved. Not in the NOG lookup: ' + unknown.join(', ') + '. ' : 'Rule saved. ') +
            'Replay again to see the effect, and save a new version to keep it.', unknown.length ? 'err' : 'ok');
        }
      };
    }

    // A rule for a flow the policy would deny by default: its NOGs, or a proposed NOG for a host outside any NOG,
    // and its port. A protocol without ports can only be allowed by an all-traffic rule.
    function addToDraft(row) {
      var sel = target();
      if (!sel) { flash('Open the policy that was replayed to change it.', 'err'); return; }
      var p = sel.policy, vrf = first(row.vrf_name), newNogs = [], taken = dict();
      p.nogs.forEach(function (g) { taken[g.name] = 1; });
      var idx = host.nogIndex() || {};
      function side(kind, app, ip, name) {
        if (first(kind) === 'nog') return first(app);
        var base = core.toK8sName((first(name) || 'host-' + first(ip)), 'host'), n = base, k = 2;
        var have = null;
        newNogs.concat(p.nogs).forEach(function (g) {
          if (g.hosts && g.hosts.length === 1 && g.hosts[0].ip === first(ip) && (g.vrf || '') === (vrf || '')) have = g.name;
        });
        if (have) return have;
        while (taken[n] || Object.prototype.hasOwnProperty.call(idx, n)) n = core.toK8sName(base.slice(0, 58) + '-' + (k++));
        taken[n] = 1;
        var c = core.parseCidr(first(ip));
        newNogs.push({ name: n, vrf: vrf || '', family: c && c.family === 6 ? 6 : 4, category: 'hosts', tier: 'app', kind: 'one',
          hosts: [{ ip: first(ip), name: first(name) || '' }], description: 'Added from a replay: ' + first(ip) });
        return n;
      }
      var src = side(row.client_kind, row.client_app, row.client, row.client_name);
      var dst = side(row.server_kind, row.server_app, row.server, row.server_name);
      var pk = core.flowPortKey(first(row.proto), first(row.server_port));
      var ports = !pk ? [] : pk === 'ICMP' ? [{ protocol: 'ICMP' }] : [{ protocol: pk.split('/')[0], port: +pk.split('/')[1] }];
      var pre = { action: 'allow', sources: [src], destinations: [dst], ports: ports, origin: 'replay', newNogs: newNogs, allTraffic: !pk };
      if (!host.addRule(editTarget(sel, first(row.hs_fk)), pre)) flash('Close the open dialog first.', 'err');
    }

    function editRule(row) {
      var sel = target(), rt = tokenRule(first(row.hs_rk));
      if (!sel || !rt) { flash('Open the policy that was replayed to change it.', 'err'); return; }
      if (!ruleById(sel.policy, rt.id)) { flash('Rule ' + rt.n + ' is no longer in the policy.', 'err'); return; }
      if (!host.editRule(editTarget(sel, first(row.hs_fk)), rt.id)) flash('Close the open dialog first.', 'err');
    }

    function keepDenied(row, keep) {
      var res = st.res, fk = first(row.hs_fk);
      if (!res || !fk) return;
      var key = 'k.' + core.hash64(res.sel.key + '|' + fk);
      var done = function (err) {
        if (err) { flash('Could not save the choice: ' + writeError(err, REPLAYS) + '.', 'err'); return; }
        if (keep) { st.kept[fk] = 1; delete st.unkept[fk]; } else { st.unkept[fk] = 1; delete st.kept[fk]; }
        flash(keep ? 'Kept denied. It leaves this list at the next replay of ' + res.sel.name + ', in every version.' :
          'No longer kept denied. It is back in the list at the next replay.', 'ok');
      };
      if (keep) {
        kvReq('POST', 'batch_save', [{ _key: key, kind: 'kept', draft: res.sel.key, fk: fk, vrf: first(row.vrf_name), client: first(row.client),
          server: first(row.server), port: portText(row), by: host.user() || '', at: Math.floor(Date.now() / 1000) }], null, done);
      } else {
        kvReq('DELETE', key, null, null, function (err) { done(err && err.status !== 404 ? err : null); });
      }
    }

    // The results on screen were replayed from exactly what was just saved as version: they now belong to it. For an
    // import the summary is saved with the new version here; the Policy tab does that for its own drafts.
    function savedAs(key, policy, version, saveIt) {
      var res = st.res;
      if (!res || res.sel.key !== key || res.hash !== core.replayHash(policy)) return false;
      res.sel.version = version;
      res.sel.dirty = false;
      res.sel.label = res.sel.label.replace(/, (version \d+|not saved)(, unsaved changes)?$/, ', version ' + version);
      if (saveIt) {
        kvReq('POST', 'batch_save', [summaryRecord(res)], null, function (err) {
          if (err) { res.saveError = 'The summary was not saved: ' + writeError(err, REPLAYS) + '.'; render(); }
          if (opts.onSummary) opts.onSummary(key);
        });
      }
      return true;
    }

    function saveWork() {
      var sel = selected();
      if (!sel.policy || !sel.dirty) return;
      if (sel.kind === 'draft') {
        host.saveDraftVersion(sel.cur, function (err, text) {
          if (err) { flash('Could not save: ' + writeError(err, DRAFTS) + '.', 'err'); return; }
          refreshDraft();
          var same = savedAs(sel.key, sel.cur.policy, core.draftVersion(sel.cur.latest));
          flash(text + (same ? ' The replay on screen was of these rules.' : ' Replay it to update the counts.'), 'ok');
        });
        return;
      }
      var w = st.work;
      host.saveImport({ key: w.key, policy: w.policy }, function (err, rec, text) {
        if (err) { flash('Could not save: ' + writeError(err, DRAFTS) + '.', 'err'); return; }
        w.dirty = false;
        w.rec = rec;
        w.version = core.draftVersion(rec);
        var same = savedAs(w.key, w.policy, w.version, true);
        loadImports();
        host.versionsOf(w.key, function (e2, vs) { if (st.work === w) { st.versions = vs; render(); } });
        flash(text + (same ? ' The replay on screen was of these rules.' : ' Replay it to update the counts.'), 'ok');
      });
    }

    // ---------- CSV ----------

    function portText(row) {
      var pk = core.flowPortKey(first(row.proto), first(row.server_port));
      if (pk === 'ICMP') return 'ICMP';
      if (pk) { var a = pk.split('/'); return a[0] + ' ' + a[1]; }
      return 'Protocol ' + first(row.proto);
    }
    function decidedText(row) {
      var tok = first(row.hs_rk);
      if (tok === core.DEFAULT_TOKEN) return 'Default deny';
      var rt = tokenRule(tok);
      return rt ? 'Rule ' + rt.n + ': ' + rt.action : 'Rule ' + (+tok);
    }
    function todayText(row) {
      var pol = list(row.policy), today = first(row.category) === 'would_deny' || first(row.category) === 'same_allowed' ? 'Allowed' : 'Denied';
      return today + (pol.length ? ' (' + pol.join(', ') + ')' : first(row.seen) === 'syslog only' ? ' (policy log only)' : ' (flow record only)');
    }

    function downloadCsv(cat, block) {
      var res = st.res, t = st.tables[cat];
      if (!res || !t) return;
      flash('Preparing the CSV...', 'ok');
      results(res.sid, pp(cat), block * BLOCK, BLOCK, function (err, rows) {
        if (err) { flash('Could not read the rows for the CSV (' + errText(err) + ').', 'err'); return; }
        var head = ['VRF', 'Consumer', 'Consumer IP', 'Provider', 'Provider IP', 'Protocol and port', 'Flows', 'Bytes', 'First seen (UTC)', 'Last seen (UTC)',
          'Decided by', 'Today', 'Kept denied'];
        var lines = [head.map(csvCell).join(',')].concat(rows.map(function (r) {
          return [first(r.vrf_name), first(r.client_app), first(r.client), first(r.server_app), first(r.server), portText(r), first(r.flows) || 0,
            first(r.bytes) || 0, fmtUtc(first(r.first_seen)), fmtUtc(first(r.last_seen)), decidedText(r), todayText(r), first(r.hs_kept) ? 'yes' : '']
            .map(csvCell).join(',');
        }));
        var blocks = Math.ceil(t.total / BLOCK);
        var name = core.toK8sName(res.sel.name, 'policy') + '-replay-' + cat.replace('_', '-') + (blocks > 1 ? '-part-' + (block + 1) + '-of-' + blocks : '') + '.csv';
        download(name, lines.join('\r\n') + '\r\n', 'text/csv;charset=utf-8');
        flash('Downloaded ' + plural(rows.length, 'row') + '.', 'ok');
      });
    }

    function download(name, text, type) {
      var blob = new Blob([text], { type: type }), url = URL.createObjectURL(blob), a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { URL.revokeObjectURL(url); a.parentNode.removeChild(a); }, 2000);
    }

    // ---------- import ----------

    function openImportDialog() {
      if (st.dialog) return;
      var ctx = getContext();
      var d = st.dialog = { policyText: null, policyFile: '', nogText: null, nogFile: '', read: null, nogs: null, names: null, opener: document.activeElement };
      host.listAllNames(function (err, names) { d.names = names || []; if (st.dialog === d) drawDialog(); });
      var bg = d.bg = document.createElement('div');
      bg.className = 'hsp-modal-bg';
      bg.innerHTML = '<div class="hsp-modal narrow hsr-import" role="dialog" aria-modal="true" aria-labelledby="hsr-it"></div>';
      document.body.appendChild(bg);
      d.inerted = [];
      Array.prototype.forEach.call(document.body.children, function (el) { if (el !== bg && !el.inert) { el.inert = true; d.inerted.push(el); } });
      d.ctx = ctx;
      bg.addEventListener('click', function (ev) {
        var b = ev.target.closest('[data-m]');
        if (!b) return;
        var m = b.getAttribute('data-m');
        if (m === 'cancel') closeDialog();
        else if (m === 'save') saveImport();
        else if (m === 'pick-policy') bg.querySelector('#hsr-pf').click();
        else if (m === 'pick-nogs') bg.querySelector('#hsr-nf').click();
      });
      bg.addEventListener('change', function (ev) {
        var t = ev.target;
        if (t.id === 'hsr-pf' || t.id === 'hsr-nf') readFile(t);
      });
      bg.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape') { ev.preventDefault(); closeDialog(); return; }
        if (ev.key !== 'Tab') return;
        var items = Array.prototype.filter.call(bg.querySelectorAll('button, input:not([type=file]), select'), function (x) { return !x.disabled && x.offsetParent !== null; });
        if (!items.length) return;
        var a = items[0], z = items[items.length - 1];
        if (ev.shiftKey && document.activeElement === a) { ev.preventDefault(); z.focus(); }
        else if (!ev.shiftKey && document.activeElement === z) { ev.preventDefault(); a.focus(); }
      });
      drawDialog();
      var f = bg.querySelector('[data-m="pick-policy"]');
      if (f) f.focus();
    }

    function closeDialog() {
      var d = st.dialog;
      if (!d) return;
      st.dialog = null;
      if (d.bg.parentNode) d.bg.parentNode.removeChild(d.bg);
      d.inerted.forEach(function (el) { el.inert = false; });
      if (d.opener && d.opener.isConnected && d.opener.focus) d.opener.focus();
    }

    function readFile(input) {
      var d = st.dialog, file = input.files && input.files[0];
      if (!d || !file) return;
      var isPolicy = input.id === 'hsr-pf';
      if (file.size > 20 * 1024 * 1024) {
        if (isPolicy) { d.policyFile = file.name; d.read = { errors: ['The file is larger than 20 MB.'], notes: [] }; }
        else { d.nogFile = file.name; d.nogs = { nogs: [], errors: ['The file is larger than 20 MB.'], notes: [] }; }
        drawDialog();
        return;
      }
      var fr = new FileReader();
      fr.onload = function () {
        if (st.dialog !== d) return;
        var text = String(fr.result || '');
        if (isPolicy) { d.policyFile = file.name; d.policySize = file.size; d.read = core.readPolicyFile(text, jsyaml); d.name = null; }
        else { d.nogFile = file.name; d.nogSize = file.size; d.nogs = core.readNogFile(text, jsyaml); }
        drawDialog();
      };
      fr.onerror = function () {
        if (st.dialog !== d) return;
        if (isPolicy) d.read = { errors: ['The file could not be read.'], notes: [] }; else d.nogs = { nogs: [], errors: ['The file could not be read.'], notes: [] };
        drawDialog();
      };
      fr.readAsText(file);
    }

    function dialogName(d) {
      if (d.name == null && d.read && !d.read.errors.length) d.name = core.uniqueName(d.read.name || 'imported-policy', d.names || []);
      return d.name || '';
    }

    function drawDialog() {
      var d = st.dialog;
      if (!d) return;
      var box = d.bg.querySelector('.hsp-modal'), r = d.read, n = d.nogs, ctx = d.ctx;
      var keepName = box.querySelector('#hsr-name');
      if (keepName && d.name != null) d.name = keepName.value.trim();
      var errs = [].concat(r ? r.errors : [], n ? n.errors : []);
      var notes = [].concat(r ? r.notes : [], n ? n.notes : []);
      var ready = r && !r.errors.length && (!n || !n.errors.length) && d.names;
      var html = '<h3 id="hsr-it">Import a policy to replay</h3>' +
        '<p class="muted">YAML or JSON: a policy file that the Policy tab downloaded, or a request body for POST /api/hs/v1/policies.</p>' +
        '<div class="hsr-irow"><span class="hsr-ilbl">Policy file</span><button class="hsp-btn" data-m="pick-policy">Choose file</button>' +
        '<input type="file" id="hsr-pf" accept=".yaml,.yml,.json,application/json,text/yaml" hidden>' +
        (d.policyFile ? '<span>' + esc(d.policyFile) + ' <span class="muted">' + fmtBytes(d.policySize || 0) + '</span></span>' : '<span class="muted">None chosen</span>') + '</div>';
      if (r && !r.errors.length) {
        var allow = r.rules.filter(function (x) { return x.action === 'allow'; }).length;
        html += '<p class="hsr-ok">Read policy ' + esc(r.name || '(no name)') + (r.namespace ? ' in namespace ' + esc(r.namespace) : '') + ': ' +
          plural(r.rules.length, 'rule') + ', ' + num(allow) + ' allow and ' + num(r.rules.length - allow) + ' deny.</p>';
      }
      html += '<div class="hsr-irow"><span class="hsr-ilbl">NOG file (optional)</span><button class="hsp-btn" data-m="pick-nogs">Choose file</button>' +
        '<input type="file" id="hsr-nf" accept=".yaml,.yml,.json,application/json,text/yaml" hidden>' +
        (d.nogFile ? '<span>' + esc(d.nogFile) + ' <span class="muted">' + fmtBytes(d.nogSize || 0) + '</span></span>' : '<span class="muted">None chosen</span>') + '</div>';
      if (n && !n.errors.length) {
        var idx = host.nogIndex() || {}, same = n.nogs.filter(function (g) { return Object.prototype.hasOwnProperty.call(idx, g.name); }).map(function (g) { return g.name; });
        html += '<p class="hsr-ok">Adds ' + plural(n.nogs.length, 'group') + ': ' + esc(core.shortList(n.nogs.map(function (g) { return g.name; }), 5)) + '.' +
          (same.length ? ' ' + esc(core.shortList(same, 4)) + (same.length === 1 ? ' is' : ' are') + ' also in the NOG lookup; the replay uses the hosts from this file.' : '') + '</p>';
      }
      var app = ctx.app && ctx.app !== ALL ? ctx.app : '';
      html += '<div class="hsr-irow"><span class="hsr-ilbl">Applies to</span><span>' + esc((app ? 'Flows to or from application ' + app : 'Every flow') +
        ' in ' + (ctx.vrf && ctx.vrf !== '*' ? 'VRF ' + ctx.vrf : 'every VRF') + (ctx.scope && ctx.scope.text ? ', inside the prefixes ' + ctx.scope.text : '')) +
        '<br><span class="muted">From the inputs on ADM Map. Change the VRF, application or prefixes there to change it.</span></span></div>';
      if (r && !r.errors.length) {
        html += '<label class="hsr-irow"><span class="hsr-ilbl">Name in the list of policies to replay</span><input id="hsr-name" class="hsp-in grow" value="' +
          esc(dialogName(d)) + '" spellcheck="false"></label><p class="muted">Saved in Splunk as a new draft, so you can replay it again later and keep your review choices. It does not replace any saved policy.</p>';
        var unknown = missingNogs(r, n);
        if (unknown.length) {
          var nums = uniq(unknown.map(function (u) { return String(u.n); })), names = uniq(unknown.map(function (u) { return u.name; }));
          html += '<div class="hsp-banner warn">' + esc((nums.length === 1 ? 'Rule ' : 'Rules ') + andList(nums, 6) + (nums.length === 1 ? ' names ' : ' name ') +
            (names.length === 1 ? 'a NOG that is' : 'NOGs that are') + ' not in the NOG lookup or the NOG file: ' + andList(names, 4) + '. ' +
            (names.length === 1 ? 'It matches' : 'They match') + ' no hosts in the replay.') + '</div>';
        }
      }
      if (errs.length) html += '<div class="hsp-merr" role="alert">' + errs.slice(0, 8).map(function (x) { return '<div>' + esc(x) + '</div>'; }).join('') +
        (errs.length > 8 ? '<div>and ' + (errs.length - 8) + ' more</div>' : '') + '</div>';
      if (notes.length) html += '<ul class="hsr-notes">' + notes.slice(0, 6).map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul>';
      html += '<div class="hsp-btns end"><button class="hsp-btn" data-m="cancel">Cancel</button><button class="hsp-btn primary" data-m="save"' +
        (ready ? '' : ' disabled') + '>Save and replay</button></div>';
      var focusId = document.activeElement && box.contains(document.activeElement) ? document.activeElement.getAttribute('data-m') || document.activeElement.id : null;
      box.innerHTML = html;
      if (focusId) {
        var f = box.querySelector('[data-m="' + focusId + '"]') || box.querySelector('#' + focusId);
        if (f) f.focus();
      }
    }

    function uniq(a) { var s = dict(), o = []; a.forEach(function (x) { if (!s[x]) { s[x] = 1; o.push(x); } }); return o; }
    function missingNogs(r, n) {
      var idx = host.nogIndex() || {}, have = dict(), out = [];
      (n && !n.errors.length ? n.nogs : []).forEach(function (g) { have[g.name] = 1; });
      r.rules.forEach(function (x, i) {
        x.sources.concat(x.destinations).forEach(function (name) {
          if (!have[name] && !Object.prototype.hasOwnProperty.call(idx, name)) out.push({ n: i + 1, name: name });
        });
      });
      return out;
    }

    function saveImport() {
      var d = st.dialog;
      if (!d || !d.read || d.read.errors.length || (d.nogs && d.nogs.errors.length)) return;
      var input = d.bg.querySelector('#hsr-name'), name = input ? input.value.trim() : dialogName(d);
      if (!name) { flash('The imported policy needs a name.', 'err'); return; }
      if ((d.names || []).indexOf(name) >= 0) {
        var why = d.bg.querySelector('.hsp-merr') || d.bg.querySelector('.hsp-btns');
        if (why) why.insertAdjacentHTML('beforebegin', '<div class="hsp-merr" role="alert"><div>A saved policy already has the name ' + esc(name) + '. Choose another, such as ' +
          esc(core.uniqueName(name, d.names)) + '.</div></div>');
        return;
      }
      var pol = core.importPolicy(d.read, d.nogs ? d.nogs.nogs : [], { file: d.policyFile + (d.nogFile ? ' + ' + d.nogFile : '') });
      pol.name = name;
      var key = core.importKey(Date.now(), Math.random().toString(36).slice(2));
      var btn = d.bg.querySelector('[data-m="save"]');
      if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
      host.saveImport({ key: key, policy: pol }, function (err, rec) {
        if (err) {
          if (btn) { btn.disabled = false; btn.textContent = 'Save and replay'; }
          var old = d.bg.querySelector('.hsr-saveerr');
          if (old) old.parentNode.removeChild(old);
          var at = d.bg.querySelector('.hsp-btns');
          if (at) at.insertAdjacentHTML('beforebegin', '<div class="hsp-merr hsr-saveerr" role="alert"><div>Could not save the imported policy: ' +
            esc(writeError(err, DRAFTS)) + '.</div></div>');
          return;
        }
        closeDialog();
        st.choice = key;
        st.work = { key: key, version: core.draftVersion(rec), loading: false, policy: core.fromDraftDoc(rec.doc), rec: rec, dirty: false };
        st.versions = [{ version: core.draftVersion(rec), key: key, updated_at: rec.updated_at, updated_by: rec.updated_by, latest: true }];
        loadImports(function () { replay(); });
      });
    }

    // ---------- events ----------

    function onClick(ev) {
      var t = ev.target.closest('[data-act]');
      if (!t || !root.contains(t)) return;
      var act = t.getAttribute('data-act'), cat = t.getAttribute('data-cat'), i = t.getAttribute('data-i');
      switch (act) {
        case 'replay': replay(); return;
        case 'cancel': cancel(); return;
        case 'import': openImportDialog(); return;
        case 'open-scope': st.openScope = true; refreshDraft(); render(); return;
        case 'policy-tab': if (opts.openPolicy) opts.openPolicy(); return;
        case 'save-work': saveWork(); return;
        case 'page':
          var tb = st.tables[cat];
          tb.offset = Math.max(0, tb.offset + (+t.getAttribute('data-d')) * PAGE);
          loadPage(cat);
          return;
        case 'toggle':
          st.tables[cat].open = !st.tables[cat].open;
          if (st.tables[cat].open && !st.tables[cat].rows.length) loadPage(cat); else render();
          return;
        case 'apply-filter': applyFilter(root.querySelector('input[data-f="filter"][data-cat="' + cat + '"]')); return;
        case 'csv': downloadCsv(cat, +t.getAttribute('data-block') || 0); return;
        case 'add': addToDraft(rowOf(cat, i)); return;
        case 'edit': editRule(rowOf(cat, i)); return;
        case 'keep': keepDenied(rowOf(cat, i), true); return;
        case 'unkeep': keepDenied(rowOf(cat, i), false); return;
        default: return;
      }
    }

    function onChange(ev) {
      var t = ev.target, f = t.getAttribute('data-f');
      if (f === 'choice') {
        st.choice = t.value;
        st.res = null;
        if (st.choice !== DRAFT) openImport(st.choice, 0); else { st.work = null; refreshDraft(); render(); }
      } else if (f === 'version') {
        openImport(st.choice, +t.value);
      } else if (f === 'showkept') {
        var tb = st.tables[t.getAttribute('data-cat')];
        tb.showKept = t.checked;
        tb.offset = 0;
        loadPage(t.getAttribute('data-cat'));
      }
    }

    function flash(text, kind) {
      st.msg = { text: text, kind: kind || 'ok' };
      clearTimeout(st.msgTimer);
      st.msgTimer = setTimeout(function () { st.msg = null; var m = root.querySelector('.hsr-msg'); if (m) { m.textContent = ''; m.className = 'hsr-msg hsp-msg'; } }, 9000);
      render();
    }

    // ---------- render ----------

    function choiceOptions(sel) {
      var opt = '<option value="' + DRAFT + '"' + (st.choice === DRAFT ? ' selected' : '') + '>Policy tab: ' +
        esc(st.choice === DRAFT && sel.policy ? sel.name + ' (' + sel.label + ')' : 'the draft for the map\'s inputs') + '</option>';
      (st.imports || []).forEach(function (r) {
        opt += '<option value="' + esc(r._key) + '"' + (st.choice === r._key ? ' selected' : '') + '>Imported: ' + esc(r.name) +
          (r.file ? ' (' + esc(r.file) + ')' : '') + ', version ' + core.draftVersion(r) + ', ' + esc(host.fmtEpoch(r.updated_at)) +
          (r.updated_by ? ' by ' + esc(r.updated_by) : '') + '</option>';
      });
      return opt;
    }

    function statusLine(sel) {
      var run = st.run, res = st.res;
      if (run) {
        var secs = Math.round((Date.now() - run.started) / 1000);
        return '<div class="hsr-status running" role="status"><span class="hsadm-spin" aria-hidden="true"></span>' +
          (run.phase === 'upload' ? 'Writing the compiled policy to Splunk...' : 'Replaying ' + esc(run.sel.name) + ' over ' + esc(run.cov.range) + ': ' +
            run.progress + '%' + (run.scanned ? ', ' + num(run.scanned) + ' events read' : '') + '. ' + fmtDur(secs) + ' so far.') + '</div>';
      }
      if (!res) {
        if (!sel.policy) return '<div class="hsr-status">' + esc(sel.text) + (sel.prompt ? ' <button class="hsp-btn small" data-act="open-scope">Open the VRF policy</button>' : '') + '</div>';
        return '<div class="hsr-status">Press Replay to check every flow in ' + esc(coverageText(sel)) + ' against ' + esc(sel.name) + '.</div>';
      }
      return '<div class="hsr-status">Replayed ' + esc(host.fmtStamp(res.at)) + (res.by ? ' by ' + esc(res.by) : '') + ': ' + esc(res.sel.name) + ' (' + esc(res.sel.label) +
        '). Flows from ' + esc(res.cov.range) + ', ' + esc(res.cov.where) + '. Splunk checked ' + plural(res.checked, 'host pair and port', 'host pairs and ports') +
        ' in ' + fmtDur(res.duration) + '. The Row limit does not apply to a replay.' +
        (res.saveError ? ' <span class="hsp-msg err">' + esc(res.saveError) + '</span>' : '') + '</div>';
    }

    function coverageText(sel) {
      var cov = coverage(sel, getContext());
      return cov.error ? 'the map\'s inputs' : cov.range + ', ' + cov.where;
    }

    function tiles(res) {
      return '<div class="hsr-tiles">' + ORDER.map(function (c) {
        var t = res.totals[c], m = CATS[c];
        return '<div class="hsr-tile ' + m.cls + '"><div class="hsr-tt">' + esc(m.title) + '</div><div class="hsr-tn">' + num(t.pairs) + '</div>' +
          '<div class="muted">host pairs and ports · ' + fmtCount(t.flows) + ' flows · ' + fmtBytes(t.bytes) + '</div><div class="hsr-ts">' + esc(m.sub) +
          (c === 'would_deny' && t.kept ? '. ' + num(t.kept) + ' kept denied after review' : '') + '</div></div>';
      }).join('') + '</div>';
    }

    function endpoint(kind, app, ip, name) {
      kind = first(kind); ip = first(ip);
      var label = kind === 'ip' ? ip : first(app);
      var sub = kind === 'ip' ? 'not in a NOG' : kind === 'netbox' ? ip + ' · NetBox name' : ip;
      return '<div class="hsr-ep"><b>' + esc(label) + '</b><span class="muted">' + esc(sub) + '</span></div>';
    }

    function reviewCell(cat, row, i, sel) {
      var fk = first(row.hs_fk), tok = first(row.hs_rk), rt = tokenRule(tok);
      var kept = (first(row.hs_kept) && !st.unkept[fk]) || st.kept[fk];
      var same = !!target();
      if (st.touched[fk]) {
        var w = sel.policy ? ruleById(sel.policy, st.touched[fk]) : null;
        return '<span class="hsr-done">' + (w ? (rt && rt.id === st.touched[fk] ? 'Rule ' + w.n + ' changed' : 'Added as rule ' + w.n) : 'Changed') +
          '</span><span class="muted">Replay again to update</span>';
      }
      if (cat === 'would_deny' && kept) {
        return '<span class="hsr-kept">Kept denied</span> <button class="hsp-link" data-act="unkeep" data-cat="' + cat + '" data-i="' + i + '">Undo</button>';
      }
      var b = '';
      if (same && tok === core.DEFAULT_TOKEN && cat === 'would_deny') b += '<button class="hsp-btn small" data-act="add" data-cat="' + cat + '" data-i="' + i + '">Add to draft</button>';
      if (same && rt) b += '<button class="hsp-btn small" data-act="edit" data-cat="' + cat + '" data-i="' + i + '">Edit rule</button>';
      if (cat === 'would_deny') b += '<button class="hsp-btn small" data-act="keep" data-cat="' + cat + '" data-i="' + i + '">Keep denied</button>';
      return b;
    }

    function table(cat, sel) {
      var res = st.res, t = st.tables[cat], m = CATS[cat], tot = res.totals[cat];
      if (!t) return '';
      var head = '<div class="hsr-sechead"><h3>' + esc(m.title) + ': ' + num(tot.pairs) + '</h3><span class="muted">' +
        (cat === 'would_deny' ? 'Allowed by the DPU today, denied by this policy. Add a rule if the flow is needed, or keep it denied.'
          : 'Denied by the DPU today, allowed by this policy. Check that each one should be opened.') + '</span>' +
        (cat === 'would_allow' && tot.pairs ? ' <button class="hsp-btn small" data-act="toggle" data-cat="' + cat + '">' + (t.open ? 'Hide' : 'Show ' + num(tot.pairs)) + '</button>' : '') + '</div>';
      if (!tot.pairs) return '<section class="hsr-sec">' + head + '<p class="muted">None.</p></section>';
      if (!t.open) return '<section class="hsr-sec">' + head + '</section>';
      var blocks = Math.max(1, Math.ceil(t.total / BLOCK));
      var csv = blocks === 1 ? '<button class="hsp-btn small" data-act="csv" data-cat="' + cat + '" data-block="0">Download CSV</button>'
        : '<span class="hsr-csv">Download CSV, ' + num(BLOCK) + ' rows a file: ' + Array.apply(null, Array(Math.min(blocks, 40))).map(function (x, b) {
          return '<button class="hsp-link" data-act="csv" data-cat="' + cat + '" data-block="' + b + '">' + num(b * BLOCK + 1) + '-' + num(Math.min(t.total, (b + 1) * BLOCK)) + '</button>';
        }).join(' ') + '</span>';
      var bar = '<div class="hsr-bar"><label class="hsr-filter">Filter <input class="hsp-in" data-f="filter" data-cat="' + cat + '" value="' + esc(t.filter) +
        '" placeholder="Name, address or port" spellcheck="false"></label><button class="hsp-btn small" data-act="apply-filter" data-cat="' + cat + '">Apply</button>' +
        (cat === 'would_deny' && tot.kept ? '<label class="hsp-chk"><input type="checkbox" data-f="showkept" data-cat="' + cat + '"' + (t.showKept ? ' checked' : '') +
          '> Show kept denied (' + num(tot.kept) + ')</label>' : '') + csv + '<span class="hsp-grow"></span>' +
        '<span class="muted">' + (t.total ? num(t.offset + 1) + ' to ' + num(Math.min(t.total, t.offset + t.rows.length)) + ' of ' + num(t.total) : '0 rows') + '</span>' +
        '<button class="hsp-btn small" data-act="page" data-d="-1" data-cat="' + cat + '"' + (t.offset ? '' : ' disabled') + '>Prev</button>' +
        '<button class="hsp-btn small" data-act="page" data-d="1" data-cat="' + cat + '"' + (t.offset + PAGE < t.total ? '' : ' disabled') + '>Next</button></div>';
      var body;
      if (t.error) body = '<tr><td colspan="10" class="hsp-empty">' + esc(t.error) + '</td></tr>';
      else if (t.loading && !t.rows.length) body = '<tr><td colspan="10" class="hsp-empty">Loading...</td></tr>';
      else if (!t.rows.length) body = '<tr><td colspan="10" class="hsp-empty">No rows' + (t.filter ? ' match the filter' : '') + '.</td></tr>';
      else {
        body = t.rows.map(function (r, i) {
          var tok = first(r.hs_rk), rt = tokenRule(tok), rr = rt ? ruleById(res.policy, rt.id) : null;
          var pk = core.flowPortKey(first(r.proto), first(r.server_port));
          var decided = tok === core.DEFAULT_TOKEN ? '<b>Default deny</b>' + (!pk ? '<span class="muted">Only an all-traffic rule allows a protocol without ports</span>' : '')
            : '<b>Rule ' + (rt ? rt.n : +tok) + ': ' + esc(rt ? rt.action : '') + '</b>' + (rr && rr.r.description ? '<span class="muted">' + esc(rr.r.description) + '</span>' : '');
          var pol = list(r.policy), today = cat === 'would_deny' ? 'Allowed' : 'Denied';
          return '<tr><td>' + endpoint(r.client_kind, r.client_app, r.client, r.client_name) + '</td><td>' + endpoint(r.server_kind, r.server_app, r.server, r.server_name) +
            '</td><td class="hsr-port">' + esc(portText(r)) + '</td><td class="num">' + num(first(r.flows)) + '</td><td class="num">' + fmtBytes(first(r.bytes)) +
            '</td><td>' + fmtDay(first(r.first_seen)) + '</td><td>' + fmtDay(first(r.last_seen)) + '</td><td class="hsr-dec">' + decided + '</td>' +
            '<td class="hsr-today"><b>' + today + '</b><span class="muted">' + esc(pol.length ? pol.join(', ') : first(r.seen) === 'syslog only' ? 'policy log only' : 'flow record only') +
            '</span></td><td class="hsr-review">' + reviewCell(cat, r, i, sel) + '</td></tr>';
        }).join('');
      }
      return '<section class="hsr-sec">' + head + bar + '<div class="hsp-tablewrap"><table class="hsp-table hsr-table"><thead><tr><th>Consumer</th><th>Provider</th>' +
        '<th>Protocol and port</th><th class="num">Flows</th><th class="num">Bytes</th><th>First seen</th><th>Last seen</th><th>Decided by</th><th>Today</th>' +
        '<th>Review</th></tr></thead><tbody>' + body + '</tbody></table></div></section>';
    }

    function render() {
      if (!st.visible) return;
      var sel = selected(), res = st.res;
      // The Policy tab tells this tab when its draft has loaded; this looks again in case that news came first.
      if (sel.wait && st.choice === DRAFT && !st.waitTimer) {
        st.waitTimer = setTimeout(function () { st.waitTimer = null; if (st.visible && !st.run) { refreshDraft(); render(); } }, 1000);
      }
      var fk = document.activeElement && root.contains(document.activeElement) ? document.activeElement.getAttribute('data-act') || document.activeElement.getAttribute('data-f') : null;
      var vsel = st.choice !== DRAFT && st.versions.length > 1 ? '<label class="hsp-ver">Version <select class="hsp-in" data-f="version">' + st.versions.map(function (v) {
        return '<option value="' + v.version + '"' + (st.work && st.work.version === v.version ? ' selected' : '') + '>' + v.version + (v.latest ? ' (latest)' : '') +
          ' · ' + esc(host.fmtEpoch(v.updated_at)) + '</option>';
      }).join('') + '</select></label>' : '';
      var html = '<div class="hsp-head hsr-head"><div class="hsp-bar"><label class="hsr-choice">Policy to replay <select class="hsp-in" data-f="choice"' +
        (st.run ? ' disabled' : '') + '>' + choiceOptions(sel) + '</select></label>' + vsel +
        '<button class="hsp-btn" data-act="import"' + (st.run ? ' disabled' : '') + '>Import policy file</button>' +
        (st.run ? '<button class="hsp-btn" data-act="cancel">Cancel</button>' : '<button class="hsp-btn primary" data-act="replay"' + (sel.policy ? '' : ' disabled') + '>Replay</button>') +
        '<span class="hsp-grow"></span><span class="hsr-msg hsp-msg ' + (st.msg ? esc(st.msg.kind) : '') + '" role="status">' + (st.msg ? esc(st.msg.text) : '') + '</span></div>' +
        statusLine(sel) +
        '<div class="muted hsr-how">One policy at a time. The first rule that matches decides, and a flow that no rule allows is denied. Today means what the DPU did, ' +
        'from its policy logs and flow records.</div>' +
        (st.importsErr ? '<div class="hsp-banner err">' + esc(st.importsErr) + '</div>' : '') +
        (sel.policy && sel.dirty ? '<div class="hsp-banner info">Unsaved changes to ' + esc(sel.name) + '. ' +
          (res && res.sel.key === sel.key && res.hash === core.replayHash(sel.policy) ? 'The results below include them.' : 'Replay again to see their effect.') +
          ' <button class="hsp-btn small" data-act="save-work">Save as new version</button>' +
          (sel.kind === 'draft' ? ' <button class="hsp-btn small" data-act="policy-tab">Open the Policy tab</button>' : '') + '</div>' : '') +
        '</div>';
      if (res) {
        if (res.unknown && res.unknown.length) {
          html += '<div class="hsp-banner warn">' + esc(core.shortList(res.unknown, 5)) + (res.unknown.length === 1 ? ' is' : ' are') +
            ' not in the NOG lookup or the policy, so ' + (res.unknown.length === 1 ? 'it matches' : 'they match') + ' no hosts in this replay.</div>';
        }
        html += tiles(res) + table('would_deny', sel) + table('would_allow', sel);
        if (res.unused.length) {
          html += '<p class="muted hsr-unused">Rules that matched no flows in this replay: ' + esc(core.shortList(res.unused.map(function (n) { return 'rule ' + n; }), 8)) +
            '. The Policy tab marks them.</p>';
        }
      }
      root.innerHTML = html;
      if (fk) {
        var f = root.querySelector('[data-act="' + fk + '"]') || root.querySelector('[data-f="' + fk + '"]');
        if (f && !f.disabled) f.focus();
      }
    }

    return {
      show: function () {
        st.visible = true;
        root.style.display = '';
        refreshDraft();
        if (!st.imports) loadImports(); else render();
      },
      hide: function () { st.visible = false; root.style.display = 'none'; closeDialog(); },
      // Replay again, from the Policy tab: the Policy tab's draft as it is now.
      replayDraft: function () {
        if (st.run) return;
        st.choice = DRAFT;
        st.work = null;
        refreshDraft();
        render();
        replay();
      },
      // The map's inputs or rows changed.
      update: function () { st.draft = null; if (st.visible) { refreshDraft(); render(); } },
      busy: function () { return !!st.run; }
    };
  }

  return { create: create };
});
