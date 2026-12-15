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

// Hypershield ADM policy builder: the Policy tab on ADM Map.
// Turns the map's dependencies for one application, or with All applications every dependency in the map's VRF and
// prefixes, into ordered allow rules that reference network object
// groups (NOGs) by name, lets you edit them, keeps drafts in the KV store (collection hs_adm_policy_drafts),
// and downloads the Hypershield 10.0 REST body for POST /api/hs/v1/policies as YAML or JSON, the proposed
// NOGs for hosts outside any NOG, the rules as CSV, and a PDF report with the map and the policy.
// The dependency id is relative to this module, as require.js resolves ids inside define(), so it loads from
// the same folder as this file: the versioned one or the plain one (see policyModuleId in hs_adm_map.js).
define(['./hs_adm_policy_core', './hs_adm_pdf'], function (core, pdf) {
  'use strict';

  var COLLECTION = 'hs_adm_policy_drafts';
  var NOG_QUERY = '| inputlookup hs_nog_members | eval m=vrf."|".cidr ' +
    '| stats values(m) AS members values(namespace) AS namespaces BY nog';
  var ALL = '__all__';
  var CHECKS_SHOWN = 6;
  var NBSP = String.fromCharCode(160);   // keeps "TCP : 443 (HTTPS)" on one line in the PDF

  var I = {
    up: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 10l4-4 4 4"/></svg>',
    down: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 6l4 4 4-4"/></svg>',
    edit: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M11.2 2.6l2.2 2.2-7.6 7.6-3 .8.8-3z"/></svg>',
    copy: '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="7.5" height="7.5" rx="1.4"/><path d="M3 10.5V4.2C3 3.5 3.5 3 4.2 3h6.3"/></svg>',
    del: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 4.5h10M6.4 4.5V3h3.2v1.5M4.6 4.5l.7 8.5h5.4l.7-8.5"/></svg>',
    nog: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.8l5.4 3v6.4L8 14.2l-5.4-3V4.8zM2.6 4.8L8 7.8l5.4-3M8 7.8v6.4"/></svg>'
  };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function num(n) { return (+n || 0).toLocaleString('en-US'); }
  function fmtBytes(b) {
    var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0;
    b = +b || 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1) : b) + ' ' + u[i];
  }
  function fmtEpoch(sec) {
    if (!sec) return '';
    var d = new Date(sec * 1000);
    function p(x) { return (x < 10 ? '0' : '') + x; }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  // Local time with its offset from UTC, as "2026-12-15 12:20 UTC-08:00": the replay's own time range is written in
  // Splunk's time zone, so a time next to it says which zone it is in.
  function fmtStamp(sec) {
    if (!sec) return '';
    var d = new Date(sec * 1000), off = -d.getTimezoneOffset(), sign = off < 0 ? '-' : '+';
    function p(x) { return (x < 10 ? '0' : '') + x; }
    off = Math.abs(off);
    return fmtEpoch(sec) + ' UTC' + sign + p(Math.floor(off / 60)) + ':' + p(off % 60);
  }
  function errText(err) {
    var d = err && err.data, m = d && d.messages && d.messages[0];
    if (m && m.text) return m.text;
    if (err && err.status) return 'HTTP ' + err.status;
    return String(err && err.message || err);
  }
  function clone(x) { return JSON.parse(JSON.stringify(x)); }
  // Maps keyed by names from the data (NOG names, rule ids): no prototype, so "constructor" is an ordinary key.
  function dict() { return Object.create(null); }

  function create(opts) {
    var mvc = opts.mvc, root = opts.container, getContext = opts.getContext;
    var service = mvc.createService({ owner: 'nobody', app: opts.app || 'hypershield_adm' });
    var st = {
      visible: false, stale: true,
      cur: null,          // { key, kind, app, vrf, scopeKey, label, policy, record, dirty, loaded, loading, kvError }
      prompt: null,       // with All applications, the VRF policy offered until you press its button
      scopeOn: dict(),    // draft keys of the VRF policies you opened on this page
      cache: dict(),      // draft key -> cur, so switching application keeps unsaved edits
      nog: { state: 'idle', index: dict(), names: [], error: '' },
      collection: 'unknown', // ok | missing | unknown: whether the drafts collection exists
      user: '', userAsked: false,
      view: 'grouped', sel: dict(), selKey: null, expanded: dict(), showYaml: false, showAllChecks: false,
      ctx: null, derived: null, checks: null, uncov: [],
      msg: null, msgTimer: null, edit: null, modal: null, inerted: [], opener: null, flashId: null, saving: false,
      edTarget: null      // the policy the rule editor changes when the Replay tab opens it: { policy, onSave }
    };

    root.classList.add('hsp');
    root.addEventListener('click', onClick);
    root.addEventListener('change', onChange);
    // A field commits on change, which fires as the pointer goes down on a button. Re-rendering then would
    // replace that button before its click lands, so the render waits until the click is done.
    root.addEventListener('mousedown', function () { st.pointerDown = true; }, true);
    document.addEventListener('mouseup', function () {
      if (!st.pointerDown) return;
      st.pointerDown = false;
      setTimeout(function () { if (st.pendingRender) render(); }, 0);
    }, true);
    window.addEventListener('beforeunload', function (ev) {
      if (hasUnsaved()) { ev.preventDefault(); ev.returnValue = ''; }
    });

    // ---------- data ----------

    function loadUser() {
      st.userAsked = true;
      service.get('/services/authentication/current-context', { output_mode: 'json' }, function (err, resp) {
        var e = !err && resp && resp.data && resp.data.entry && resp.data.entry[0];
        st.user = (e && e.content && e.content.username) || '';
      });
    }

    function loadNogs() {
      st.nog.state = 'loading';
      service.oneshotSearch(NOG_QUERY, { output_mode: 'json', count: 0 }, function (err, res) {
        if (err) {
          st.nog.state = 'error';
          st.nog.error = errText(err);
          st.nog.index = dict();
        } else {
          st.nog.state = 'ok';
          st.nog.index = core.buildNogIndex((res && res.results) || []);
        }
        st.nog.names = Object.keys(st.nog.index).sort();
        // The map names its groups of hosts outside NOGs as this tab does, so it redraws with the lookup's names.
        if (opts.onNogs) opts.onNogs();
        // Hidden, carry on loading the draft, so that Policy YAML on the map can make the file at once.
        if (st.visible) refresh(); else current(false);
        if (opts.onState) opts.onState();
      });
    }

    // The NOG lookup for the checks: null when it could not be read, so checks that need it are skipped.
    function refIndex() { return st.nog.state === 'error' ? null : st.nog.index; }

    // A missing collection answers a draft read with 404, the same as "no draft yet", so ask once directly.
    function checkCollection() {
      st.collection = 'checking';
      service.get('storage/collections/config/' + COLLECTION, { output_mode: 'json' }, function (err) {
        st.collection = err && err.status === 404 ? 'missing' : 'ok';
        if (st.collection === 'missing' && st.visible && st.cur) render();
      });
    }

    function kv(method, key, body, cb) {
      var path = 'storage/collections/data/' + COLLECTION + (key ? '/' + encodeURIComponent(key) : '');
      service.request(path, method, {}, {}, body == null ? undefined : JSON.stringify(body),
        { 'Content-Type': 'application/json' }, function (err, resp) { cb(err, resp && resp.data); });
    }
    // The record with this key, or null. A query rather than a read by key: a missing key is then an empty answer,
    // not an HTTP 404 that Splunk Web logs as a console error.
    function kvFind(key, cb) {
      service.request('storage/collections/data/' + COLLECTION, 'GET', { query: JSON.stringify({ _key: key }), limit: 1, output_mode: 'json' },
        {}, undefined, {}, function (err, resp) {
          var list = resp && resp.data;
          cb(err, err ? null : (Array.isArray(list) && list.length ? list[0] : null));
        });
    }

    // Records that match a KV store query (a plain object), with the given fields, sort and limit.
    function kvQuery(query, params, cb) {
      var q = { query: JSON.stringify(query), output_mode: 'json' };
      Object.keys(params || {}).forEach(function (k) { q[k] = params[k]; });
      service.request('storage/collections/data/' + COLLECTION, 'GET', q, {}, undefined, {}, function (err, resp) {
        var list = resp && resp.data;
        cb(err, err ? null : (Array.isArray(list) ? list : []));
      });
    }
    function kvDeleteWhere(query, cb) {
      service.request('storage/collections/data/' + COLLECTION, 'DELETE', { query: JSON.stringify(query) }, {}, undefined, {},
        function (err) { cb(err); });
    }

    // The fields a draft record keeps. A record read back also carries _user, which is not written again.
    var REC_FIELDS = ['app', 'vrf', 'name', 'namespace', 'created_by', 'created_at', 'updated_by', 'updated_at', 'earliest', 'latest',
      'doc', 'kind', 'scope_key', 'scope', 'file'];
    function copyRecord(rec, key, version) {
      var o = { _key: key };
      REC_FIELDS.forEach(function (f) { if (rec[f] != null) o[f] = rec[f]; });
      o.draft = rec.draft || keyOfDraft(rec._key);
      o.version = version;
      return o;
    }
    // The draft key of a record: its own key, or for an older version the key before "~".
    function keyOfDraft(key) { var i = String(key).indexOf('~'); return i >= 0 ? String(key).slice(0, i) : String(key); }

    // The saved versions of cur's draft, newest first: [{ version, key, updated_at, updated_by, latest }].
    // The latest is the record under the draft key; older ones carry draft = that key.
    function loadVersions(cur) {
      var latest = cur.latest;
      if (!latest) { cur.versions = []; return; }
      var top = { version: core.draftVersion(latest), key: cur.key, updated_at: latest.updated_at, updated_by: latest.updated_by, latest: true };
      cur.versions = [top];
      cur.versionsError = '';
      kvQuery({ draft: cur.key }, { fields: '_key,version,updated_at,updated_by', sort: 'version:-1', limit: 1000 }, function (err, list) {
        if (cur.latest !== latest) return;    // saved or reloaded meanwhile: a newer listing follows
        if (err) {
          cur.versionsError = 'Older versions could not be listed (' + errText(err) + ').';
        } else {
          var seen = dict();
          seen[top.version] = 1;
          list.forEach(function (r) {
            var v = core.draftVersion(r);
            if (r._key === cur.key || seen[v] || r._key !== core.versionKey(cur.key, v)) return;
            seen[v] = 1;
            cur.versions.push({ version: v, key: r._key, updated_at: r.updated_at, updated_by: r.updated_by, latest: false });
          });
          cur.versions.sort(function (a, b) { return b.version - a.version; });
        }
        if (st.visible && st.cur === cur) render();
      });
    }

    function loadDraft(cur) {
      cur.loading = true;
      kvFind(cur.key, function (err, data) {
        cur.loading = false;
        cur.loaded = true;
        cur.viewing = 0;
        cur.latest = null;
        cur.versions = [];
        if ((err && err.status === 404) || (!err && !data)) {
          cur.record = null;
        } else if (err) {
          cur.record = null;
          cur.kvError = 'Drafts are unavailable (' + errText(err) + '). Check that the KV store is running.';
        } else if (String(data.vrf || '*') !== String(cur.vrf || '*') || (cur.kind === 'scope'
          ? data.kind !== 'scope' || data.scope_key !== cur.scopeKey : data.kind === 'scope' || data.app !== cur.app)) {
          cur.record = null;
          cur.kvError = 'The saved record under this draft key is for ' + (data.kind === 'scope' ? 'the prefixes ' + (data.scope || data.scope_key) :
            'application ' + data.app) + ', VRF ' + data.vrf + ', so it was not opened. Saving asks before it replaces that record.';
        } else {
          cur.record = data;
          cur.latest = data;
          try {
            cur.policy = core.fromDraftDoc(data.doc);
          } catch (e) {
            cur.policy = null;
            cur.kvError = 'The saved draft could not be read (' + e.message + '). Saving replaces it.';
          }
          loadVersions(cur);
        }
        if (!cur.kvError) loadReplay(cur);
        if (st.visible && (st.cur === cur || st.prompt === cur)) refresh();
        if (opts.onState) opts.onState();
      });
    }

    // Opens one saved version: the latest (read again, in case someone saved since) or an older, read-only one.
    function openVersion(cur, n) {
      var v = null;
      (cur.versions || []).forEach(function (x) { if (x.version === n) v = x; });
      if (!v) return;
      if (cur.dirty && !window.confirm('Drop your unsaved changes and open version ' + n + '?')) { render(); return; }
      st.sel = dict();
      if (v.latest) {
        cur.dirty = false;
        cur.kvError = '';
        loadDraft(cur);
        render();
        return;
      }
      kvFind(v.key, function (err, rec) {
        if (st.cur !== cur) return;
        if (err || !rec) {
          flash(err ? 'Could not open version ' + n + ': ' + errText(err) + '.' : 'Version ' + n + ' is no longer saved.', 'err');
          loadVersions(cur);
          return;
        }
        var pol;
        try { pol = core.fromDraftDoc(rec.doc); } catch (e) { flash('Version ' + n + ' could not be read (' + e.message + ').', 'err'); return; }
        cur.policy = pol;
        cur.record = rec;
        cur.viewing = n;
        cur.dirty = false;
        loadReplay(cur);
        flash('Opened version ' + n + '. Older versions are read-only: Save as new version keeps your changes as the latest.', 'ok');
      });
    }

    // What the tab builds for: the application picked on the map, or with All applications every dependency in the
    // map's VRF and prefixes (a VRF policy, one draft per VRF and prefix set).
    function subject(ctx) {
      if (ctx.app && ctx.app !== ALL) return { kind: 'app', app: ctx.app, key: core.draftKey(ctx.app, ctx.vrf), label: ctx.app };
      var sc = ctx.scope || null;
      return { kind: 'scope', app: '', key: core.scopeDraftKey(ctx.vrf, sc), scopeKey: core.scopeKeyOf(sc), base: core.scopeBase(ctx.vrf, sc),
        label: 'VRF ' + (ctx.vrf && ctx.vrf !== '*' ? ctx.vrf : 'all') + (sc && sc.text ? ', ' + sc.text : '') };
    }

    function derive(includeDenied) {
      var ctx = st.ctx, s = subject(ctx);
      return core.deriveRules(ctx.rows, { app: s.app, scope: ctx.scope, base: s.base, vrf: ctx.vrf, appMap: ctx.appMap,
        includeDenied: includeDenied, knownNames: st.nog.index });
    }

    // A policy built from the current map data. Keeps the name, namespace, labels and denied setting of prev.
    function fresh(prev) {
      var ctx = st.ctx, s = subject(ctx);
      var p = core.newPolicy({
        kind: s.kind, app: s.app, base: s.base, vrf: ctx.vrf, earliest: ctx.earliest, latest: ctx.latest, from: ctx.from, to: ctx.to,
        truncated: ctx.truncated, rowLimit: ctx.rowLimit, includeDenied: prev ? prev.includeDenied : false, scope: ctx.scope
      });
      if (prev) { p.name = prev.name; p.namespace = prev.namespace; p.labels = clone(prev.labels); }
      var d = st.derived && st.derived.includeDenied === p.includeDenied ? st.derived : derive(p.includeDenied);
      p.rules = clone(d.rules);
      p.nogs = clone(d.nogs);
      p.source.stats = d.stats;
      return p;
    }

    // The draft of the map's current application and VRF. Returns { cur, ready } once its rules are built, or
    // { text } with the reason it cannot be yet: final when only another search or application helps, keep when
    // the tab keeps its current draft meanwhile. Loads the NOG lookup and the draft in the background, so it also
    // runs while the tab is hidden; build: false skips building the rules.
    function current(build) {
      var ctx = st.ctx = getContext();
      if (!st.userAsked) loadUser();
      if (st.nog.state === 'idle') loadNogs();
      if (st.collection === 'unknown') checkCollection();
      if (ctx.block) {
        return { final: true, text: 'The map is not searching: ' + ctx.block + ' The rules are built from the map, so fix the inputs above the map first.' };
      }
      if (ctx.loading) return { text: 'Waiting for the map search to finish...' };
      if (ctx.failed) {
        return { final: true, text: 'The map search failed' + (ctx.error ? ' (' + ctx.error + ')' : '') + '. Rules are built from the map data, ' +
          'so this tab waits for a search that succeeds. Change the time range or the inputs to run it again.' };
      }
      var subj = subject(ctx), key = subj.key;
      var cur = st.cache[key];
      if (!cur) {
        cur = st.cache[key] = { key: key, kind: subj.kind, app: subj.app, vrf: ctx.vrf, scopeKey: subj.scopeKey || '', label: subj.label,
          policy: null, record: null, dirty: false, loaded: false, loading: false, kvError: '',
          latest: null, versions: [], viewing: 0, versionsError: '' };
      }
      // With All applications the tab offers the VRF policy first. Its draft loads meanwhile, so the button can say
      // whether it opens a saved one.
      if (subj.kind === 'scope' && !st.scopeOn[key]) {
        if (!cur.loaded && !cur.loading) loadDraft(cur);
        return { final: true, prompt: cur };
      }
      if (st.nog.state === 'loading') return { keep: true, text: 'Loading network object groups...' };
      // A draft that could not be read is read again when you come back to it, in case the KV store is back. Not
      // while the tab is hidden, where every map update would read it again.
      if (st.visible && st.cur !== cur) retryFailed(cur);
      if (!cur.loaded) {
        if (!cur.loading) loadDraft(cur);
        return { cur: cur, text: 'Loading the saved draft...' };
      }
      if (!build) return { cur: cur };
      var inc = cur.policy ? cur.policy.includeDenied : false;
      st.derived = derive(inc);
      st.derived.includeDenied = inc;
      // Nothing saved and nothing edited: the rules follow the map data.
      var rebuilt = !cur.policy || (!cur.record && !cur.dirty);
      if (rebuilt) cur.policy = fresh(cur.policy);
      return { cur: cur, ready: true, rebuilt: rebuilt };
    }

    function retryFailed(cur) {
      if (cur.loaded && cur.kvError && !cur.dirty && !cur.loading) { cur.loaded = false; cur.kvError = ''; }
    }

    function refresh() {
      st.stale = false;
      var r = current(true);
      if (r.final) st.pendingExport = null;
      st.prompt = r.prompt || null;
      if (r.prompt) { st.cur = null; return promptNotice(r.prompt); }
      if (r.cur) {
        st.cur = r.cur;
        // Rule ids repeat across applications and rebuilds, so a selection only lasts while the draft stays the same.
        if (st.selKey !== r.cur.key) { st.sel = dict(); st.expanded = dict(); st.selKey = r.cur.key; }
      } else if (!r.keep) {
        st.cur = null;
      }
      if (!r.ready) return notice(r.text);
      if (r.rebuilt) st.sel = dict();
      render();
    }

    // Policy YAML on the map. The file is made inside the click when the draft is loaded, because browsers can block
    // a download that starts later. Otherwise the tab points to its Download YAML button once the rules are shown.
    function downloadYaml() {
      openScope();
      var r = current(true);
      // A draft that could not be read is not replaced by fresh rules without a word: the tab shows why first.
      if (r.ready && !r.cur.kvError) {
        st.cur = r.cur;
        var p = r.cur.policy;
        st.checks = core.validate(p, { nogIndex: refIndex(), truncated: !!(p.source && p.source.truncated) });
        exportPolicy('yaml');
      } else if (!r.final) {
        st.pendingExport = 'yaml';
      }
    }

    // Policy YAML or PDF report on the map with All applications: you asked for the VRF policy, so it opens.
    function openScope() {
      var s = subject(getContext());
      if (s.kind === 'scope') st.scopeOn[s.key] = true;
    }

    function hasUnsaved() {
      return Object.keys(st.cache).some(function (k) { return st.cache[k].dirty; });
    }
    function markDirty() { if (st.cur) st.cur.dirty = true; }

    function flash(text, kind, later) {
      st.msg = { text: text, kind: kind || 'ok' };
      clearTimeout(st.msgTimer);
      st.msgTimer = setTimeout(function () {
        st.msg = null;
        var m = root.querySelector('.hsp-msg');
        if (m) { m.textContent = ''; m.className = 'hsp-msg'; }
      }, 8000);
      if (later) scheduleRender(); else render();
    }

    // ---------- drafts ----------

    // The record for a draft as it is now: under the draft key, as version n. top is the highest version number the
    // draft has used, kept so that a deleted latest version's number is not used again. cur is the Policy tab's draft,
    // or from the Replay tab an imported policy: { key, kind, app, vrf, scopeKey, policy }.
    function draftRecord(cur, existing, n, top) {
      var now = Math.floor(Date.now() / 1000), p = cur.policy;
      var rec = {
        _key: cur.key, draft: cur.key, version: n, max_version: Math.max(n, top || 0), app: cur.app, vrf: cur.vrf || '*', name: p.name, namespace: p.namespace,
        created_by: existing ? existing.created_by : st.user, created_at: existing ? existing.created_at : now,
        updated_by: st.user, updated_at: now,
        earliest: p.source.earliest || '', latest: p.source.latest || '',
        doc: JSON.stringify(core.toDraftDoc(p))
      };
      if (cur.kind === 'scope') {
        rec.kind = 'scope';
        rec.scope_key = cur.scopeKey;
        rec.scope = (p.source.scope && p.source.scope.text) || 'every prefix';
      } else if (cur.kind === 'import') {
        rec.kind = 'import';
        rec.file = p.source.file || '';
      }
      return rec;
    }

    function saveFailed(err) {
      st.saving = false;
      var why = err.status === 404 ? ' The ' + COLLECTION + ' collection was not found. Restart Splunk if the app was just installed or upgraded.' :
        err.status === 403 ? ' Saving needs write access to the ' + COLLECTION + ' collection (roles admin, power or sc_admin).' : '';
      flash('Could not save: ' + errText(err) + '.' + why, 'err');
    }

    function saved(cur, rec, text) {
      var prev = cur.replay && cur.replay.data;
      st.saving = false;
      cur.record = rec;
      cur.latest = rec;
      cur.viewing = 0;
      cur.dirty = false;
      cur.kvError = '';
      loadVersions(cur);
      carryReplay(cur, prev, core.draftVersion(rec));
      flash(text, 'ok');
    }
    // A replay of unsaved changes holds for the version they are saved as, when its rules and NOGs are the same. Until
    // then it is kept only on this page (replaySaved).
    function carryReplay(cur, prev, version) {
      if (!prev || prev.rec.hash !== core.replayHash(cur.policy)) { loadReplay(cur); return; }
      var copy = {};
      Object.keys(prev.rec).forEach(function (k) { if (k !== '_user' && k !== 'unsaved') copy[k] = prev.rec[k]; });
      copy._key = 'r.' + cur.key + '~' + version;
      copy.version = version;
      service.request('storage/collections/data/' + REPLAYS + '/batch_save', 'POST', {}, {}, JSON.stringify([copy]),
        { 'Content-Type': 'application/json' }, function () { loadReplay(cur); });
    }

    // Save draft: writes over the latest version. Older versions are read-only, so on one of them it saves a new version.
    function save() {
      var cur = st.cur;
      if (!cur || st.saving) return;
      if (cur.viewing) { saveAsNew(); return; }
      st.saving = true;
      render();
      kvFind(cur.key, function (err, existing) {
        if (err && err.status !== 404) { st.saving = false; flash('Could not save: ' + errText(err) + '.', 'err'); return; }
        if (err) existing = null;
        if (existing && (!cur.latest || existing.updated_at !== cur.latest.updated_at)) {
          var who = existing.updated_by || 'Someone';
          if (!window.confirm(who + ' saved this draft at ' + fmtEpoch(existing.updated_at) + ', after you opened it. Replace that version with yours?')) {
            st.saving = false;
            render();
            return;
          }
        }
        var n = existing ? core.draftVersion(existing) : 1, rec = draftRecord(cur, existing, n, existing ? core.topVersion(existing) : 1);
        kv('POST', 'batch_save', [rec], function (err2) {
          if (err2) { saveFailed(err2); return; }
          saved(cur, rec, n > 1 ? 'Draft saved as version ' + n + '.' : 'Draft saved.');
        });
      });
    }

    // Saves cur.policy as the next version of draft cur.key: the latest version stays as it is, read-only, under
    // <draft key>~<n>, and this one becomes version n + 1, the latest. Someone else's newer save is kept the same way,
    // so nothing is replaced. cb(err, rec, message).
    function saveVersionFor(cur, cb) {
      kvFind(cur.key, function (err, existing) {
        if (err && err.status !== 404) { cb(err); return; }
        if (err) existing = null;
        var v = existing ? core.draftVersion(existing) : 0, next = existing ? core.topVersion(existing) + 1 : 1, recs = [];
        if (existing) recs.push(copyRecord(existing, core.versionKey(cur.key, v), v));
        var rec = draftRecord(cur, existing, next, next);
        recs.push(rec);
        kv('POST', 'batch_save', recs, function (err2) {
          if (err2) { cb(err2); return; }
          cb(null, rec, existing ? 'Saved as version ' + next + '. Version ' + v + ' is kept, read-only.' : 'Draft saved.');
        });
      });
    }

    function saveAsNew() {
      var cur = st.cur;
      if (!cur || st.saving) return;
      st.saving = true;
      render();
      saveVersionFor(cur, function (err, rec, text) {
        if (err) { saveFailed(err); return; }
        saved(cur, rec, text);
      });
    }

    // Discard changes (nothing saved yet), or Delete. Delete removes the version you have open; with two or more
    // versions a dialog offers that (selected) or all of them.
    function discard() {
      var cur = st.cur;
      if (!cur.latest) {
        if (cur.dirty && !window.confirm('Drop your changes and rebuild the rules from the map?')) return;
        cur.dirty = false;
        cur.policy = fresh(cur.policy);
        st.sel = dict();
        flash('Changes dropped. The rules follow the map again.', 'ok');
        return;
      }
      if ((cur.versions || []).length > 1) { openDeleteDialog(cur); return; }
      if (!window.confirm('Delete the saved draft for ' + cur.label + ' and rebuild the rules from the map? It is deleted for every user.')) return;
      deleteAll(cur);
    }

    // Every version of the draft. Older versions carry draft = the draft key; the latest is also deleted by its key,
    // because a draft saved before 1.3 has no draft field.
    function deleteAll(cur) {
      kvDeleteWhere({ draft: cur.key }, function (err) {
        if (err && err.status !== 404) { flash('Could not delete the draft: ' + errText(err) + '.', 'err'); return; }
        kv('DELETE', cur.key, null, function (err2) {
          if (err2 && err2.status !== 404) { flash('Could not delete the draft: ' + errText(err2) + '.', 'err'); return; }
          cur.record = null;
          cur.latest = null;
          cur.versions = [];
          cur.viewing = 0;
          cur.dirty = false;
          cur.policy = fresh(cur.policy);
          st.sel = dict();
          loadReplay(cur);
          flash('Draft deleted. The rules follow the map again.', 'ok');
        });
      });
    }

    // One version. An older one is removed by its key. For the latest, the newest older version takes its place under
    // the draft key, with its own number; max_version keeps the deleted number from being used again.
    function deleteOne(cur, n) {
      var latestN = core.draftVersion(cur.latest);
      var older = (cur.versions || []).filter(function (v) { return !v.latest; });
      function done(text) {
        cur.dirty = false;
        cur.kvError = '';
        st.sel = dict();
        loadDraft(cur);
        flash(text, 'ok');
      }
      if (n !== latestN) {
        kv('DELETE', core.versionKey(cur.key, n), null, function (err) {
          if (err && err.status !== 404) { flash('Could not delete version ' + n + ': ' + errText(err) + '.', 'err'); return; }
          done('Version ' + n + ' deleted.');
        });
        return;
      }
      if (!older.length) { deleteAll(cur); return; }
      var prev = older[0].version;
      kvFind(cur.key, function (err, existing) {
        if (err || !existing) { flash('Could not delete version ' + n + ': ' + (err ? errText(err) : 'it is no longer saved') + '.', 'err'); loadVersions(cur); return; }
        if (existing.updated_at !== cur.latest.updated_at) {
          flash((existing.updated_by || 'Someone') + ' saved this draft at ' + fmtEpoch(existing.updated_at) + ', after you opened it, so nothing was deleted. ' +
            'Open the latest version to see it.', 'err');
          return;
        }
        kvFind(core.versionKey(cur.key, prev), function (err2, rec) {
          if (err2 || !rec) { flash('Could not delete version ' + n + ': version ' + prev + ' could not be read.', 'err'); loadVersions(cur); return; }
          var promoted = copyRecord(rec, cur.key, prev);
          promoted.max_version = core.topVersion(existing);
          kv('POST', 'batch_save', [promoted], function (err3) {
            if (err3) { flash('Could not delete version ' + n + ': ' + errText(err3) + '.', 'err'); return; }
            // The copy under the draft key is now version prev; its old key goes. Should that fail, the list shows prev once.
            kv('DELETE', core.versionKey(cur.key, prev), null, function () {
              done('Version ' + n + ' deleted. Version ' + prev + ' is the latest.');
            });
          });
        });
      });
    }

    function openDeleteDialog(cur) {
      if (st.modal) return;
      var n = cur.viewing || core.draftVersion(cur.latest), list = cur.versions || [], isLatest = !cur.viewing;
      var older = list.filter(function (v) { return !v.latest; });
      st.opener = document.activeElement;
      var bg = document.createElement('div');
      bg.className = 'hsp-modal-bg';
      bg.innerHTML =
        '<div class="hsp-modal narrow" role="dialog" aria-modal="true" aria-labelledby="hsp-dt">' +
        '<h3 id="hsp-dt">Delete a saved version</h3>' +
        '<p>The draft for ' + esc(cur.label) + ' has ' + list.length + ' saved versions. You have version ' + n + ' open.</p>' +
        '<label class="hsp-opt"><input type="radio" name="hsp-del" value="one" checked><span><b>This version (version ' + n + ')</b>' +
        '<span class="muted">The other versions stay.' + (isLatest && older.length ? ' Version ' + older[0].version + ' becomes the latest.' : '') + '</span></span></label>' +
        '<label class="hsp-opt"><input type="radio" name="hsp-del" value="all"><span><b>All ' + list.length + ' versions</b>' +
        '<span class="muted">The draft is deleted for every user, and the rules follow the map again.</span></span></label>' +
        (cur.dirty ? '<p class="muted">Your unsaved changes are dropped.</p>' : '') +
        '<div class="hsp-btns end"><button class="hsp-btn" data-m="cancel">Cancel</button><button class="hsp-btn primary" data-m="delete">Delete</button></div>' +
        '</div>';
      showModal(bg);
      bg.addEventListener('click', function (ev) {
        var b = ev.target.closest('[data-m]');
        if (!b) return;
        var m = b.getAttribute('data-m');
        if (m === 'cancel') { closeEditor(); return; }
        if (m !== 'delete') return;
        var all = bg.querySelector('input[name="hsp-del"][value="all"]').checked;
        closeEditor();
        if (st.cur !== cur) return;
        if (all) deleteAll(cur); else deleteOne(cur, n);
      });
      bg.querySelector('input[name="hsp-del"][value="one"]').focus();
    }

    function rebuild() {
      var cur = st.cur;
      if ((cur.dirty || cur.record) && !window.confirm('Replace every rule with a fresh build from the map? Rule edits are lost.')) return;
      cur.policy = fresh(cur.policy);
      cur.dirty = !!cur.record;
      st.sel = dict();
      flash('Rules rebuilt from the map.' + (cur.record ? ' Save to keep this version.' : ''), 'ok');
    }

    // ---------- events ----------

    function rule(id) {
      var list = st.cur.policy.rules;
      for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
      return null;
    }
    function ruleIndex(id) {
      var list = st.cur.policy.rules;
      for (var i = 0; i < list.length; i++) if (list[i].id === id) return i;
      return -1;
    }

    function onClick(ev) {
      var t = ev.target.closest('[data-act]');
      if (t && root.contains(t) && t.getAttribute('data-act') === 'buildscope') {
        if (st.prompt) { st.scopeOn[st.prompt.key] = true; refresh(); }
        return;
      }
      if (!t || !root.contains(t) || !st.cur || !st.cur.policy) return;
      var act = t.getAttribute('data-act'), id = t.getAttribute('data-id');
      var p = st.cur.policy, i = id ? ruleIndex(id) : -1;
      switch (act) {
        case 'save': save(); return;
        case 'savenew': saveAsNew(); return;
        case 'open-replay': if (opts.openReplay) opts.openReplay(); return;
        case 'replay-again': if (opts.replayAgain) opts.replayAgain(); return;
        case 'discard': discard(); return;
        case 'rebuild': rebuild(); return;
        case 'view': st.view = t.getAttribute('data-v'); break;
        case 'add': openEditor(null); return;
        case 'edit': openEditor(id); return;
        case 'up':
        case 'down':
          var j = act === 'up' ? i - 1 : i + 1;
          if (i < 0 || j < 0 || j >= p.rules.length) return;
          var tmp = p.rules[i]; p.rules[i] = p.rules[j]; p.rules[j] = tmp;
          st.flashId = id;
          markDirty();
          break;
        case 'copy':
          if (i < 0) return;
          var c = clone(p.rules[i]);
          c.id = core.nextId(p.rules, 'r');
          c.origin = 'manual';
          c.evidence = null;
          p.rules.splice(i + 1, 0, c);
          st.flashId = c.id;
          markDirty();
          break;
        case 'del':
          if (i < 0) return;
          p.rules.splice(i, 1);
          delete st.sel[id];
          markDirty();
          break;
        case 'delport':
          var r = rule(id), k = t.getAttribute('data-port');
          if (!r) return;
          r.ports = r.ports.filter(function (e) { return core.portKey(e) !== k; });
          if (!r.ports.length && !r.allTraffic) p.rules.splice(ruleIndex(id), 1);
          markDirty();
          break;
        case 'delsel':
          var ids = Object.keys(st.sel).filter(function (x) { return st.sel[x]; });
          if (!ids.length || !window.confirm('Delete ' + ids.length + ' selected rule' + (ids.length === 1 ? '' : 's') + '?')) return;
          p.rules = p.rules.filter(function (x) { return !st.sel[x.id]; });
          st.sel = dict();
          markDirty();
          break;
        case 'more': st.expanded[id] = !st.expanded[id]; break;
        case 'adduncov':
          core.addRules(p, st.uncov, st.derived.nogs, { nogIndex: refIndex() });
          markDirty();
          flash(st.uncov.length + ' rule' + (st.uncov.length === 1 ? '' : 's') + ' added at the end. Check their order.', 'ok');
          return;
        case 'ignoreuncov':
          core.ignoreRules(p, st.uncov, st.derived.nogs, { nogIndex: refIndex() });
          markDirty();
          flash('Ignored. This draft will not suggest ' + (st.uncov.length === 1 ? 'it' : 'them') + ' again.', 'ok');
          return;
        case 'unignore':
          p.ignored = [];
          markDirty();
          break;
        case 'goto':
          st.flashId = id;
          render();
          var row = root.querySelector('tr[data-rule="' + id + '"]');
          if (row) row.scrollIntoView({ block: 'center', behavior: 'smooth' });
          return;
        case 'allchecks': st.showAllChecks = !st.showAllChecks; break;
        case 'yaml': st.showYaml = !st.showYaml; break;
        case 'dl-yaml': exportPolicy('yaml'); return;
        case 'pdf': downloadReport(); return;
        case 'dl-json': exportPolicy('json'); return;
        case 'copy-yaml': exportPolicy('copy'); return;
        case 'dl-nogs-yaml': exportNogs('yaml'); return;
        case 'dl-nogs-json': exportNogs('json'); return;
        case 'dl-csv': download(fileBase() + '-rules.csv', core.toCsv(p, st.checks), 'text/csv;charset=utf-8'); return;
        case 'copy-overrides': copyText(core.overrideLines(p).join('\n'), 'Override lines copied. Paste them on the Setup page.'); return;
        default: return;
      }
      render();
    }

    function onChange(ev) {
      var t = ev.target;
      if (!st.cur || !st.cur.policy) return;
      var p = st.cur.policy, f = t.getAttribute('data-f');
      if (f === 'version') { openVersion(st.cur, +t.value); return; }
      if (f === 'name') { p.name = t.value.trim(); markDirty(); }
      else if (f === 'namespace') { p.namespace = t.value.trim(); markDirty(); }
      else if (f === 'labels') { p.labels = core.parseLabelsText(t.value).labels; markDirty(); }
      else if (f === 'denied') {
        p.includeDenied = t.checked;
        st.derived = derive(p.includeDenied);
        st.derived.includeDenied = p.includeDenied;
        if (!st.cur.record && !st.cur.dirty) st.cur.policy = fresh(p);
        else markDirty();
      } else if (f === 'enabled') {
        var r = rule(t.getAttribute('data-id'));
        if (!r) return;
        r.enabled = t.checked;
        markDirty();
      } else if (f === 'sel') {
        st.sel[t.getAttribute('data-id')] = t.checked;
        updateSelButton();
        return;
      } else if (f === 'selall') {
        p.rules.forEach(function (r) { st.sel[r.id] = t.checked; });
        Array.prototype.forEach.call(root.querySelectorAll('input[data-f="sel"]'), function (c) { c.checked = t.checked; });
        updateSelButton();
        return;
      } else if (f === 'nogname') {
        var old = t.getAttribute('data-name'), nn = t.value.trim();
        if (nn === old) { t.value = old; return; }
        var why = core.renameError(p, refIndex(), old, nn);
        if (why) {
          t.value = old;
          flash('Not renamed. ' + why, 'err', true);
          return;
        }
        core.renameNog(p, old, nn, t.getAttribute('data-id'));
        markDirty();
      } else {
        return;
      }
      scheduleRender();
    }

    // Renders after the browser has moved focus (Tab) or finished a click, so neither is lost.
    function scheduleRender() {
      if (st.pointerDown) { st.pendingRender = true; return; }
      if (st.renderTimer) return;
      st.renderTimer = setTimeout(function () { st.renderTimer = null; render(); }, 0);
    }

    function focusKey() {
      var a = document.activeElement;
      if (!a || a === root || !root.contains(a)) return null;
      var sel = '';
      ['data-f', 'data-act', 'data-where', 'data-id', 'data-v', 'data-name', 'data-port'].forEach(function (k) {
        var v = a.getAttribute(k);
        if (v != null) sel += '[' + k + '="' + String(v).replace(/["\\]/g, '\\$&') + '"]';
      });
      return sel || null;
    }

    function updateSelButton() {
      var n = Object.keys(st.sel).filter(function (x) { return st.sel[x]; }).length;
      var b = root.querySelector('[data-act="delsel"]');
      if (b) { b.disabled = !n; b.textContent = n ? 'Delete selected (' + n + ')' : 'Delete selected'; }
    }

    // ---------- export ----------

    function fileBase() { return core.toK8sName(st.cur.policy.name, 'policy'); }

    function download(name, text, type) {
      var blob = new Blob([text], { type: type });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { URL.revokeObjectURL(url); a.parentNode.removeChild(a); }, 2000);
    }

    function copyText(text, okText) {
      function fallback() {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.top = '-1000px';
        document.body.appendChild(ta);
        ta.select();
        var ok = false;
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        document.body.removeChild(ta);
        flash(ok ? okText : 'Copy is blocked in this browser. Use Download instead.', ok ? 'ok' : 'err');
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(function () { flash(okText, 'ok'); }, fallback);
      } else {
        fallback();
      }
    }

    function confirmErrors(what) {
      var errs = st.checks.issues.filter(function (x) { return x.level === 'error'; });
      if (!errs.length) return true;
      var lines = errs.slice(0, 5).map(function (x) { return '- ' + (x.rule ? 'Rule ' + (ruleIndex(x.rule) + 1) + ': ' : '') + x.text; });
      if (errs.length > 5) lines.push('- and ' + (errs.length - 5) + ' more');
      return window.confirm('The ' + what + ' has ' + errs.length + ' error' + (errs.length === 1 ? '' : 's') +
        ' that Hypershield may reject:\n\n' + lines.join('\n') + '\n\nExport anyway?');
    }

    function exportPolicy(kind) {
      var p = st.cur.policy;
      st.pendingExport = null;
      if (!confirmErrors('policy')) return;
      var body = core.toRestBody(p);
      if (kind === 'json') { download(fileBase() + '.json', core.toJson(body), 'application/json;charset=utf-8'); return; }
      var yaml = core.toYaml(body, core.headerComments(p, 'policy', refIndex()));
      if (kind === 'copy') copyText(yaml, 'YAML copied.');
      else download(fileBase() + '.yaml', yaml, 'application/yaml;charset=utf-8');
    }

    function exportNogs(kind) {
      var p = st.cur.policy, bodies = core.toNogBodies(p, refIndex());
      if (!bodies.length) { flash('No proposed NOGs need creating.', 'ok'); return; }
      var nogErrs = st.checks.issues.filter(function (x) { return x.level === 'error' && /^nog/.test(x.code); });
      if (nogErrs.length && !window.confirm(nogErrs.map(function (x) { return '- ' + x.text; }).join('\n') + '\n\nExport anyway?')) return;
      if (kind === 'json') download(fileBase() + '-nogs.json', core.toJson(bodies), 'application/json;charset=utf-8');
      else download(fileBase() + '-nogs.yaml', core.toYamlDocs(bodies, core.headerComments(p, 'nogs', refIndex())), 'application/yaml;charset=utf-8');
    }

    // ---------- PDF report ----------

    function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }
    function localStamp(d) {
      function p2(x) { return (x < 10 ? '0' : '') + x; }
      var off = -d.getTimezoneOffset(), sign = off < 0 ? '-' : '+';
      off = Math.abs(off);
      return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes()) +
        ' UTC' + sign + p2(Math.floor(off / 60)) + ':' + p2(off % 60);
    }

    // The policy as plain text for the PDF: what the tab shows, and the request body the YAML download holds.
    function reportModel(cur) {
      var p = cur.policy, idx = refIndex();
      var checks = core.validate(p, { nogIndex: idx, truncated: !!(p.source && p.source.truncated) });
      var order = { error: 0, warning: 1, info: 2 }, c = checks.counts;
      var issues = checks.issues.slice().sort(function (a, b) {
        return order[a.level] - order[b.level] || (a.rule ? ruleIndex(a.rule) : -1) - (b.rule ? ruleIndex(b.rule) : -1);
      });
      var enabled = p.rules.filter(function (r) { return r.enabled; }).length;
      var labels = core.formatLabelsText(p.labels);

      var notes = [];
      if (cur.kvError) notes.push(cur.kvError + ' The rules below are built from the map data.');
      if (st.collection === 'missing') notes.push('The KV store collection ' + COLLECTION + ' does not exist, so drafts cannot be saved.');
      if (st.nog.state === 'error') {
        notes.push('The NOG lookup hs_nog_members could not be read (' + st.nog.error + '), so references, namespaces and IPv4/IPv6 pairs are not checked.');
      } else if (!st.nog.names.length) {
        notes.push('The NOG lookup is empty, so every reference is reported as missing.');
      }
      var uncov = (cur.record || cur.dirty) && st.derived ? core.uncovered(p, st.derived, { nogIndex: idx }) : [];
      if (uncov.length) {
        notes.push(uncov.length + ' dependenc' + (uncov.length === 1 ? 'y' : 'ies') + ' in the current map data ' + (uncov.length === 1 ? 'is' : 'are') +
          ' not allowed by this draft: ' + core.shortList(uncov.map(function (r) { return r.sources.join(', ') + ' to ' + r.destinations.join(', '); }), 3) + '.');
      }

      function ref(name) {
        var r = refInfo(name);
        return name + (r.status === 'new' ? ' (new)' : r.status === 'clash' ? ' (name in use)' : r.kind === 'unknown' ? ' (not in the NOG lookup)' : '');
      }
      var rules = p.rules.map(function (r, i) {
        var ev = r.evidence, evidence = [originText(r)];
        if (ev) {
          evidence = [(ev.flows ? num(ev.flows) + ' flow' + (ev.flows === 1 ? '' : 's') : 'Policy log only') + ' \u00b7 ' + plural(ev.pairs, 'host pair'),
            ev.policies.length ? 'Matched: ' + ev.policies.map(function (x) { return x.name + (x.verdict === 'deny' ? ' (deny)' : ''); }).join(', ') : 'No policy log'];
        }
        var n = { error: 0, warning: 0, info: 0 }, parts = [];
        (checks.byRule[r.id] || []).forEach(function (x) { n[x.level]++; });
        if (n.error) parts.push(plural(n.error, 'error'));
        if (n.warning) parts.push(plural(n.warning, 'warning'));
        if (n.info) parts.push(plural(n.info, 'note'));
        return {
          n: i + 1, on: r.enabled, action: r.action === 'deny' ? 'Deny' : 'Allow',
          consumers: r.sources.map(ref), providers: r.destinations.map(ref),
          ports: r.allTraffic ? 'All traffic' : r.ports.length ?
            r.ports.map(function (e) { return core.portLabel(e).replace(/ /g, NBSP); }).join(', ') : 'None',
          evidence: evidence,
          check: { text: parts.length ? parts.join(', ') : (r.enabled ? 'OK' : ''),
            level: n.error ? 'error' : n.warning ? 'warning' : n.info ? 'info' : 'ok' }
        };
      });

      var usedBy = dict();
      p.rules.forEach(function (r, i) {
        if (!r.enabled) return;
        r.sources.concat(r.destinations).forEach(function (x) { (usedBy[x] = usedBy[x] || []).push(i + 1); });
      });
      var nogRows = checks.usedNogs.map(function (g) {
        return { name: g.name, namespace: p.namespace, vrf: g.vrf || 'unknown', usedBy: (usedBy[g.name] || []).join(', '),
          hosts: g.hosts.map(function (h) { return h.ip + (h.name ? ' (' + h.name + ')' : ''); }) };
      });
      var nogNotes = [], created = checks.createdNogs || [], lines = core.overrideLines(p);
      if (created.length) {
        nogNotes.push(core.shortList(created, 6) + (created.length === 1 ? ' is' : ' are') + ' now in the NOG lookup with the same hosts, so ' +
          (created.length === 1 ? 'it is' : 'they are') + ' not in the NOG download.');
      }
      if (nogRows.length) {
        nogNotes.push('The VRF scope is written as spec.virtualNetwork.vrfs, the field the context refresh reads from the NOG API. ' +
          'The Hypershield guide does not show this field, so compare it with one of your NOGs before you upload.');
      }
      if (lines.length) {
        nogNotes.push('To keep these groups with ' + p.app + ' on the map once they exist, add these lines to Setup, Application and tier overrides: ' +
          lines.join('; ') + '.');
      }
      return {
        name: p.name,
        info: ['Namespace ' + p.namespace + ' \u00b7 Labels ' + (labels || 'none'),
          plural(enabled, 'rule') + ' to export \u00b7 ' + plural(c.error, 'error') + ' \u00b7 ' + plural(c.warning, 'warning') + ' \u00b7 ' + plural(c.info, 'note'),
          draftState(cur),
          'Rules built from flows seen ' + core.rangeText(p.source) + (p.source.scope ? ', inside the prefixes ' + p.source.scope.text : '') + '.'],
        notes: notes,
        checks: issues.map(function (x) {
          return { level: x.level, label: x.level === 'info' ? 'Note' : x.level === 'error' ? 'Error' : 'Warning',
            rule: x.rule ? 'Rule ' + (ruleIndex(x.rule) + 1) : '', text: x.text };
        }),
        rules: rules,
        nogs: { rows: nogRows, notes: nogNotes },
        yaml: core.toYaml(core.toRestBody(p), core.headerComments(p, 'policy', idx))
      };
    }

    // A message where the person is looking: the tab's own line while it is open, the map's status line otherwise.
    function say(text, kind) {
      if (st.visible) flash(text, kind || 'err');
      else if (opts.notify) opts.notify(text);
    }

    // The PDF report: the map on page 1, then the policy: the application's, or with All applications the VRF policy.
    // The map image comes from the map (opts.mapReport); the file is made in the browser.
    function downloadReport() {
      var ctx = getContext();
      if (!opts.mapReport) return;
      if (ctx.block) { say('The map is not searching: ' + ctx.block); return; }
      if (ctx.loading) { say('Wait for the map search to finish, then press PDF report.'); return; }
      if (ctx.failed) { say('The map search failed, so there is no map for the report. Change the time range or the inputs to run it again.'); return; }
      var model = null, note = '';
      openScope();
      var r = current(true);
      if (!r.ready) { say('The policy is still loading. Press PDF report again in a moment.'); return; }
      st.cur = r.cur;
      model = reportModel(r.cur);
      opts.mapReport(function (err, map) {
        if (err) { say('The PDF report could not be made: ' + (err.message || err) + '.'); return; }
        var title = 'ADM report \u00b7 ' + map.app + ' \u00b7 ' + map.vrf;
        var bytes = pdf.report({
          title: title,
          subtitle: 'Map data from ' + map.range + (map.scope ? ' \u00b7 Prefixes: ' + map.scope : '') + ' \u00b7 generated ' +
            localStamp(new Date()) + (st.user ? ' by ' + st.user : '') + ' with Hypershield ADM ' + core.VERSION +
            '. The map is the IPFIX edge summary plus DPU policy logs over the whole time range.',
          footer: 'Hypershield ADM \u00b7 ' + map.app + ' \u00b7 ' + map.vrf,
          producer: 'Hypershield ADM ' + core.VERSION,
          date: new Date(),
          map: map.image,
          mapNote: map.image ? '' : map.note || 'The map has no dependencies in this time range.',
          policy: model,
          policyNote: note
        });
        download(map.fileBase + '.pdf', bytes, 'application/pdf');
      });
    }

    // Export > Print: draws the policy into the tab even while it is closed, so that one printout holds the map and
    // the policy. Returns false when there is no policy to print (All applications before the VRF policy is opened,
    // a search running or failed, or a draft still loading).
    function preparePrint() {
      var ctx = getContext();
      if (ctx.block || ctx.loading || ctx.failed) return false;
      var s = subject(ctx);
      if (s.kind === 'scope' && !st.scopeOn[s.key]) return false;
      var r = current(true);
      if (!r.ready) return false;
      st.cur = r.cur;
      try { draw(r.cur); } catch (e) { return false; }
      return true;
    }

    // ---------- rendering ----------

    function notice(text) {
      root.innerHTML = '<div class="hsp-notice">' + esc(text) + '</div>';
    }

    // All applications: build (or open the saved) policy for the map's VRF and prefixes, or pick an application.
    function promptNotice(cur) {
      var ctx = st.ctx, saved = cur.record;
      var range = core.rangeText({ from: ctx.from, to: ctx.to, earliest: ctx.earliest, latest: ctx.latest });
      root.innerHTML = '<div class="hsp-notice hsp-prompt">' +
        '<p>Build a policy from the VRF, prefixes and time range on the map, or choose one application in the Application list.</p>' +
        '<p><button class="hsp-btn primary" data-act="buildscope">' + esc((saved ? 'Open the saved policy for ' : 'Build policy for ') + cur.label) +
        '</button></p><p class="muted">' + (saved ? 'Saved ' + esc(fmtEpoch(saved.updated_at)) + (saved.updated_by ? ' by ' + esc(saved.updated_by) : '') + '. ' : '') +
        'The policy covers every dependency on the map, from flows seen ' + esc(range) + '. Hosts outside any NOG are proposed as new NOGs: ' +
        'one for hosts with the same dependencies, and one per /24 (/64 for IPv6) for the others.</p></div>';
    }

    // kind: proposed (to create), known (in the NOG lookup, or a proposed NOG created since), unknown.
    // status, for a proposed NOG: new, created (in the lookup with the same hosts) or clash (in it with others).
    function refInfo(name, pol) {
      var p = pol || st.cur.policy, idx = refIndex();
      for (var i = 0; i < p.nogs.length; i++) {
        if (p.nogs[i].name !== name) continue;
        var status = core.nogStatus(p.nogs[i], idx);
        return { kind: status === 'created' ? 'known' : status === 'clash' ? 'unknown' : 'proposed', status: status, entry: null };
      }
      var e = st.nog.index[name] || null;
      return { kind: e ? 'known' : 'unknown', status: '', entry: e };
    }
    function refKind(name) { return refInfo(name).kind; }
    function chip(name) {
      var r = refInfo(name), e = r.entry, title;
      if (r.status === 'new') title = 'Proposed NOG: create it before the policy';
      else if (r.status === 'created') title = 'Proposed NOG, now in the NOG lookup with the same hosts';
      else if (r.status === 'clash') title = 'Proposed NOG, but a different NOG with this name exists. Rename it under Proposed network object groups.';
      else if (!e) title = st.nog.state === 'error' ? 'The NOG lookup could not be read' : 'Not in the NOG lookup';
      else title = e.members.length + ' prefix' + (e.members.length === 1 ? '' : 'es') + (e.namespaces.length ? ' · namespace ' + e.namespaces.join(', ') : '');
      return '<span class="hsp-chip ' + r.kind + '" title="' + esc(name + ': ' + title) + '">' + I.nog + '<span>' + esc(name) + '</span>' +
        (r.status === 'new' ? '<em>new</em>' : '') + '</span>';
    }

    function portsCell(r) {
      if (r.allTraffic) return '<span class="hsp-port all">All traffic</span>';
      if (!r.ports.length) return '<span class="hsp-port none">None</span>';
      var labels = r.ports.map(core.portLabel);
      if (st.expanded[r.id] || labels.length <= 1) {
        return labels.map(function (l) { return '<span class="hsp-port">' + esc(l) + '</span>'; }).join('') +
          (labels.length > 1 ? '<button class="hsp-link" data-act="more" data-id="' + esc(r.id) + '">Less</button>' : '');
      }
      // Print shows every port, since the button that opens the rest is not printed.
      return '<span class="hsp-port">' + esc(labels[0]) + '</span><button class="hsp-link" data-act="more" data-id="' + esc(r.id) +
        '" title="' + esc(labels.join(', ')) + '">...' + (labels.length - 1) + ' more</button>' +
        '<span class="hsp-printonly">' + labels.slice(1).map(function (l) { return '<span class="hsp-port">' + esc(l) + '</span>'; }).join('') + '</span>';
    }

    // Where a rule without flow evidence came from.
    function originText(r) {
      return r.origin === 'replay' ? 'Added from a replay' : r.origin === 'import' ? 'From an imported file' : 'Added by hand';
    }
    function evidenceCell(r) {
      var ev = r.evidence;
      if (!ev) return '<span class="muted">' + originText(r) + '</span>';
      var top = ev.flows ? num(ev.flows) + ' flow' + (ev.flows === 1 ? '' : 's') : 'Policy log only';
      top += ' · ' + ev.pairs + ' host pair' + (ev.pairs === 1 ? '' : 's');
      var pol = ev.policies.length ? 'Matched: ' + ev.policies.map(function (x) { return x.name + (x.verdict === 'deny' ? ' (deny)' : ''); }).join(', ') : 'No policy log';
      return '<div>' + esc(top) + '</div><div class="muted" title="' + esc('Seen in ' + ev.seen.join(' and ') + ', ' + fmtBytes(ev.bytes)) + '">' + esc(pol) + '</div>';
    }

    function checksCell(r) {
      var list = (st.checks.byRule[r.id] || []);
      if (!list.length) return r.enabled ? '<span class="hsp-ok" title="No findings">✓</span>' : '';
      var n = { error: 0, warning: 0, info: 0 };
      list.forEach(function (x) { n[x.level]++; });
      var title = list.map(function (x) { return x.level + ': ' + x.text; }).join('\n');
      return '<span class="hsp-badges" title="' + esc(title) + '">' +
        (n.error ? '<b class="lv error">' + n.error + '</b>' : '') +
        (n.warning ? '<b class="lv warning">' + n.warning + '</b>' : '') +
        (n.info ? '<b class="lv info">' + n.info + '</b>' : '') + '</span>';
    }

    function ruleClass(r) {
      var list = st.checks.byRule[r.id] || [];
      var lv = list.some(function (x) { return x.level === 'error'; }) ? ' lv-error' :
        list.some(function (x) { return x.level === 'warning'; }) ? ' lv-warning' : '';
      return (r.enabled ? '' : ' off') + lv + (st.flashId === r.id ? ' flash' : '');
    }

    function actionPill(r) {
      return '<span class="hsp-pill ' + (r.action === 'deny' ? 'deny' : 'allow') + '">' + (r.action === 'deny' ? 'Deny' : 'Allow') + '</span>';
    }

    function rowsGrouped(p) {
      var n = p.rules.length;
      return p.rules.map(function (r, i) {
        var id = esc(r.id);
        return '<tr data-rule="' + id + '" class="' + ruleClass(r) + '">' +
          '<td class="c-sel"><input type="checkbox" data-f="sel" data-id="' + id + '"' + (st.sel[r.id] ? ' checked' : '') + ' aria-label="Select rule ' + (i + 1) + '"></td>' +
          '<td class="c-num">' + (i + 1) + '</td>' +
          '<td class="c-on"><input type="checkbox" data-f="enabled" data-id="' + id + '"' + (r.enabled ? ' checked' : '') + ' title="Include this rule in the export" aria-label="Rule ' + (i + 1) + ' enabled"></td>' +
          '<td>' + actionPill(r) + '</td>' +
          '<td class="c-ref">' + r.sources.map(chip).join('') + '</td>' +
          '<td class="c-ref">' + r.destinations.map(chip).join('') + '</td>' +
          '<td class="c-ports">' + portsCell(r) + '</td>' +
          '<td class="c-ev">' + evidenceCell(r) + '</td>' +
          (st.rp ? '<td class="c-rp">' + replayCell(r) + '</td>' : '') +
          '<td class="c-chk">' + checksCell(r) + '</td>' +
          '<td class="c-act">' +
          '<button class="hsp-icon" data-act="up" data-id="' + id + '" title="Move up"' + (i === 0 ? ' disabled' : '') + '>' + I.up + '</button>' +
          '<button class="hsp-icon" data-act="down" data-id="' + id + '" title="Move down"' + (i === n - 1 ? ' disabled' : '') + '>' + I.down + '</button>' +
          '<button class="hsp-icon" data-act="edit" data-id="' + id + '" title="Edit rule">' + I.edit + '</button>' +
          '<button class="hsp-icon" data-act="copy" data-id="' + id + '" title="Copy rule">' + I.copy + '</button>' +
          '<button class="hsp-icon danger" data-act="del" data-id="' + id + '" title="Delete rule">' + I.del + '</button>' +
          '</td></tr>';
      }).join('');
    }

    function rowsUngrouped(p) {
      var out = [];
      p.rules.forEach(function (r, i) {
        var id = esc(r.id);
        var ports = r.allTraffic ? [null] : (r.ports.length ? r.ports : [undefined]);
        ports.forEach(function (e, k) {
          var label = e === null ? '<span class="hsp-port all">All traffic</span>' :
            e === undefined ? '<span class="hsp-port none">None</span>' : '<span class="hsp-port">' + esc(core.portLabel(e)) + '</span>';
          out.push('<tr data-rule="' + id + '" class="' + ruleClass(r) + '">' +
            '<td class="c-sel"></td>' +
            '<td class="c-num">' + (i + 1) + (ports.length > 1 ? '.' + (k + 1) : '') + '</td>' +
            '<td class="c-on">' + (r.enabled ? '' : '<span class="muted">Off</span>') + '</td>' +
            '<td>' + actionPill(r) + '</td>' +
            '<td class="c-ref">' + r.sources.map(chip).join('') + '</td>' +
            '<td class="c-ref">' + r.destinations.map(chip).join('') + '</td>' +
            '<td class="c-ports">' + label + '</td>' +
            '<td class="c-ev">' + (k === 0 ? evidenceCell(r) : '') + '</td>' +
            (st.rp ? '<td class="c-rp">' + (k === 0 ? replayCell(r) : '') + '</td>' : '') +
            '<td class="c-chk">' + (k === 0 ? checksCell(r) : '') + '</td>' +
            '<td class="c-act">' +
            '<button class="hsp-icon" data-act="edit" data-id="' + id + '" title="Edit rule">' + I.edit + '</button>' +
            (e ? '<button class="hsp-icon danger" data-act="delport" data-id="' + id + '" data-port="' + esc(core.portKey(e)) + '" title="Remove this port from the rule">' + I.del + '</button>' : '') +
            '</td></tr>');
        });
      });
      return out.join('');
    }

    function checksBlock() {
      var c = st.checks, order = { error: 0, warning: 1, info: 2 };
      var list = c.issues.slice().sort(function (a, b) {
        return order[a.level] - order[b.level] || (a.rule ? ruleIndex(a.rule) : -1) - (b.rule ? ruleIndex(b.rule) : -1);
      });
      var enabled = st.cur.policy.rules.filter(function (r) { return r.enabled; }).length;
      var head = '<div class="hsp-sum"><b>' + enabled + ' rule' + (enabled === 1 ? '' : 's') + ' to export</b>' +
        '<span class="lv-count error">' + c.counts.error + ' error' + (c.counts.error === 1 ? '' : 's') + '</span>' +
        '<span class="lv-count warning">' + c.counts.warning + ' warning' + (c.counts.warning === 1 ? '' : 's') + '</span>' +
        '<span class="lv-count info">' + c.counts.info + ' note' + (c.counts.info === 1 ? '' : 's') + '</span></div>';
      if (!list.length) return head;
      // Checks beyond the first CHECKS_SHOWN are rendered for print only, until Show all is pressed.
      var shown = st.showAllChecks ? list.length : CHECKS_SHOWN;
      return head + '<ul class="hsp-issues">' + list.map(function (x, i) {
        var where = x.rule ? '<button class="hsp-link goto" data-act="goto" data-id="' + esc(x.rule) + '">Rule ' + (ruleIndex(x.rule) + 1) + '</button> ' : '';
        return '<li class="' + x.level + (i >= shown ? ' hsp-printonly' : '') + '"><b class="lv ' + x.level + '">' +
          (x.level === 'info' ? 'Note' : x.level === 'error' ? 'Error' : 'Warning') + '</b>' + where + esc(x.text) + '</li>';
      }).join('') + '</ul>' + (list.length > CHECKS_SHOWN ? '<button class="hsp-link" data-act="allchecks">' +
        (st.showAllChecks ? 'Show fewer' : 'Show all ' + list.length) + '</button>' : '');
    }

    function nogBlock(p) {
      var used = st.checks.usedNogs, created = st.checks.createdNogs || [];
      if (!used.length && !created.length) return '';
      var usedBy = dict();
      p.rules.forEach(function (r, i) {
        if (!r.enabled) return;
        r.sources.concat(r.destinations).forEach(function (n) { (usedBy[n] = usedBy[n] || []).push(i + 1); });
      });
      var rows = used.map(function (g) {
        var hosts = g.hosts.map(function (h) { return esc(h.ip) + (h.name ? ' <span class="muted">' + esc(h.name) + '</span>' : ''); });
        return '<tr><td><input class="hsp-in" data-f="nogname" data-id="' + esc(g.id) + '" data-name="' + esc(g.name) + '" value="' + esc(g.name) +
          '" spellcheck="false" aria-label="Name of proposed NOG ' + esc(g.name) + '"></td>' +
          '<td>' + esc(g.vrf || 'unknown') + '</td><td class="c-hosts">' + hosts.join('<br>') + '</td>' +
          '<td>' + esc((usedBy[g.name] || []).join(', ')) + '</td></tr>';
      }).join('');
      var lines = core.overrideLines(p);
      var createdNote = created.length ? '<p class="muted">' + esc(core.shortList(created, 6)) + (created.length === 1 ? ' is' : ' are') +
        ' now in the NOG lookup with the same hosts, so ' + (created.length === 1 ? 'it is' : 'they are') + ' not in the NOG download.</p>' : '';
      var toCreate = used.length ?
        '<p class="muted">These hosts are in no NOG, so the rules reference new groups. Create the groups in Hypershield before the policy; ' +
        'the API needs a referenced NOG to exist in the policy\'s namespace first. You can rename a group here.</p>' +
        '<table class="hsp-table hsp-nogtable"><thead><tr><th>Name</th><th>VRF</th><th>Hosts</th><th>Used by rules</th></tr></thead><tbody>' + rows + '</tbody></table>' +
        '<div class="hsp-btns"><button class="hsp-btn" data-act="dl-nogs-yaml">Download NOGs as YAML</button>' +
        '<button class="hsp-btn" data-act="dl-nogs-json">Download NOGs as JSON</button></div>' +
        '<p class="muted">The VRF scope is written as <code>spec.virtualNetwork.vrfs</code>, the field the context refresh reads from the NOG API. ' +
        'The Hypershield guide does not show this field, so compare it with one of your NOGs before you upload.</p>' : '';
      return '<section class="hsp-sec"><h3>Proposed network object groups</h3>' + toCreate + createdNote +
        (lines.length ? '<label class="hsp-ovl">To keep these groups with ' + esc(p.app) + ' on the map once they exist, add these lines to Setup, Application and tier overrides:' +
        '<textarea readonly rows="' + Math.min(6, lines.length) + '">' + esc(lines.join('\n')) + '</textarea></label>' +
        '<button class="hsp-btn" data-act="copy-overrides">Copy override lines</button>' : '') + '</section>';
    }

    function exportBlock(p) {
      var body = core.toRestBody(p);
      var yaml = st.showYaml ? core.toYaml(body, core.headerComments(p, 'policy', refIndex())) : '';
      return '<section class="hsp-sec"><h3>Export</h3>' +
        '<p class="muted">The file is the request body for <code>POST /api/hs/v1/policies</code> on your Timescape URL, in the layout of the ' +
        'Hypershield 10.0 guide. The API takes JSON; the YAML holds the same content. Create proposed NOGs first. The guide says to change ' +
        'policies only through Timescape or its REST API, not kubectl.</p>' +
        '<div class="hsp-btns">' +
        '<button class="hsp-btn primary" data-act="dl-yaml" data-where="export">Download YAML</button>' +
        '<button class="hsp-btn" data-act="dl-json">Download JSON</button>' +
        '<button class="hsp-btn" data-act="copy-yaml">Copy YAML</button>' +
        '<button class="hsp-btn" data-act="dl-csv">Download rules as CSV</button>' +
        '<button class="hsp-btn" data-act="yaml" aria-expanded="' + st.showYaml + '">' + (st.showYaml ? 'Hide YAML' : 'Show YAML') + '</button>' +
        '<span class="muted">' + (st.checks.bytes / 1024).toFixed(1) + ' KB as JSON</span></div>' +
        (st.showYaml ? '<pre class="hsp-yaml">' + esc(yaml) + '</pre>' : '') + '</section>';
    }

    function draftState(cur) {
      var parts = [];
      var by = cur.record && cur.record.updated_by ? ' by ' + cur.record.updated_by : '';
      if (cur.viewing) {
        var next = core.topVersion(cur.latest) + 1;
        parts.push(cur.dirty
          ? 'Unsaved changes to version ' + cur.viewing + ', which is read-only. Save as new version keeps them as version ' + next + ', the latest.'
          : 'Version ' + cur.viewing + ', read-only. The latest is version ' + core.draftVersion(cur.latest) + '. Saved ' + fmtEpoch(cur.record.updated_at) + by +
            '. Save as new version makes it version ' + next + ', the latest.');
      } else if (cur.record) {
        var n = core.draftVersion(cur.record);
        parts.push(cur.dirty
          ? 'Unsaved changes. Version ' + n + ' was last saved ' + fmtEpoch(cur.record.updated_at) + by + '.'
          : 'Saved draft, version ' + n + '. Last saved ' + fmtEpoch(cur.record.updated_at) + by + '.');
        if (cur.versionsError) parts.push(cur.versionsError);
      } else {
        parts.push(cur.dirty ? 'Unsaved changes, not saved yet.' : 'Not saved. The rules follow the map data until you edit or save them.');
      }
      var others = Object.keys(st.cache).filter(function (k) { return st.cache[k] !== cur && st.cache[k].dirty; })
        .map(function (k) {
          var c = st.cache[k];
          return c.kind === 'scope' ? c.label : c.app + (c.vrf && c.vrf !== '*' ? ' (' + c.vrf + ')' : '');
        });
      if (others.length) parts.push('Also unsaved: ' + others.join(', ') + '.');
      return parts.join(' ');
    }

    // The saved versions, newest first. Shown once the draft is saved.
    function versionPicker(cur) {
      var list = cur.versions || [];
      if (!list.length) return '';
      var on = cur.viewing || list[0].version;
      return '<label class="hsp-ver">Version <select class="hsp-in" data-f="version" aria-label="Saved version of this draft">' +
        list.map(function (v) {
          return '<option value="' + v.version + '"' + (v.version === on ? ' selected' : '') + '>' + v.version + (v.latest ? ' (latest)' : '') +
            ' \u00b7 ' + esc(fmtEpoch(v.updated_at)) + (v.updated_by ? ' \u00b7 ' + esc(v.updated_by) : '') + '</option>';
        }).join('') + '</select></label>';
    }

    function render() {
      st.pendingRender = false;
      clearTimeout(st.renderTimer);
      st.renderTimer = null;
      var cur = st.cur;
      if (!st.visible || !cur || !cur.policy) return;
      try {
        draw(cur);
      } catch (e) {
        // A bad draft or an unexpected value must not leave the tab blank or throw on every redraw.
        if (window.console && console.error) console.error('Hypershield ADM Policy tab:', e);
        root.innerHTML = '<div class="hsp-notice err">The Policy tab could not show this draft (' + esc(e && e.message || e) + '). ' +
          'Rebuild the rules from the map to continue. <button class="hsp-btn small" data-act="rebuild">Rebuild from map</button></div>';
      }
    }

    function draw(cur) {
      var p = cur.policy, ctx = st.ctx;
      st.checks = core.validate(p, { nogIndex: refIndex(), truncated: !!(p.source && p.source.truncated) });
      var rp = st.rp = lastReplay(cur), rc = rp ? 1 : 0;
      if (rp) {
        var unused = replayUnused(p, rp);
        if (unused.length) {
          st.checks.issues.push({ level: 'info', rule: null, code: 'replay', text: 'Replay: ' + core.shortList(unused.map(function (n) { return 'rule ' + n; }), 6) +
            ' matched no flows from ' + (rp.rec.range || 'the replayed time range') + '. Check whether ' +
            (unused.length === 1 ? 'it is' : 'they are') + ' still needed.' });
          st.checks.counts.info++;
        }
      }
      st.uncov = (cur.record || cur.dirty) && st.derived ? core.uncovered(p, st.derived, { nogIndex: refIndex() }) : [];
      var fk = focusKey();

      var banners = rp ? replayStrip(cur, rp) : '';
      if (cur.kvError) banners += '<div class="hsp-banner err">' + esc(cur.kvError) + '</div>';
      if (st.collection === 'missing') {
        banners += '<div class="hsp-banner err">The KV store collection ' + COLLECTION + ' does not exist, so drafts cannot be opened or saved. ' +
          'Restart Splunk if the app was just installed or upgraded.</div>';
      }
      if (st.nog.state === 'error') {
        banners += '<div class="hsp-banner err">The NOG lookup hs_nog_members could not be read (' + esc(st.nog.error) + '). See the checks below.</div>';
      } else if (!st.nog.names.length) {
        banners += '<div class="hsp-banner warn">The NOG lookup is empty. Set a NOG source on the Setup page and run the context refresh, ' +
          'or every reference is reported as missing.</div>';
      }
      if (st.uncov.length) {
        banners += '<div class="hsp-banner info">' + st.uncov.length + ' dependenc' + (st.uncov.length === 1 ? 'y' : 'ies') +
          ' in the current map data ' + (st.uncov.length === 1 ? 'is' : 'are') + ' not allowed by this draft: ' +
          esc(core.shortList(st.uncov.map(function (r) { return r.sources.join(', ') + ' to ' + r.destinations.join(', '); }), 3)) +
          '. <button class="hsp-btn small" data-act="adduncov">Add ' + (st.uncov.length === 1 ? 'it' : 'them') + '</button>' +
          ' <button class="hsp-btn small" data-act="ignoreuncov">Ignore ' + (st.uncov.length === 1 ? 'it' : 'them') + '</button></div>';
      }
      var nIgnored = (p.ignored || []).length;
      var ignoredNote = nIgnored ? '<span class="muted">' + nIgnored + ' ignored dependenc' + (nIgnored === 1 ? 'y' : 'ies') +
        '.</span><button class="hsp-link" data-act="unignore">Show them again</button>' : '';
      var range = core.rangeText(p.source);
      var mapRange = core.rangeText({ from: ctx.from, to: ctx.to, earliest: ctx.earliest, latest: ctx.latest });
      var builtScope = p.source.scope ? p.source.scope.text : '', mapScope = ctx.scope ? ctx.scope.text : '';

      var nsel = Object.keys(st.sel).filter(function (x) { return st.sel[x]; }).length;
      var head =
        '<div class="hsp-head">' +
        '<div class="hsp-fields">' +
        '<label>Policy name<input class="hsp-in" data-f="name" value="' + esc(p.name) + '" spellcheck="false"></label>' +
        '<label>Namespace<input class="hsp-in" data-f="namespace" value="' + esc(p.namespace) + '" spellcheck="false"></label>' +
        '<label class="wide">Labels<input class="hsp-in" data-f="labels" value="' + esc(core.formatLabelsText(p.labels)) + '" placeholder="key=value, key=value" spellcheck="false"></label>' +
        '</div>' +
        '<div class="hsp-bar">' +
        '<span class="hsp-seg" role="group" aria-label="Rule view">' +
        '<button class="' + (st.view === 'grouped' ? 'on' : '') + '" data-act="view" data-v="grouped" aria-pressed="' + (st.view === 'grouped') + '">Grouped</button>' +
        '<button class="' + (st.view === 'ungrouped' ? 'on' : '') + '" data-act="view" data-v="ungrouped" aria-pressed="' + (st.view === 'ungrouped') + '">Ungrouped</button></span>' +
        '<label class="hsp-chk"><input type="checkbox" data-f="denied"' + (p.includeDenied ? ' checked' : '') + '> Include denied flows</label>' +
        '<span class="hsp-grow"></span>' +
        versionPicker(cur) +
        '<button class="hsp-btn primary" data-act="save"' + (st.saving || cur.viewing ? ' disabled' : '') +
        (cur.viewing ? ' title="Older versions are read-only. Save as new version keeps your changes as the latest version."' : '') + '>' +
        (st.saving ? 'Saving...' : 'Save draft') + '</button>' +
        (cur.latest ? '<button class="hsp-btn' + (cur.viewing ? ' primary' : '') + '" data-act="savenew"' + (st.saving ? ' disabled' : '') +
          ' title="Keep the saved versions as they are and save this draft as the next version">Save as new version</button>' : '') +
        '<button class="hsp-btn" data-act="dl-yaml" data-where="bar" title="Download the policy as YAML (more formats under Export)">Download YAML</button>' +
        '<button class="hsp-btn" data-act="pdf" title="Download one PDF with the map and this policy">PDF report</button>' +
        '<button class="hsp-btn" data-act="rebuild">Rebuild from map</button>' +
        '<button class="hsp-btn" data-act="discard"' + (!cur.latest && !cur.dirty ? ' disabled' : '') +
        (cur.latest ? ' title="Delete the version you have open' + ((cur.versions || []).length > 1 ? ', or every version' : '') + '"' : '') + '>' +
        (!cur.latest ? 'Discard changes' : (cur.versions || []).length > 1 ? 'Delete\u2026' : 'Delete draft') + '</button>' +
        '</div>' +
        '<div class="hsp-state"><span>' + esc(draftState(cur)) + '</span> <span class="muted">' +
        (p.kind === 'scope' ? 'Policy for every dependency in ' + esc(cur.label.replace(/, (source|destination) .*$/, '')) + '. ' : '') +
        'Rules built from flows seen ' + esc(range) +
        (builtScope ? ', inside the prefixes ' + esc(builtScope) : '') + '.' +
        (range !== mapRange ? ' The map now shows ' + esc(mapRange) + '.' : '') +
        (builtScope !== mapScope ? ' The map now shows ' + (mapScope ? 'the prefixes ' + esc(mapScope) : 'the whole VRF') + '.' : '') +
        '</span>' + ignoredNote +
        '<span class="hsp-msg ' + (st.msg ? esc(st.msg.kind) : '') + '" role="status">' + (st.msg ? esc(st.msg.text) : '') + '</span></div>' +
        '</div>';

      var table =
        '<div class="hsp-tablewrap"><table class="hsp-table hsp-rules"><thead><tr>' +
        '<th class="c-sel">' + (st.view === 'grouped' ? '<input type="checkbox" data-f="selall" aria-label="Select all rules">' : '') + '</th>' +
        '<th class="c-num">#</th><th class="c-on">On</th><th>Action</th><th>Consumer</th><th>Provider</th><th>Protocols and ports</th>' +
        '<th>Evidence</th>' + (rc ? '<th>Last replay</th>' : '') + '<th>Checks</th><th class="c-act">Actions</th></tr></thead><tbody>' +
        (p.rules.length ? (st.view === 'grouped' ? rowsGrouped(p) : rowsUngrouped(p)) :
          '<tr><td colspan="' + (10 + rc) + '" class="hsp-empty">No rules. The map has no dependencies for this ' + (p.kind === 'scope' ? 'VRF and these prefixes' : 'application') +
          ' in the time range, or they were all removed.</td></tr>') +
        '</tbody><tfoot><tr class="hsp-catchall" title="Hypershield denies traffic that matches no rule. This default rule cannot be removed, so the file has no catch-all rule (guide p.187).">' +
        '<td class="c-sel"></td><td class="c-num"></td><td class="c-on"></td><td><span class="hsp-pill deny">Deny</span></td>' +
        '<td class="c-ref"><span class="muted">Any</span></td><td class="c-ref"><span class="muted">Any</span></td>' +
        '<td class="c-ports"><span class="hsp-port all">All traffic</span></td>' +
        '<td colspan="' + (2 + rc) + '" class="muted">Catch-all: the Hypershield default. Traffic that matches no rule is denied. Not written to the file.</td>' +
        '<td class="c-act"></td></tr></tfoot></table></div>' +
        '<div class="hsp-btns"><button class="hsp-btn" data-act="add">Add rule</button>' +
        (st.view === 'grouped' ? '<button class="hsp-btn" data-act="delsel"' + (nsel ? '' : ' disabled') + '>' + (nsel ? 'Delete selected (' + nsel + ')' : 'Delete selected') + '</button>' : '') +
        '<span class="muted">Order matters. The guide calls a rule shadowed when an earlier, broader rule matches all of its traffic, ' +
        'so it is never evaluated (p.192). Keep specific rules above broad ones.</span></div>';

      root.innerHTML = head + banners + '<div class="hsp-checks">' + checksBlock() + '</div>' + table + nogBlock(p) + exportBlock(p);
      if (st.pendingExport) {
        st.pendingExport = null;
        setTimeout(function () {
          if (st.cur !== cur || !st.visible) return;
          flash('The rules are ready. Press Download YAML to save the file.', 'ok');
          var b = root.querySelector('.hsp-bar [data-act="dl-yaml"]');
          if (b) b.focus();
        }, 0);
      }
      if (fk) {
        var f = root.querySelector(fk);
        if (f && !f.disabled) {
          f.focus();
          if (f.tagName === 'INPUT' && f.type === 'text') f.select();
        }
      }
      st.flashId = null;
    }

    // ---------- rule editor ----------

    // The policy the rule editor works on: the Policy tab's draft, or a policy the Replay tab reviews.
    function edPolicy() { return st.edTarget ? st.edTarget.policy : st.cur.policy; }
    function edRule(id) {
      var list = edPolicy().rules;
      for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
      return null;
    }
    function edRuleIndex(id) {
      var list = edPolicy().rules;
      for (var i = 0; i < list.length; i++) if (list[i].id === id) return i;
      return -1;
    }
    // A proposed NOG the Replay tab offers with a new rule (a host outside any NOG): added when the rule is saved.
    function edNewNog(name) {
      var l = (st.edit && st.edit.newNogs) || [];
      for (var i = 0; i < l.length; i++) if (l[i].name === name) return l[i];
      return null;
    }
    function edRefKind(name) { return edNewNog(name) ? 'proposed' : refInfo(name, edPolicy()).kind; }

    // "Whole application" in the rule editor; a VRF policy has no application, so it has no such button.
    function wholeBtn(side) {
      if (edPolicy().kind === 'scope' || !st.ctx || !st.ctx.app || st.ctx.app === ALL) return '';
      return '<button class="hsp-btn small" data-m="whole" data-side="' + side + '" title="Add every NOG of ' + esc(st.ctx.app) + '">Whole application</button>';
    }

    function appGroups() {
      var ctx = st.ctx, seen = dict(), out = [];
      (ctx.rows || []).forEach(function (r) {
        [['client', r.client_app, r.client_kind, r.client_appname], ['server', r.server_app, r.server_kind, r.server_appname]].forEach(function (x) {
          if (x[2] === 'nog' && x[3] === ctx.app && !seen[x[1]]) { seen[x[1]] = 1; out.push(x[1]); }
        });
      });
      edPolicy().nogs.forEach(function (g) {
        if (g.category === 'member' && !seen[g.name]) { seen[g.name] = 1; out.push(g.name); }
      });
      return out.sort(function (a, b) { return core.tierOrder(a, ctx.appMap) - core.tierOrder(b, ctx.appMap) || a.localeCompare(b); });
    }

    function knownNames() {
      var seen = dict(), out = [];
      st.nog.names.concat(edPolicy().nogs.map(function (g) { return g.name; }),
        ((st.edit && st.edit.newNogs) || []).map(function (g) { return g.name; })).forEach(function (n) {
        if (!seen[n]) { seen[n] = 1; out.push(n); }
      });
      return out.sort();
    }

    // id: the rule to edit, or none for a new rule. pre (a new rule from the Replay tab): { action, sources,
    // destinations, ports, origin, newNogs: proposed NOGs it may use }.
    function openEditor(id, pre) {
      if (st.modal) {
        var first = st.modal.querySelector('#hsp-e-action');
        if (first) first.focus();
        return;
      }
      var r = id ? edRule(id) : null;
      if (id && !r) { st.edTarget = null; return; }
      pre = r ? null : pre || null;
      st.opener = document.activeElement;
      st.edit = {
        id: id, isNew: !r,
        sources: r ? r.sources.slice() : pre ? (pre.sources || []).slice() : [],
        destinations: r ? r.destinations.slice() : pre ? (pre.destinations || []).slice() : [],
        auto: r ? !!r.autoDescription : true, descTouched: false,
        origin: pre && pre.origin ? pre.origin : 'manual', newNogs: pre && pre.newNogs ? clone(pre.newNogs) : []
      };
      var number = r ? edRuleIndex(id) + 1 : edPolicy().rules.length + 1;
      var bg = document.createElement('div');
      bg.className = 'hsp-modal-bg';
      bg.innerHTML =
        '<div class="hsp-modal" role="dialog" aria-modal="true" aria-labelledby="hsp-mt">' +
        '<h3 id="hsp-mt">' + (r ? 'Edit rule ' + number : 'Add rule ' + number) + '</h3>' +
        '<div class="hsp-mrow"><label for="hsp-e-action">Action</label><select id="hsp-e-action" class="hsp-in">' +
        '<option value="allow">Allow</option><option value="deny">Deny</option></select>' +
        '<label class="hsp-chk"><input type="checkbox" id="hsp-e-enabled"> Include in the export</label></div>' +
        '<div class="hsp-mrow"><label>Consumer</label><div class="hsp-chips" data-side="sources"></div>' + wholeBtn('sources') + '</div>' +
        '<div class="hsp-mrow"><label>Provider</label><div class="hsp-chips" data-side="destinations"></div>' + wholeBtn('destinations') + '</div>' +
        '<div class="hsp-mrow"><label for="hsp-e-ports">Protocols and ports</label><input id="hsp-e-ports" class="hsp-in grow" placeholder="TCP 80, 443; UDP 53; ICMP" spellcheck="false">' +
        '<label class="hsp-chk"><input type="checkbox" id="hsp-e-all"> All traffic</label></div>' +
        '<div class="hsp-hint">Each port becomes its own protoPorts entry. A short range such as TCP 8000-8010 is expanded, up to 64 ports.</div>' +
        '<div class="hsp-mrow"><label for="hsp-e-desc">Description</label><input id="hsp-e-desc" class="hsp-in grow" spellcheck="false"></div>' +
        '<div class="hsp-merr" role="alert"></div>' +
        '<div class="hsp-btns end"><button class="hsp-btn" data-m="cancel">Cancel</button><button class="hsp-btn primary" data-m="save">' +
        (r ? 'Save rule' : 'Add rule') + '</button></div>' +
        '<datalist id="hsp-nog-list">' + knownNames().map(function (n) { return '<option value="' + esc(n) + '">'; }).join('') + '</datalist>' +
        '</div>';
      showModal(bg);
      var q = function (s) { return bg.querySelector(s); };
      q('#hsp-e-action').value = r ? r.action : pre && pre.action === 'deny' ? 'deny' : 'allow';
      q('#hsp-e-enabled').checked = r ? r.enabled : true;
      q('#hsp-e-ports').value = r ? core.formatPortsText(r.ports) : pre && pre.ports ? core.formatPortsText(pre.ports) : '';
      q('#hsp-e-all').checked = r ? !!r.allTraffic : !!(pre && pre.allTraffic);
      q('#hsp-e-desc').value = r ? r.description : '';
      q('#hsp-e-desc').addEventListener('input', function () { st.edit.descTouched = true; });
      renderChips('sources');
      renderChips('destinations');
      bg.addEventListener('click', function (ev) {
        var b = ev.target.closest('[data-m]');
        if (!b) return;
        var m = b.getAttribute('data-m');
        if (m === 'cancel') closeEditor();
        else if (m === 'save') saveEditor();
        else if (m === 'whole') {
          var side = b.getAttribute('data-side');
          appGroups().forEach(function (n) { if (st.edit[side].indexOf(n) < 0) st.edit[side].push(n); });
          renderChips(side);
        } else if (m === 'rmchip') {
          var s2 = b.getAttribute('data-side');
          st.edit[s2].splice(+b.getAttribute('data-i'), 1);
          renderChips(s2, true);
        }
      });
      q('#hsp-e-action').focus();
    }

    // Shows a dialog: everything behind it is inert, so neither the mouse nor Tab reaches it. Escape closes it, and
    // Tab stays inside.
    function showModal(bg) {
      document.body.appendChild(bg);
      st.modal = bg;
      st.inerted = [];
      Array.prototype.forEach.call(document.body.children, function (el) {
        if (el !== bg && !el.inert) { el.inert = true; st.inerted.push(el); }
      });
      bg.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape') { ev.preventDefault(); closeEditor(); return; }
        if (ev.key !== 'Tab') return;
        var items = Array.prototype.filter.call(bg.querySelectorAll('button, input, select, textarea'), function (x) {
          return !x.disabled && x.offsetParent !== null;
        });
        if (!items.length) return;
        var a = items[0], z = items[items.length - 1];
        if (ev.shiftKey && document.activeElement === a) { ev.preventDefault(); z.focus(); }
        else if (!ev.shiftKey && document.activeElement === z) { ev.preventDefault(); a.focus(); }
      });
    }

    function renderChips(side, focus) {
      var box = st.modal.querySelector('.hsp-chips[data-side="' + side + '"]');
      var list = st.edit[side];
      box.innerHTML = list.map(function (n, i) {
        return '<span class="hsp-chip ' + edRefKind(n) + '">' + I.nog + '<span>' + esc(n) + '</span>' +
          '<button type="button" data-m="rmchip" data-side="' + side + '" data-i="' + i + '" aria-label="Remove ' + esc(n) + '">×</button></span>';
      }).join('') + '<input class="hsp-chipin" list="hsp-nog-list" placeholder="' + (list.length ? 'Add another NOG' : 'Type a NOG name') +
        '" spellcheck="false" aria-label="Add a NOG to the ' + (side === 'sources' ? 'consumer' : 'provider') + '">';
      var inp = box.querySelector('input');
      // Re-rendering removes the focused input, and the browser can fire events on it while that happens.
      function add(v) {
        if (!inp.isConnected) return;
        v = String(v || '').trim().replace(/,$/, '').trim();
        inp.value = '';
        if (v && list.indexOf(v) < 0) list.push(v);
        renderChips(side, true);
      }
      inp.addEventListener('keydown', function (ev) {
        if ((ev.key === 'Enter' || ev.key === ',') && inp.value.trim()) { ev.preventDefault(); add(inp.value); }
        else if (ev.key === 'Backspace' && !inp.value && list.length) { ev.preventDefault(); list.pop(); renderChips(side, true); }
      });
      // A pick from the suggestion list arrives as one replacement, not as typing.
      inp.addEventListener('input', function (ev) {
        if (ev.inputType === 'insertReplacementText' && knownNames().indexOf(inp.value.trim()) >= 0) add(inp.value);
      });
      if (focus) inp.focus();
    }

    function saveEditor() {
      var e = st.edit, bg = st.modal, p = edPolicy();
      var q = function (s) { return bg.querySelector(s); };
      Array.prototype.forEach.call(bg.querySelectorAll('.hsp-chips'), function (box) {
        var v = box.querySelector('input').value.trim();
        var side = box.getAttribute('data-side');
        if (v && e[side].indexOf(v) < 0) e[side].push(v);
      });
      var all = q('#hsp-e-all').checked;
      var parsed = core.parsePortsText(q('#hsp-e-ports').value);
      var errs = [];
      if (!e.sources.length) errs.push('Add at least one consumer NOG.');
      if (!e.destinations.length) errs.push('Add at least one provider NOG.');
      if (!all) {
        errs = errs.concat(parsed.errors);
        if (!parsed.entries.length && !parsed.errors.length) errs.push('Add protocols and ports, or tick All traffic.');
      }
      var known = knownNames();
      var unknown = e.sources.concat(e.destinations).filter(function (n) { return known.indexOf(n) < 0; });
      if (errs.length) {
        q('.hsp-merr').innerHTML = errs.map(function (x) { return '<div>' + esc(x) + '</div>'; }).join('');
        return;
      }
      var r = e.isNew ? { id: core.nextId(p.rules, 'r'), origin: e.origin, evidence: null } : edRule(e.id);
      r.action = q('#hsp-e-action').value === 'deny' ? 'deny' : 'allow';
      r.enabled = q('#hsp-e-enabled').checked;
      r.sources = e.sources.slice();
      r.destinations = e.destinations.slice();
      r.allTraffic = all;
      r.ports = parsed.entries;
      var desc = q('#hsp-e-desc').value.trim(), autoText = core.autoDescription(r.sources, r.destinations);
      if (!e.descTouched && (e.auto || !desc)) { r.description = autoText; r.autoDescription = true; }
      else { r.description = desc; r.autoDescription = desc === autoText; }
      if (e.isNew) p.rules.push(r);
      // Proposed NOGs offered with the rule join the policy when the rule uses them.
      e.newNogs.forEach(function (g) {
        if (r.sources.concat(r.destinations).indexOf(g.name) < 0 || p.nogs.some(function (x) { return x.name === g.name; })) return;
        var c = clone(g);
        c.id = core.nextId(p.nogs, 'n');
        p.nogs.push(c);
      });
      var target = st.edTarget;
      if (target) {
        closeEditor();
        target.onSave(r, unknown);
        return;
      }
      st.flashId = r.id;
      markDirty();
      closeEditor();
      if (unknown.length) flash('Saved. Not in the NOG lookup: ' + unknown.join(', ') + '. Check the names before you export.', 'err');
      else render();
    }

    function closeEditor() {
      st.edTarget = null;
      if (st.modal && st.modal.parentNode) st.modal.parentNode.removeChild(st.modal);
      st.inerted.forEach(function (el) { el.inert = false; });
      st.inerted = [];
      st.modal = null;
      st.edit = null;
      var o = st.opener;
      st.opener = null;
      if (o && o.isConnected && typeof o.focus === 'function') o.focus();
    }

    // ---------- the last replay of the open version (saved by the Replay tab) ----------

    var REPLAYS = 'hs_adm_replays';
    // The version a replay of cur is saved under: the one open, or 0 when nothing is saved yet.
    function replayVersion(cur) { return cur.viewing || (cur.latest ? core.draftVersion(cur.latest) : 0); }
    function replayData(rec) {
      try { return { rec: rec, totals: JSON.parse(rec.totals || '{}'), rules: JSON.parse(rec.rules || '{}') }; } catch (e) { return null; }
    }
    function loadReplay(cur) {
      var key = 'r.' + cur.key + '~' + replayVersion(cur);
      cur.replay = { key: key, loading: true, data: null };
      service.request('storage/collections/data/' + REPLAYS, 'GET', { query: JSON.stringify({ _key: key }), limit: 1, output_mode: 'json' }, {}, undefined, {},
        function (err, resp) {
          if (!cur.replay || cur.replay.key !== key) return;
          var list = resp && resp.data, rec = !err && Array.isArray(list) && list.length ? list[0] : null, data = null;
          if (rec) data = replayData(rec);
          cur.replay = { key: key, loading: false, data: data };
          if (st.visible && st.cur === cur) render();
        });
    }
    // The last replay, when it belongs to the version open now.
    function lastReplay(cur) {
      var r = cur.replay;
      return r && r.data && r.key === 'r.' + cur.key + '~' + replayVersion(cur) ? r.data : null;
    }
    // Rules of the open policy that decided no flow in the last replay, as rule numbers.
    function replayUnused(p, rp) {
      var out = [];
      p.rules.forEach(function (r, i) { var x = rp.rules[r.id]; if (r.enabled && x && !x.pairs) out.push(i + 1); });
      return out;
    }
    function replayStrip(cur, rp) {
      var t = rp.totals, rec = rp.rec, unused = replayUnused(cur.policy, rp);
      var changed = rec.hash !== core.replayHash(cur.policy);
      function pairs(c) { return t[c] ? t[c].pairs : 0; }
      return '<div class="hsp-banner replay"><b>Last replay</b> ' + esc(fmtStamp(rec.ran_at)) + (rec.ran_by ? ' by ' + esc(rec.ran_by) : '') +
        ', ' + esc(rec.range || '') + ': ' + hostPorts(pairs('would_deny')) + ' would be denied, ' + num(pairs('would_allow')) + ' would be allowed' +
        (unused.length ? ', ' + plural(unused.length, 'rule') + ' matched no flows' : '') + '.' +
        (changed ? ' The draft changed after this replay. Replay again to update the counts.' : '') +
        ' <button class="hsp-btn small" data-act="open-replay">Open Replay tab</button> <button class="hsp-btn small" data-act="replay-again">Replay again</button></div>';
    }
    // The replay counts host pairs per port: a pair seen on TCP 80 and 443 counts twice.
    function hostPorts(n) { return n === 1 ? '1 host pair and port' : num(n) + ' host pairs and ports'; }
    function replayCell(r) {
      var rp = st.rp, x = rp && rp.rules[r.id];
      if (!r.enabled) return '<span class="muted">Off</span>';
      if (!x) return '<span class="muted">Not replayed yet</span>';
      if (!x.pairs) return '<span class="hsp-rp none">No flows</span>';
      var verb = x.action === 'deny' ? 'denied' : 'allowed';
      // A host pair seen only in DPU policy logs has no flow count.
      if (!x.flows) return hostPorts(x.pairs) + ' ' + verb + '<br><span class="muted">policy logs only</span>';
      return num(x.flows) + ' flow' + (x.flows === 1 ? '' : 's') + ' ' + verb + '<br><span class="muted">' + hostPorts(x.pairs) + '</span>';
    }

    // ---------- for the Replay tab (hs_adm_replay.js) ----------

    // Saved drafts of one kind (import), latest versions only, newest first.
    function listDrafts(kind, cb) {
      kvQuery({ kind: kind }, { fields: '_key,draft,version,max_version,name,file,updated_at,updated_by,created_at,created_by', sort: 'updated_at:-1', limit: 1000 },
        function (err, list) {
          if (err) { cb(err, []); return; }
          cb(null, list.filter(function (r) { return String(r._key).indexOf('~') < 0; }));
        });
    }
    // The saved versions of draft key, newest first: [{ version, key, updated_at, updated_by, latest }].
    function versionsOf(key, cb) {
      kvFind(key, function (err, latest) {
        if (err || !latest) { cb(err || null, []); return; }
        var top = { version: core.draftVersion(latest), key: key, updated_at: latest.updated_at, updated_by: latest.updated_by, latest: true };
        kvQuery({ draft: key }, { fields: '_key,version,updated_at,updated_by', sort: 'version:-1', limit: 1000 }, function (err2, list) {
          var out = [top], seen = dict();
          seen[top.version] = 1;
          (list || []).forEach(function (r) {
            var v = core.draftVersion(r);
            if (r._key === key || seen[v] || r._key !== core.versionKey(key, v)) return;
            seen[v] = 1;
            out.push({ version: v, key: r._key, updated_at: r.updated_at, updated_by: r.updated_by, latest: false });
          });
          out.sort(function (a, b) { return b.version - a.version; });
          cb(err2 || null, out);
        });
      });
    }
    // One saved version (n, or the latest when n is 0): cb(err, rec, policy).
    function loadVersion(key, n, cb) {
      kvFind(n ? core.versionKey(key, n) : key, function (err, rec) {
        if (err || !rec) { cb(err || { message: 'not found', status: 404 }); return; }
        var pol;
        try { pol = core.fromDraftDoc(rec.doc); } catch (e) { cb({ message: e.message }); return; }
        cb(null, rec, pol);
      });
    }

    var replayHost = {
      service: service,
      user: function () { return st.user; },
      nogState: function () { return st.nog.state; },
      nogError: function () { return st.nog.error; },
      nogIndex: function () { return refIndex(); },
      collection: function () { return st.collection; },
      // The Policy tab's draft for the map's inputs, as the tab shows it: { cur } once its rules are built, else
      // { text } with the reason. open: true opens the VRF policy with All applications, as its button does.
      draft: function (open) {
        if (open) openScope();
        var r = current(true);
        if (r.ready && !r.cur.kvError) return { cur: r.cur };
        if (r.ready) return { text: r.cur.kvError };
        return { text: r.prompt ? 'With All applications, the Policy tab builds a policy for the map\'s VRF and prefixes. Open it to replay it.' : r.text,
          prompt: !!r.prompt, wait: !r.final && !r.prompt };
      },
      // A rule of the Policy tab's draft was changed or added on the Replay tab.
      changed: function (cur) {
        cur.dirty = true;
        if (st.visible && st.cur === cur) render();
      },
      editRule: function (target, id) { if (st.modal) return false; st.edTarget = target; openEditor(id); return !!st.modal; },
      addRule: function (target, pre) { if (st.modal) return false; st.edTarget = target; openEditor(null, pre); return !!st.modal; },
      // Save as new version for the Policy tab's draft, as its own button does. cb(err, message).
      saveDraftVersion: function (cur, cb) {
        if (st.saving) { cb({ message: 'A save is already running' }); return; }
        st.saving = true;
        saveVersionFor(cur, function (err, rec, text) {
          if (err) { saveFailed(err); cb(err); return; }
          saved(cur, rec, text);
          cb(null, text);
        });
      },
      // Saves an imported policy, or a new version of one: spec { key, policy }. cb(err, rec, message).
      saveImport: function (spec, cb) {
        saveVersionFor({ key: spec.key, kind: 'import', app: '', vrf: '*', scopeKey: '', policy: spec.policy }, cb);
      },
      listDrafts: listDrafts,
      // Names of every saved draft and version, so an import gets a name no saved policy has.
      listAllNames: function (cb) {
        kvQuery({}, { fields: '_key,name', limit: 50000 }, function (err, recs) {
          var seen = dict(), out = [];
          (recs || []).forEach(function (r) { if (r.name && !seen[r.name]) { seen[r.name] = 1; out.push(r.name); } });
          cb(err, out);
        });
      },
      versionsOf: versionsOf,
      loadVersion: loadVersion,
      errText: errText,
      fmtEpoch: fmtEpoch,
      fmtStamp: fmtStamp
    };

    return {
      replayHost: replayHost,
      // The Replay tab saved a replay of draft key: the strip and the column show it.
      // A replay of draft key ended. rec: the summary of a replay of unsaved changes, which is not saved, so the
      // tab keeps it while the changes are open; without rec, the saved summary is read again.
      replaySaved: function (key, rec) {
        Object.keys(st.cache).forEach(function (k) {
          var cur = st.cache[k];
          if (cur.key !== key) return;
          if (!rec) { loadReplay(cur); return; }
          if (!cur.dirty || rec.hash !== core.replayHash(cur.policy)) return;
          cur.replay = { key: 'r.' + key + '~' + replayVersion(cur), loading: false, data: replayData(rec) };
          if (st.visible && st.cur === cur) render();
        });
      },
      // While the tab is hidden, the NOG lookup and the draft still load, so Policy YAML on the map works at once.
      update: function () { st.stale = true; if (st.visible) refresh(); else current(false); },
      downloadYaml: downloadYaml,
      downloadReport: downloadReport,
      preparePrint: preparePrint,
      // The NOG lookup once it is read (name -> entry), for the map's names of hosts outside NOGs; null before.
      nogNames: function () { return st.nog.state === 'ok' ? st.nog.index : null; },
      // Opening the tab tries again what failed while it was closed: the NOG lookup and the draft.
      show: function () {
        st.visible = true;
        root.style.display = '';
        if (st.nog.state === 'error') st.nog.state = 'idle';
        if (st.cur) retryFailed(st.cur);
        refresh();
      },
      hide: function () { st.visible = false; st.pendingExport = null; root.style.display = 'none'; closeEditor(); },
      hasUnsaved: hasUnsaved
    };
  }

  return { create: create };
});
