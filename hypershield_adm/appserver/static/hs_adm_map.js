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

// Hypershield ADM map: tiered dependency graph per VRF, drawn as plain SVG.
// Group and host views, per application filter, details on click, and the Policy tab (hs_adm_policy.js).
// Group view draws hosts outside any NOG as the Policy tab proposes them: one box for hosts with the same
// dependencies, one per /24 or /64 for the others.
// Data: `hs_adm_pairs` macro (IPFIX edge summary plus DPU FWPOLICY syslog, enriched with NOG/NetBox names), for the
// VRF and the Source and Destination prefixes in the inputs above the map.
require([
  'splunkjs/mvc',
  'splunkjs/mvc/searchmanager',
  'splunkjs/mvc/simplexml/ready!'
], function (mvc, SearchManager) {
  'use strict';

  var SVGNS = 'http://www.w3.org/2000/svg';
  var NODE_W = 210, NODE_H = 48, COL_W = 330, ROW_H = 72, LANE_PAD = 46, TOP = 10;
  var ARC_BASE = 18, ARC_STEP = 14, SINK_GAP = 110;
  var SINK_ROLE = /^(world|internet|common-services|shared|dns|ntp)$/;
  var ALL = '__all__';
  var ROW_LIMIT = 5000; // the Row limit input's default; the search ends with | head <row limit>
  // The Row limit choices. Splunk's REST API returns at most 50,000 result rows ([restapi] maxresultrows).
  var ROW_LIMITS = [5000, 10000, 25000, 50000];
  // A view with more boxes or lines than this is not drawn until you ask. Measured in Splunk Web 10.6.2.5 in a
  // Chromium browser on a Mac: 1,000 boxes scrolled in about 0.5 s, 2,000 in 2.3 s, 3,000 in 5.9 s, and 50,000 kept the
  // page busy for over a minute.
  var DRAW_MAX_BOXES = 1500, DRAW_MAX_LINES = 3000;

  // hs_adm_policy_core.js holds the same naming rules for the Policy tab; test/unit/core.test.js keeps them identical.
  // NOG name = <application>-<role>. A name without a known role suffix is its own application.
  var ROLE_RE = /^(.*?)-(app-lb|app-servers|app-subnet|db-lb|db-servers|db-subnet|web|api|lb|app|db|clients|users|admins|world|internet|common-services|shared|dns|ntp|quarantine|vms|vrf-any|partner-[a-z0-9-]+)$/;
  // Overrides from the hs_app_map lookup (Setup page) win over the name convention.
  var appMap = {};
  function roleOf(group) {
    if (appMap[group] && appMap[group].tier) return appMap[group].tier;
    var m = ROLE_RE.exec(group || '');
    return m ? m[2] : '';
  }
  function tierHint(role) {
    if (/^(users|clients|admins|quarantine)$|^partner-/.test(role)) return 0;
    if (/^(app-lb|lb|web)$/.test(role)) return 1;
    if (/^(app|app-servers|app-subnet|api)$/.test(role)) return 2;
    if (role === 'db-lb') return 3;
    if (/^db/.test(role)) return 4;
    return 0;
  }
  function isSink(n) {
    // A subnet box has no role in its name: its hosts' traffic says whether it serves others or is the Internet.
    if (n.proposal && n.proposal.kind === 'net') return n.proposal.category === 'internet' || n.proposal.category === 'shared';
    return SINK_ROLE.test(roleOf(n.group));
  }
  function appOf(group, kind) {
    if (kind === 'ip') return null;
    if (appMap[group] && appMap[group].app) return appMap[group].app;
    var m = ROLE_RE.exec(group);
    return m ? m[1] : group;
  }

  var TABLE = ' | table vrf_name client client_app client_name client_kind server server_app server_name server_kind ' +
    'server_port proto port pair flows bytes deny seen decision policy ' +
    'client_map_app client_map_tier server_map_app server_map_tier | head ';
  // VRF names the map searches for. hs_adm_policy_core.js and the hs_adm_pairs(4) macro check the same set, and
  // test/unit/core.test.js keeps the two copies identical. Anything else could change the search, since a link
  // can set the VRF input to any text.
  var VRF_RE = /^(\*|[A-Za-z0-9_.:\/@+-]{1,64})$/;
  // The search while an input is not valid: no tokens, returns nothing, and its results are not drawn.
  var IDLE_SPL = '| makeresults count=0';

  // The VRF and prefix inputs reach the search only through inputs() below, which checks them first. The search
  // text is set as a plain string, so Splunk puts no token into it; only the time range comes from tokens.
  var search = null;

  var root = document.getElementById('hs-adm');
  var state = {
    rows: [], mode: 'group', app: ALL, showDenied: false, selected: null,
    view: 'map', loaded: false, range: { from: '', to: '' },
    block: '', q: null, searchScope: null, rowsScope: null, rowLimit: ROW_LIMIT, searchRowLimit: ROW_LIMIT, appVrf: null
  };

  root.innerHTML =
    '<div class="hsadm-bar">' +
    '  <span class="hsadm-tabs" role="tablist" aria-label="View">' +
    '    <button role="tab" data-view="map" class="hsadm-tab active" aria-selected="true">Map</button>' +
    '    <button role="tab" data-view="policy" class="hsadm-tab" aria-selected="false">Policy</button>' +
    '    <button role="tab" data-view="replay" class="hsadm-tab" aria-selected="false">Replay</button>' +
    '  </span>' +
    '  <label class="hsadm-lbl">Application <select class="hsadm-app"></select></label>' +
    '  <button data-mode="group" class="hsadm-btn hsadm-maponly active">Group view</button>' +
    '  <button data-mode="host" class="hsadm-btn hsadm-maponly">Host view</button>' +
    '  <label class="hsadm-lbl hsadm-maponly"><input type="checkbox" class="hsadm-denied"> Show denied</label>' +
    '  <button type="button" class="hsadm-btn hsadm-maponly hsadm-sidebtn" aria-controls="hsadm-details" aria-expanded="true">Hide details</button>' +
    '  <span class="hsadm-dl hsadm-maponly" role="group" aria-label="Download">Download' +
    '    <button type="button" class="hsadm-btn" data-dl="svg" title="Download the map as an SVG image">SVG</button>' +
    '    <button type="button" class="hsadm-btn" data-dl="png" title="Download the map as a PNG image">PNG</button>' +
    '    <button type="button" class="hsadm-btn" data-dl="policy">Policy YAML</button>' +
    '    <button type="button" class="hsadm-btn" data-dl="pdf" title="Download one PDF with the map and its policy">PDF report</button>' +
    '  </span>' +
    '  <span class="hsadm-legend hsadm-maponly">' +
    '    <i class="lg nog"></i>NOG <i class="lg proposed"></i>Proposed NOG <i class="lg netbox"></i>NetBox name <i class="lg ip"></i>Unmapped IP' +
    '    <i class="lg subnet"></i>Subnet (/24 or /64)' +
    '    <i class="le permit"></i>Permit <i class="le logonly"></i>Policy log only <i class="le deny"></i>Deny or dropped <i class="le none"></i>No policy log' +
    '  </span>' +
    '  <span class="hsadm-status hsadm-maponly"></span>' +
    '  <span class="hsadm-note hsadm-maponly"></span>' +
    '</div>' +
    '<div class="hsadm-printhead"></div>' +
    '<div class="hsadm-pending" role="status" style="display:none"></div>' +
    '<div class="hsadm-busy" role="status" aria-live="polite" style="display:none"><span class="hsadm-spin" aria-hidden="true"></span>' +
    '<span class="hsadm-busytext"></span></div>' +
    '<div class="hsadm-main"><div class="hsadm-canvas"></div><div class="hsadm-side" id="hsadm-details"></div></div>' +
    '<div class="hsadm-policy" style="display:none"></div>' +
    '<div class="hsadm-replay" style="display:none"></div>';

  var canvas = root.querySelector('.hsadm-canvas');
  var side = root.querySelector('.hsadm-side');
  var printHead = root.querySelector('.hsadm-printhead');
  var status = root.querySelector('.hsadm-status');
  var noteEl = root.querySelector('.hsadm-note');
  var busyEl = root.querySelector('.hsadm-busy'), busyText = root.querySelector('.hsadm-busytext');
  var pendingEl = root.querySelector('.hsadm-pending');
  var appSel = root.querySelector('.hsadm-app');

  // What the Policy tab builds from: the same rows, application, VRF and time range as the map.
  function policyContext() {
    var t = mvc.Components.getInstance('submitted') || mvc.Components.getInstance('default');
    function tok(k) { var v = t && t.get ? t.get(k) : null; return v == null ? '' : String(v); }
    return {
      rows: state.rows, app: state.app, appMap: appMap, vrf: tok('vrf') || '*',
      earliest: tok('tr.earliest'), latest: tok('tr.latest'), from: state.range.from, to: state.range.to,
      truncated: state.rows.length >= state.rowLimit, rowLimit: state.rowLimit,
      loading: !state.loaded, failed: !!state.failed, error: state.error || '',
      scope: state.rowsScope && state.rowsScope.active ? state.rowsScope : null, block: state.block
    };
  }
  // The Policy tab loads on its own, so the map keeps working even if the tab's files fail to load.
  // Splunk serves app files with a one-year cache, and only the view's own files carry the app build number in
  // their URL. So the tab's files load from the versioned folder of the view's stylesheet, and an upgrade reaches
  // every browser. Without that stylesheet link they load by module id, from the unversioned folder.
  function staticBase() {
    var links = document.querySelectorAll('link[rel="stylesheet"]');
    for (var i = 0; i < links.length; i++) {
      var m = /^(.*\/app\/hypershield_adm)\/hs_adm_map\.css(?:[?#].*)?$/.exec(links[i].getAttribute('href') || '');
      if (!m) continue;
      try {
        require.config({ paths: { hypershield_adm_static: m[1] } });
        return 'hypershield_adm_static/';
      } catch (e) { break; }
    }
    return '../app/hypershield_adm/';
  }
  var BASE = staticBase();
  var policyEl = root.querySelector('.hsadm-policy');
  // Until the tab's files arrive, a Policy YAML or PDF report click is remembered and run once they do.
  var yamlAsked = false, pdfAsked = false;
  var policy = { update: function () {}, show: function () {}, hide: function () {}, downloadYaml: function () { yamlAsked = true; },
    downloadReport: function () { pdfAsked = true; status.textContent = 'Loading the report files...'; }, preparePrint: function () { return false; } };
  var replayEl = root.querySelector('.hsadm-replay');
  var replay = { update: function () {}, show: function () {}, hide: function () {} };
  // The map's data or inputs changed: both tabs follow.
  function tabsUpdate() { policy.update(); replay.update(); }
  // The Replay tab uses the Policy tab's drafts, NOG lookup and rule editor, so it loads after it.
  function loadReplay() {
    require([BASE + 'hs_adm_replay'], function (replayTab) {
      replay = replayTab.create({ mvc: mvc, app: 'hypershield_adm', container: replayEl, host: policy.replayHost, getContext: policyContext,
        openPolicy: function () { setView('policy'); },
        onSummary: function (key, rec) { if (policy.replaySaved) policy.replaySaved(key, rec); } });
      if (state.view === 'replay') replay.show();
    }, function (err) {
      replayEl.innerHTML = '<div class="hsadm-empty">The Replay tab could not load: ' + esc(err && err.message) +
        '. Check the browser console, and that hs_adm_replay.js and js-yaml.js are in the app\'s appserver/static folder.</div>';
    });
  }
  require([BASE + 'hs_adm_policy'], function (policyTab) {
    policy = policyTab.create({ mvc: mvc, app: 'hypershield_adm', container: policyEl, getContext: policyContext,
      mapReport: mapReport, notify: function (text) { status.textContent = text; },
      openReplay: function () { setView('replay'); },
      // The draft or the NOG lookup finished loading: the Replay tab offers the draft.
      onState: function () { replay.update(); },
      replayAgain: function () { setView('replay'); if (replay.replayDraft) replay.replayDraft(); },
      // The NOG lookup is read: proposed names avoid its names, as in the Policy tab, so grouped boxes are renamed.
      onNogs: function () {
        nogSeq++;
        if (state.mode === 'group' && state.loaded && !state.block && Object.keys(grouping.byHost).length) render();
      } });
    if (yamlAsked) policy.downloadYaml();
    if (pdfAsked) policy.downloadReport();
    if (state.view === 'policy') policy.show();
    else policy.update();   // map data may have arrived first: start loading the NOG lookup and the draft
    loadReplay();
  }, function (err) {
    policyEl.innerHTML = '<div class="hsadm-empty">The Policy tab could not load: ' + esc(err && err.message) +
      '. Check the browser console, and that hs_adm_policy.js and hs_adm_policy_core.js are in the app\'s appserver/static folder.</div>';
  });

  function setView(v) {
    state.view = v;
    root.classList.toggle('hsadm-viewpolicy', v !== 'map');
    policyEl.style.display = v === 'policy' ? '' : 'none';
    replayEl.style.display = v === 'replay' ? '' : 'none';
    Array.prototype.forEach.call(root.querySelectorAll('.hsadm-tab'), function (t) {
      var on = t.getAttribute('data-view') === v;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    if (v === 'policy') policy.show(); else policy.hide();
    if (v === 'replay') replay.show(); else replay.hide();
    try {
      history.replaceState(history.state, '', location.pathname + location.search + (v === 'map' ? '' : '#' + v));
    } catch (e) { /* the view still switches */ }
  }
  Array.prototype.forEach.call(root.querySelectorAll('.hsadm-tab'), function (t) {
    t.addEventListener('click', function () { setView(t.getAttribute('data-view')); });
  });

  Array.prototype.forEach.call(root.querySelectorAll('.hsadm-btn[data-mode]'), function (b) {
    b.addEventListener('click', function () {
      state.mode = b.getAttribute('data-mode');
      state.selected = null;
      Array.prototype.forEach.call(root.querySelectorAll('.hsadm-btn[data-mode]'), function (x) {
        x.classList.toggle('active', x === b);
      });
      render();
    });
  });

  // The Details panel can be hidden so the map uses the full width. The choice is kept in this browser, and the
  // panel comes back when you click a node or a dependency.
  var SIDE_KEY = 'hypershield_adm.map.details';
  var sideBtn = root.querySelector('.hsadm-sidebtn');
  function sideShown() { return !root.classList.contains('hsadm-noside'); }
  function setSide(show, remember) {
    root.classList.toggle('hsadm-noside', !show);
    sideBtn.textContent = show ? 'Hide details' : 'Show details';
    sideBtn.setAttribute('aria-expanded', show ? 'true' : 'false');
    if (remember !== false) {
      try { window.localStorage.setItem(SIDE_KEY, show ? 'shown' : 'hidden'); } catch (e) { /* kept for this page only */ }
    }
  }
  try { if (window.localStorage.getItem(SIDE_KEY) === 'hidden') setSide(false, false); } catch (e) { /* shown */ }
  sideBtn.addEventListener('click', function () { setSide(!sideShown()); });
  side.addEventListener('click', function (ev) {
    if (ev.target.closest && ev.target.closest('.hsadm-sideclose')) { setSide(false); sideBtn.focus(); }
  });

  // Downloads: the map as SVG or PNG, as drawn now, and the policy as YAML through the Policy tab.
  Array.prototype.forEach.call(root.querySelectorAll('.hsadm-btn[data-dl]'), function (b) {
    b.addEventListener('click', function () {
      var kind = b.getAttribute('data-dl');
      if (kind === 'svg') downloadSvg();
      else if (kind === 'png') downloadPng();
      else if (kind === 'pdf') policy.downloadReport();
      else { policy.downloadYaml(); setView('policy'); }
    });
  });
  appSel.addEventListener('change', function () {
    state.app = appSel.value; state.selected = null; render(); tabsUpdate();
  });
  root.querySelector('.hsadm-denied').addEventListener('change', function (ev) {
    state.showDenied = ev.target.checked; state.selected = null; render();
  });

  // ---------- inputs: VRF and prefixes ----------

  // The core (hs_adm_policy_core.js) reads the prefix fields. If it does not load, the map still searches whole
  // VRFs, and says so when a prefix field holds something.
  var core = null, coreError = '';
  function tokenModel() { return mvc.Components.getInstance('submitted') || mvc.Components.getInstance('default'); }
  function tok(k) { var t = tokenModel(), v = t && t.get ? t.get(k) : null; return v == null ? '' : String(v); }
  // The search for the inputs as they are now: { vrf, scope, spl, notes } or { error } when an input is not valid.
  function inputs() {
    var vrf = tok('vrf') || '*', from = tok('src_prefixes'), to = tok('dst_prefixes'), lim = tok('row_limit') || String(ROW_LIMIT);
    var q = { vrf: vrf, scope: null, spl: '', notes: [], error: '', rowLimit: ROW_LIMIT };
    if (!VRF_RE.test(vrf)) {
      q.error = core ? core.vrfError(vrf) : 'The VRF "' + cut(vrf, 40) + '" has characters the map does not search for.';
      return q;
    }
    if (!/^\d{1,6}$/.test(lim) || ROW_LIMITS.indexOf(+lim) < 0) {
      q.error = 'Row limit "' + cut(lim, 20) + '" is not one of ' + ROW_LIMITS.map(fmtInt).join(', ') + '.';
      return q;
    }
    q.rowLimit = +lim;
    if (!core) {
      if (/\S/.test(from + to)) {
        q.error = 'The prefix fields need hs_adm_policy_core.js, which did not load' + (coreError ? ' (' + coreError + ')' : '') +
          '. Clear them to see the whole VRF.';
        return q;
      }
      q.spl = '`hs_adm_pairs("' + vrf + '", "*", "*", "one")`' + TABLE + q.rowLimit;
      return q;
    }
    q.scope = core.scopeOf(from, to, tok('prefix_dir'));
    if (q.scope.error) { q.error = q.scope.error; return q; }
    q.notes = q.scope.notes;
    var call = core.pairsCall(vrf, q.scope);
    if (!call) { q.error = 'The inputs cannot go into a search.'; return q; }
    q.spl = call + TABLE + q.rowLimit;
    return q;
  }
  // Runs the search for the inputs, or stops and says which input is wrong.
  // The line under the toolbar: how prefix entries were read, and whether the search hit its row limit.
  function showNotes() {
    var notes = state.q && !state.block ? state.q.notes.slice() : [];
    if (!state.block && state.loaded && !state.failed && state.rows.length >= state.rowLimit) {
      notes.push('The search stopped at its ' + fmtInt(state.rowLimit) + '-row limit, so some dependencies are missing. ' +
        (state.rowLimit < ROW_LIMITS[ROW_LIMITS.length - 1] ? 'Raise the Row limit, narrow' : 'Narrow') +
        ' the prefixes, pick one VRF or shorten the time range.');
    }
    noteEl.textContent = notes.join(' ');
    noteEl.style.display = notes.length ? '' : 'none';
  }
  function applyInputs() {
    var q = inputs();
    state.q = q;
    if (q.error) {
      state.block = q.error;
      state.rows = []; state.loaded = true; state.failed = false; state.error = '';
      showNotes();
      state.rowsVrf = q.vrf; state.rowsScope = null; state.range = { from: '', to: '' };
      rowsSeq++;
      busy(false);
      if (search && search.settings.get('search') !== IDLE_SPL) search.settings.set('search', IDLE_SPL);
      render(); tabsUpdate();   // the Application list keeps its choice for when the inputs are fixed
      return;
    }
    var was = state.block;
    state.block = '';
    showNotes();
    if (!search) return;
    if (search.settings.get('search') !== q.spl) search.settings.set('search', q.spl);
    else if (was) search.startSearch();
  }

  function startSearch() {
    var q = inputs();
    state.q = q;
    search = new SearchManager({
      id: 'hs_adm_map_search',
      search: q.error ? IDLE_SPL : q.spl,
      earliest_time: mvc.tokenSafe('$tr.earliest$'),
      latest_time: mvc.tokenSafe('$tr.latest$'),
      preview: false
    }, { tokens: true, tokenNamespace: 'submitted' });   // the time range reaches the search when Submit is pressed
    // The Policy tab waits while a search runs, and refuses to build from the rows of an earlier search that failed.
    // While an input is not valid, the idle search's events change nothing.
    search.on('search:start', function () {
      if (state.block) return;
      status.textContent = 'Searching...';
      state.searchVrf = state.q ? state.q.vrf : vrfToken();
      state.searchScope = state.q ? state.q.scope : null;
      state.searchRowLimit = state.q ? state.q.rowLimit : ROW_LIMIT;
      busy(true);
      state.loaded = false;
      state.failed = false;
      state.error = '';
      showNotes();
      tabsUpdate();
    });
    search.on('search:progress', function (p) {
      var c = (p && p.content) || {};
      if (!state.block && typeof c.doneProgress === 'number') { busyPct = Math.round(c.doneProgress * 100) + '%'; showBusy(); }
    });
    search.on('search:cancelled', function () { busy(false); });
    search.on('search:failed search:error', function (a, b) {
      busy(false);
      if (state.block) return;
      var m = a && a.content && a.content.messages;
      state.error = m && m.length ? m.map(function (x) { return x.text; }).join(' ') : typeof a === 'string' ? a : (b && b.message) || '';
      status.textContent = 'Search failed';
      state.loaded = true;
      state.failed = true;
      tabsUpdate();
    });
    search.on('search:done', function (p) {
      busy(false);
      if (state.block) return;
      var c = (p && p.content) || {};
      state.range = { from: c.earliestTime || '', to: c.latestTime || '' };
      if (c.resultCount === 0) {
        state.rows = []; state.rowsVrf = rowsVrf(); state.rowsScope = state.searchScope; state.rowLimit = state.searchRowLimit; rowsSeq++;
        state.loaded = true; state.failed = false; fillApps(); render(); tabsUpdate();
      }
    });
    var results = search.data('results', { count: 0, output_mode: 'json_rows' });
    results.on('data', function () {
      if (state.block) return;
      var d = results.data();
      appMap = {};
      state.rows = d.rows.map(function (r) {
        var o = {};
        d.fields.forEach(function (k, i) { o[k] = r[i]; });
        if (o.client_map_app || o.client_map_tier) appMap[o.client_app] = { app: o.client_map_app, tier: o.client_map_tier };
        if (o.server_map_app || o.server_map_tier) appMap[o.server_app] = { app: o.server_map_app, tier: o.server_map_tier };
        return o;
      }).map(function (o) {
        o.flows = +o.flows || 0;
        o.bytes = +o.bytes || 0;
        o.deny = String(o.deny) === '1';
        o.decision = [].concat(o.decision || []);
        o.policy = [].concat(o.policy || []);
        o.client_appname = appOf(o.client_app, o.client_kind);
        o.server_appname = appOf(o.server_app, o.server_kind);
        return o;
      });
      state.rowsVrf = rowsVrf();
      state.rowsScope = state.searchScope;
      state.rowLimit = state.searchRowLimit;
      rowsSeq++;
      state.selected = null;
      state.loaded = true;
      state.failed = false;
      fillApps();
      render();
      tabsUpdate();
    });
    var t = tokenModel();
    if (t && t.on) t.on('change:vrf change:src_prefixes change:dst_prefixes change:prefix_dir change:row_limit', applyInputs);
    var d = mvc.Components.getInstance('default');
    if (d && d !== t && d.on) d.on('change', pendingCheck);
    if (t && t.on) t.on('change', pendingCheck);
    if (q.error) applyInputs();
    else showNotes();
  }

  // The banner over the map while a search runs: what is searched, Splunk's progress and the time so far.
  var busyTimer = null, busyStart = 0, busyPct = '';
  function showBusy() {
    var q = state.q || {}, parts = [q.vrf && q.vrf !== '*' ? 'VRF ' + q.vrf : 'all VRFs'];
    if (q.scope && q.scope.active) parts.push('prefixes: ' + q.scope.text);
    parts.push('up to ' + fmtInt(q.rowLimit || ROW_LIMIT) + ' rows');
    if (busyPct) parts.push(busyPct);
    parts.push(Math.floor((Date.now() - busyStart) / 1000) + ' s');
    busyText.textContent = 'Searching ' + parts.join(' · ');
  }
  function busy(on) {
    clearInterval(busyTimer);
    busyTimer = null;
    root.classList.toggle('hsadm-searching', !!on);
    busyEl.style.display = on ? '' : 'none';
    if (!on) return;
    busyStart = Date.now();
    busyPct = '';
    showBusy();
    busyTimer = setInterval(showBusy, 1000);
  }
  // With the Submit button, Splunk keeps edited inputs in the default token model until Submit. The line above the map
  // says when they differ from the inputs of the map on screen.
  var FORM_TOKENS = ['vrf', 'src_prefixes', 'dst_prefixes', 'prefix_dir', 'row_limit', 'tr.earliest', 'tr.latest'];
  function pendingCheck() {
    var d = mvc.Components.getInstance('default'), sub = mvc.Components.getInstance('submitted');
    var changed = !!(d && sub && d !== sub) && FORM_TOKENS.some(function (k) {
      var a = d.get('form.' + k);
      if (a === undefined) return false;
      var b = sub.get(k);
      return String(a == null ? '' : a) !== String(b == null ? '' : b);
    });
    pendingEl.textContent = changed ? 'The inputs above have changed. Press Submit to search with them.' : '';
    pendingEl.style.display = changed ? '' : 'none';
  }
  function fmtInt(n) { return Number(n).toLocaleString('en-US'); }
  noteEl.style.display = 'none';
  require([BASE + 'hs_adm_policy_core'], function (c) { core = c; startSearch(); }, function (err) {
    coreError = (err && err.message) || String(err);
    startSearch();
  });
  hintInputs();

  function rowsVrf() { return state.searchVrf == null ? vrfToken() : state.searchVrf; }
  // Export > Print, or the browser's own print: the map on the first page and the policy after it, when one
  // application is shown and its policy is ready. Otherwise only the view on screen prints.
  window.addEventListener('beforeprint', function () {
    var both = !!(state.loaded && !state.failed && !state.block && policy.preparePrint());
    root.classList.toggle('hsadm-printboth', both);
  });
  window.addEventListener('afterprint', function () { root.classList.remove('hsadm-printboth'); });
  setView(/^#(policy|replay)$/.test(location.hash) ? location.hash.slice(1) : 'map');

  // Example text in the prefix inputs. Simple XML has no placeholder setting, and the inputs can appear a moment
  // after this script runs.
  function hintInputs(tries) {
    var hints = { hs_src_prefixes: 'any, or 10.20.0.0/16, !10.20.9.0/24', hs_dst_prefixes: 'any, or 10.30.1.0/24, 2001:db8::/48' };
    var left = 0;
    Object.keys(hints).forEach(function (id) {
      var box = document.querySelector('#' + id + ' input[type="text"], input#' + id);
      if (box) {
        if (!box.getAttribute('placeholder')) box.setAttribute('placeholder', hints[id]);
        box.setAttribute('title', 'Prefixes or addresses, IPv4 or IPv6, separated by commas or spaces. ' +
          'Put ! in front of a prefix to leave it out. Empty means any address.');
      } else left++;
    });
    if (left && (tries || 0) < 20) setTimeout(function () { hintInputs((tries || 0) + 1); }, 250);
  }

  // Enter in a prefix box submits the form, as in most web forms; Splunk's own text input waits for Submit.
  document.addEventListener('keyup', function (ev) {
    if ((ev.key !== 'Enter' && ev.keyCode !== 13) || ev.isComposing) return;
    var t = ev.target;
    if (!t || !t.closest || !t.closest('#hs_src_prefixes, #hs_dst_prefixes')) return;
    setTimeout(function () {
      var b = document.querySelector('.dashboard-form-submit button, #submit button');
      if (b && !b.disabled) b.click();
    }, 0);
  });

  // Policy YAML: with one application, that application's policy; with All applications, the policy for every
  // dependency in the map's VRF and prefixes.
  function policyButton() {
    var pb = root.querySelector('.hsadm-btn[data-dl="policy"]');
    pb.title = !state.app || state.app === ALL ? 'Open the Policy tab and download the policy for the map\'s VRF and prefixes as YAML'
      : 'Open the Policy tab and download this application\'s policy as YAML';
  }
  policyButton();

  // Applications ranked by how many groups they have. The map shows All applications until you pick one, and again after
  // a change of VRF, or when the application you picked is not in the new data.
  function fillApps() {
    var count = {};
    state.rows.forEach(function (r) {
      [[r.client_appname, r.client_app], [r.server_appname, r.server_app]].forEach(function (p) {
        if (p[0]) (count[p[0]] = count[p[0]] || {})[p[1]] = 1;
      });
    });
    var apps = Object.keys(count).sort(function (a, b) {
      return Object.keys(count[b]).length - Object.keys(count[a]).length || a.localeCompare(b);
    });
    if (state.appVrf != null && state.appVrf !== state.rowsVrf) state.app = ALL;
    state.appVrf = state.rowsVrf;
    if (!state.app || (state.app !== ALL && apps.indexOf(state.app) < 0)) state.app = ALL;
    appSel.innerHTML = '<option value="' + ALL + '">All applications</option>' + apps.map(function (a) {
      return '<option value="' + esc(a) + '">' + esc(a) + ' (' + Object.keys(count[a]).length + ' groups)</option>';
    }).join('');
    appSel.value = state.app;
  }

  function el(tag, attrs, parent) {
    var e = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (parent) parent.appendChild(e);
    return e;
  }

  function fmtBytes(b) {
    var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1) : b) + ' ' + u[i];
  }

  function edgeClass(e) {
    if (e.deny) return 'deny';
    if (e.permit) return e.ipfix ? 'permit' : 'logonly';
    return 'none';
  }

  // Collapse IP level rows into nodes and edges for the current mode and application.
  // Hosts outside NOGs in Group view, grouped as the Policy tab proposes them (deriveRules in hs_adm_policy_core.js):
  // hosts with exactly the same dependencies share one box, and the others one box per /24 (IPv4) or /64 (IPv6) when
  // two or more are in it. Worked out once per search result, application, Show denied and NOG lookup.
  var grouping = { sig: '', byHost: {} }, rowsSeq = 0, nogSeq = 0;
  function hostGroups() {
    if (!core || state.mode !== 'group') return {};
    var sig = rowsSeq + '|' + state.app + '|' + (state.showDenied ? 1 : 0) + '|' + nogSeq;
    if (grouping.sig === sig) return grouping.byHost;
    var byHost = {};
    try {
      var all = state.app === ALL, vrf = drawnVrf(), sc = state.rowsScope && state.rowsScope.active ? state.rowsScope : null;
      var d = core.deriveRules(state.rows, { app: all ? '' : state.app, scope: sc, base: all ? core.scopeBase(vrf, sc) : '', vrf: vrf,
        appMap: appMap, includeDenied: state.showDenied, knownNames: policy.nogNames ? policy.nogNames() : null });
      d.groups.forEach(function (g) {
        if (g.kind !== 'one') g.hosts.forEach(function (h) { byHost[g.vrf + '|' + h.ip] = g; });
      });
    } catch (e) {
      if (window.console && console.error) console.error('Hypershield ADM map: hosts outside NOGs could not be grouped', e);
    }
    grouping = { sig: sig, byHost: byHost };
    return byHost;
  }

  function buildGraph() {
    var nodes = {}, edges = {}, proposals = hostGroups();
    function node(vrf, ip, group, name, kind, appname) {
      // Host view expands the application tiers only; shared services and the Internet stay one node each.
      var asGroup = state.mode === 'group' || SINK_ROLE.test(roleOf(group));
      var pg = state.mode === 'group' && kind !== 'nog' ? proposals[vrf + '|' + ip] : null;
      var key = pg ? vrf + '|#' + pg.name : asGroup ? vrf + '|' + group : vrf + '|' + ip;
      var n = nodes[key];
      if (!n) {
        n = nodes[key] = pg ? {
          key: key, vrf: vrf, group: pg.name, appname: '', kind: pg.kind === 'net' ? 'subnet' : 'proposed', members: {}, collapsed: true,
          label: pg.kind === 'net' ? pg.cidr : pg.name, sub: '', proposal: pg
        } : {
          key: key, vrf: vrf, group: group, appname: appname, kind: kind, members: {}, collapsed: asGroup,
          label: asGroup ? group : (name || ip),
          sub: asGroup ? '' : (group !== (name || ip) ? group : ip)
        };
      }
      n.members[ip] = name || '';
      return n;
    }
    state.rows.forEach(function (r) {
      if (r.deny && !state.showDenied) return;
      if (state.app !== ALL && r.client_appname !== state.app && r.server_appname !== state.app) return;
      var c = node(r.vrf_name, r.client, r.client_app, r.client_name, r.client_kind, r.client_appname);
      var s = node(r.vrf_name, r.server, r.server_app, r.server_name, r.server_kind, r.server_appname);
      // Traffic between hosts of one group (for example database replication) is drawn as a loop on the group.
      if (c === s && !c.collapsed) return;
      var k = c.key + '>' + s.key + (r.deny ? '#deny' : '');
      var e = edges[k] || (edges[k] = {
        key: k, from: c, to: s, ports: {}, policies: {}, flows: 0, bytes: 0, pairs: {}, deny: r.deny
      });
      e.ports[r.port] = (e.ports[r.port] || 0) + r.flows;
      e.flows += r.flows;
      e.bytes += r.bytes;
      e.pairs[r.client + '>' + r.server] = 1;
      if (r.seen === 'ipfix') e.ipfix = true;
      r.policy.forEach(function (p) { if (p) e.policies[p] = r.deny ? 'deny' : 'permit'; });
      if (r.decision.indexOf('permit') >= 0) e.permit = true;
    });
    return { nodes: nodes, edges: Object.keys(edges).map(function (k) { return edges[k]; }) };
  }

  // Longest path layering, capped so cycles cannot loop forever, then one barycenter pass.
  // The 1.1.0 loop below can pass over every line once per box where traffic runs in a circle. Up to this much work it
  // still sets the ranks, so maps of 1.1.0 size keep their layout. Above it, a linear-time ranking takes over; where no
  // traffic runs in a circle, both give the same ranks.
  var LAYOUT_EXACT_WORK = 25000000;
  function layoutLane(nodes, edges) {
    var n = nodes.length;
    // The role in the NOG name gives a minimum tier, so a tier with no observed upstream still sits in order.
    nodes.forEach(function (x) { x.rank = tierHint(roleOf(x.group)); });
    if (n * edges.length <= LAYOUT_EXACT_WORK) {
      for (var it = 0; it < n; it++) {
        var changed = false;
        edges.forEach(function (e) {
          if (e.to.rank < e.from.rank + 1 && e.from.rank + 1 < n + 5) {
            e.to.rank = e.from.rank + 1;
            changed = true;
          }
        });
        if (!changed) break;
      }
    } else {
      rankLinear(nodes, edges);
    }
    // Each box's callers, listed once, so the barycenter pass reads only a box's own lines.
    var preds = {};
    edges.forEach(function (e) { (preds[e.to.key] = preds[e.to.key] || []).push(e.from); });
    var cols = [];
    nodes.forEach(function (x) { (cols[x.rank] = cols[x.rank] || []).push(x); });
    cols = cols.filter(Boolean);
    var rows = 0;
    cols.forEach(function (col, ci) {
      col.forEach(function (x) {
        var sum = 0, cnt = 0;
        (preds[x.key] || []).forEach(function (f) { if (f.col !== undefined) { sum += f.row; cnt++; } });
        x.bary = cnt ? sum / cnt : 0;
      });
      col.sort(function (a, b) { return a.bary - b.bary || a.label.localeCompare(b.label); });
      col.forEach(function (x, ri) { x.col = ci; x.row = ri; });
      if (col.length > rows) rows = col.length;
    });
    return { cols: cols.length, rows: rows };
  }
  // Longest-path ranks in time proportional to boxes plus lines: lines that close a circle are found with a depth-first
  // search and left out, then ranks are pushed along the rest in topological order.
  function rankLinear(nodes, edges) {
    var idx = {}, out = [], seen = [], back = {};
    nodes.forEach(function (x, i) { idx[x.key] = i; out.push([]); seen.push(0); });
    edges.forEach(function (e, ei) {
      var a = idx[e.from.key], b = idx[e.to.key];
      if (a !== undefined && b !== undefined) out[a].push({ to: b, ei: ei });
    });
    for (var s0 = 0; s0 < nodes.length; s0++) {
      if (seen[s0]) continue;
      var stack = [[s0, 0]];
      seen[s0] = 1;
      while (stack.length) {
        var top = stack[stack.length - 1], u = top[0];
        if (top[1] < out[u].length) {
          var o = out[u][top[1]++];
          if (seen[o.to] === 1) back[o.ei] = true;
          else if (!seen[o.to]) { seen[o.to] = 1; stack.push([o.to, 0]); }
        } else {
          seen[u] = 2;
          stack.pop();
        }
      }
    }
    var indeg = nodes.map(function () { return 0; }), queue = [], head = 0;
    out.forEach(function (list) { list.forEach(function (o) { if (!back[o.ei]) indeg[o.to]++; }); });
    indeg.forEach(function (d, i) { if (!d) queue.push(i); });
    while (head < queue.length) {
      var v = queue[head++];
      out[v].forEach(function (o) {
        if (back[o.ei]) return;
        if (nodes[o.to].rank < nodes[v].rank + 1) nodes[o.to].rank = nodes[v].rank + 1;
        if (!--indeg[o.to]) queue.push(o.to);
      });
    }
  }

  function render() {
    canvas.innerHTML = '';
    printHead.textContent = headText();
    policyButton();
    state.notDrawn = 0;
    if (state.block) {
      status.textContent = 'Not searched';
      canvas.innerHTML = '<div class="hsadm-empty hsadm-blocked" role="alert">' + esc(state.block) +
        ' The map searches again when the inputs above are valid.</div>';
      showSide(null);
      return;
    }
    showNotes();
    var g = buildGraph();
    var all = Object.keys(g.nodes).map(function (k) { return g.nodes[k]; });
    status.textContent = all.length + ' nodes, ' + g.edges.length + ' dependencies';
    var viewKey = rowsSeq + '|' + state.mode + '|' + state.app + '|' + (state.showDenied ? 1 : 0);
    if ((all.length > DRAW_MAX_BOXES || g.edges.length > DRAW_MAX_LINES) && state.drawAnyway !== viewKey) {
      state.notDrawn = all.length;
      status.textContent += ' (not drawn)';
      canvas.innerHTML = '<div class="hsadm-empty hsadm-toobig" role="status"><p>This view has ' + fmtInt(all.length) + ' boxes and ' +
        fmtInt(g.edges.length) + ' lines. The map draws up to ' + fmtInt(DRAW_MAX_BOXES) + ' boxes and ' + fmtInt(DRAW_MAX_LINES) +
        ' lines at once, so the browser stays responsive.</p><p>' + (state.mode === 'host' ? 'Use Group view, pick' : 'Pick') +
        ' one application, or narrow the prefixes. The Policy tab still uses every row.</p>' +
        '<p><button type="button" class="hsadm-btn hsadm-drawanyway">Draw anyway</button> <span class="muted">This can keep the browser busy for minutes.</span></p></div>';
      canvas.querySelector('.hsadm-drawanyway').addEventListener('click', function () {
        state.drawAnyway = viewKey;
        status.textContent = 'Drawing...';
        setTimeout(render, 30);
      });
      showSide(null);
      return;
    }
    if (!all.length) {
      canvas.innerHTML = '<div class="hsadm-empty">' + (scopeText() ? 'No flows inside these prefixes in this time range.' :
        'No flows in this time range.') + '</div>';
      showSide(null);
      return;
    }

    var lanes = {};
    all.forEach(function (x) { (lanes[x.vrf] = lanes[x.vrf] || []).push(x); });
    var laneNames = Object.keys(lanes).sort();
    var y = TOP, maxW = 0, laneBoxes = [];
    laneNames.forEach(function (v) {
      var ln = lanes[v];
      ln.forEach(function (x) { delete x.col; delete x.row; });
      // Shared services and the Internet sit in their own row under the tiers, since every tier talks to them.
      var main = ln.filter(function (x) { return !isSink(x); });
      var sinks = ln.filter(isSink).sort(function (p, q) { return p.label.localeCompare(q.label); });
      var le = g.edges.filter(function (e) { return e.from.vrf === v && !e.deny && e.from !== e.to && !isSink(e.to) && !isSink(e.from); });
      var dim = main.length ? layoutLane(main, le) : { cols: 0, rows: 0 };
      // Edges that skip a tier or go backwards arc over the row, so the lane needs headroom for the widest arc.
      var span = 0;
      g.edges.forEach(function (e) {
        // A loop on a group needs no arc room: it fits in the lane padding above the group.
        if (e.from.vrf === v && e.from !== e.to && !isSink(e.to) && !isSink(e.from) && e.to.col - e.from.col !== 1) {
          span = Math.max(span, Math.abs(e.to.col - e.from.col) || 1);
        }
      });
      var arcRoom = span ? ARC_BASE + ARC_STEP * span : 0;
      var top = y + LANE_PAD + arcRoom;
      main.forEach(function (x) {
        x.x = 30 + x.col * COL_W;
        x.y = top + x.row * ROW_H;
      });
      var cols = Math.max(dim.cols, sinks.length);
      var sinkY = top + dim.rows * ROW_H + (dim.rows ? SINK_GAP : 0);
      var sx0 = 30 + Math.max(0, (dim.cols - sinks.length)) * COL_W / 2;
      sinks.forEach(function (x, i) { x.x = sx0 + i * COL_W; x.y = sinkY; x.col = -1; });
      var h = LANE_PAD + arcRoom + dim.rows * ROW_H + (sinks.length ? (dim.rows ? SINK_GAP : 0) + ROW_H : 0) + 10;
      var w = 60 + (Math.max(cols, 1) - 1) * COL_W + NODE_W;
      maxW = Math.max(maxW, w);
      laneBoxes.push({ vrf: v, y: y, h: h, w: w, n: ln.length });
      y += h + 18;
    });

    var svgW = Math.max(maxW + 20, 600);
    // The viewBox lets the map scale to the page when printed; on screen width and height fix its size.
    var svg = el('svg', { width: svgW, height: y, viewBox: '0 0 ' + svgW + ' ' + y, class: 'hsadm-svg' }, canvas);
    var defs = el('defs', {}, svg);
    ['permit', 'logonly', 'deny', 'none'].forEach(function (c) {
      var m = el('marker', {
        id: 'hsadm-arrow-' + c, viewBox: '0 0 10 10', refX: 9, refY: 5,
        markerWidth: 9, markerHeight: 9, markerUnits: 'userSpaceOnUse', orient: 'auto-start-reverse'
      }, defs);
      el('path', { d: 'M0,0 L10,5 L0,10 z', class: 'arrow ' + c }, m);
    });

    laneBoxes.forEach(function (b) {
      el('rect', { x: 8, y: b.y, width: Math.max(b.w, 400), height: b.h, rx: 10, class: 'lane' }, svg);
      var t = el('text', { x: 22, y: b.y + 24, class: 'lane-title' }, svg);
      t.textContent = 'VRF ' + b.vrf + '  ·  ' + b.n + (state.mode === 'group' ? ' groups' : ' nodes');
    });

    var edgeEls = [], nodeEls = [];
    // Line width scales with host pairs between groups. Loops are left out of the scale, so a busy loop
    // does not thin every other edge, and are capped at the widest edge.
    var maxPairs = 1, between = {};
    g.edges.forEach(function (e) {
      if (e.from !== e.to) maxPairs = Math.max(maxPairs, Object.keys(e.pairs).length);
      between[e.from.key + '>' + e.to.key] = (between[e.from.key + '>' + e.to.key] || 0) + 1;
    });

    g.edges.forEach(function (e) {
      var a = e.from, b = e.to, d;
      // A denied edge between the same two nodes as a permitted one runs a little lower.
      var off = e.deny && between[a.key + '>' + b.key] > 1 ? 14 : 0;
      var x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2 + off, x2 = b.x, y2 = b.y + NODE_H / 2 + off;
      var lx, ly, label = true;
      if (a === b) {
        // A loop on the top right corner of the group.
        var qx = a.x + NODE_W - 34, qy = a.y + off;
        d = 'M' + qx + ',' + qy + ' C' + qx + ',' + (qy - 30) + ' ' + (a.x + NODE_W + 30) + ',' + (a.y + 4 + off) + ' ' +
          (a.x + NODE_W) + ',' + (a.y + 16 + off);
        lx = a.x + NODE_W + 12;
        ly = a.y - 16 + off;
      } else if (isSink(b) && !isSink(a)) {
        // Down into the shared or Internet row. No label; ports are in the details panel.
        var sx = a.x + NODE_W / 2 + off, sy = a.y + NODE_H, tx = b.x + NODE_W / 2 + off, ty = b.y;
        d = 'M' + sx + ',' + sy + ' C' + sx + ',' + (sy + (ty - sy) * 0.55) + ' ' + tx + ',' + (ty - (ty - sy) * 0.55) + ' ' + tx + ',' + ty;
        label = false;
      } else if (b.col === a.col + 1 || isSink(a)) {
        var mx = (x1 + x2) / 2;
        d = 'M' + x1 + ',' + y1 + ' C' + mx + ',' + y1 + ' ' + mx + ',' + y2 + ' ' + x2 + ',' + y2;
        lx = mx;
        ly = (y1 + y2) / 2 + (off ? 16 : -7);
      } else {
        // Skips a tier or goes backwards: arc over the row from top edge to top edge.
        var ax = a.x + NODE_W * 0.65, bx = b.x + NODE_W * 0.35;
        var cy = Math.min(a.y, b.y) - ARC_BASE - ARC_STEP * Math.max(Math.abs(b.col - a.col), 1) + off;
        d = 'M' + ax + ',' + a.y + ' C' + ax + ',' + cy + ' ' + bx + ',' + cy + ' ' + bx + ',' + b.y;
        lx = (ax + bx) / 2;
        ly = a.y + 0.75 * (cy - a.y) - 4;
      }
      var cls = edgeClass(e);
      var pairs = Object.keys(e.pairs).length;
      var gEl = el('g', { class: 'edge ' + cls }, svg);
      el('path', { d: d, class: 'edge-hit' }, gEl);
      el('path', {
        d: d, class: 'edge-line', 'stroke-width': state.mode === 'group' ? 1.5 + 2.5 * Math.min(pairs / maxPairs, 1) : 1.4,
        'marker-end': 'url(#hsadm-arrow-' + cls + ')'
      }, gEl);
      var ports = Object.keys(e.ports).sort(function (p, q) { return e.ports[q] - e.ports[p]; });
      var text = ports.slice(0, 3).join(', ') + (ports.length > 3 ? ' +' + (ports.length - 3) : '');
      // Edges into the shared row have no label (ports are in the details panel), so they get no text element.
      if (label) {
        var lt = el('text', { x: lx, y: ly, class: 'edge-label', 'text-anchor': 'middle' }, gEl);
        lt.textContent = text;
      }
      gEl.addEventListener('click', function (ev) { ev.stopPropagation(); select({ edge: e }); });
      edgeEls.push({ el: gEl, e: e });
    });

    all.forEach(function (x) {
      var gEl = el('g', { class: 'node ' + x.kind, transform: 'translate(' + x.x + ',' + x.y + ')' }, svg);
      el('rect', { width: NODE_W, height: NODE_H, rx: 8, class: 'node-box' }, gEl);
      var t = el('text', { x: 12, y: 20, class: 'node-label' }, gEl);
      // A proposed name starts with the application or the VRF and prefixes; its end tells the groups apart.
      t.textContent = x.label.length <= 28 ? x.label : x.kind === 'proposed' ? '…' + x.label.slice(-27) : cut(x.label, 27) + '…';
      var count = Object.keys(x.members).length;
      var s = el('text', { x: 12, y: 37, class: 'node-sub' }, gEl);
      s.textContent = x.kind === 'proposed' ? 'Proposed NOG · ' + fmtInt(count) + ' hosts'
        : x.collapsed ? fmtInt(count) + (count === 1 ? ' host' : ' hosts') + (x.kind === 'ip' || x.kind === 'subnet' ? ' · not in a NOG' : '')
        : (x.sub.length > 32 ? cut(x.sub, 31) + '…' : x.sub);
      var title = el('title', {}, gEl);
      title.textContent = x.label + (x.kind === 'subnet' ? ' (proposed NOG ' + x.proposal.name + ')' : '');
      gEl.addEventListener('click', function (ev) { ev.stopPropagation(); select({ node: x }); });
      gEl.addEventListener('mouseenter', function () { highlight(x); });
      gEl.addEventListener('mouseleave', function () { highlight(state.selected && state.selected.node); });
      nodeEls.push({ el: gEl, n: x });
    });

    svg.addEventListener('click', function () { select(null); });

    function highlight(n) {
      var near = {};
      if (n) {
        near[n.key] = 1;
        g.edges.forEach(function (e) {
          if (e.from === n) near[e.to.key] = 1;
          if (e.to === n) near[e.from.key] = 1;
        });
      }
      nodeEls.forEach(function (o) { o.el.classList.toggle('dim', !!n && !near[o.n.key]); });
      edgeEls.forEach(function (o) {
        var on = n && (o.e.from === n || o.e.to === n);
        o.el.classList.toggle('dim', !!n && !on);
      });
    }

    function select(sel) {
      state.selected = sel;
      // Opens the panel for this page only: the remembered choice is the one made with the button or the x.
      if (sel && !sideShown()) setSide(true, false);
      highlight(sel && sel.node);
      edgeEls.forEach(function (o) { o.el.classList.toggle('sel', !!(sel && sel.edge === o.e)); });
      nodeEls.forEach(function (o) { o.el.classList.toggle('sel', !!(sel && sel.node === o.n)); });
      showSide(sel, g);
    }
    showSide(null, g);
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c];
    });
  }
  // The first n UTF-16 units of s, without splitting a surrogate pair: half an emoji breaks the downloads.
  function cut(s, n) {
    var c = s.charCodeAt(n - 1);
    return s.slice(0, c >= 0xD800 && c <= 0xDBFF ? n - 1 : n);
  }
  // Characters XML 1.0 does not allow (control characters, unpaired surrogates) become U+FFFD, so that a name
  // such as one with \u0001 from NetBox cannot make the SVG unreadable.
  function xmlSafe(s) {
    return s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '\uFFFD')
      .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/g, '\uFFFD')
      .replace(/(^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '$1\uFFFD');
  }

  // ---------- print header and downloads ----------

  function vrfToken() {
    var t = mvc.Components.getInstance('submitted') || mvc.Components.getInstance('default');
    var v = t && t.get ? t.get('vrf') : null;
    return v == null || v === '' ? '*' : String(v);
  }
  // "2026-11-27T14:00:00.000+00:00" -> "2026-11-27 14:00"
  function shortIso(s) {
    var m = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)/.exec(String(s || ''));
    return m ? m[1] + ' ' + m[2] : String(s || '');
  }
  // The time range of the map on screen with its time zone, as the Policy tab writes it:
  // "2026-11-27 14:00 to 2026-12-04 14:00 UTC+00:00".
  function rangeText() {
    var a = state.range.from, b = state.range.to;
    if (!a || !b) return '';
    function zone(x) { var m = /(Z|[+-]\d\d:\d\d)$/.exec(String(x)); return m ? (m[1] === 'Z' ? ' UTC' : ' UTC' + m[1]) : ''; }
    return shortIso(a) + ' to ' + shortIso(b) + (zone(a) === zone(b) ? zone(b) : '');
  }
  // The VRF of the rows on screen, which is the VRF input's value when their search started: after a failed or
  // running search, the input already shows the next VRF.
  function drawnVrf() { return state.rowsVrf == null ? vrfToken() : state.rowsVrf; }
  // The prefixes of the rows on screen, such as "source 10.20.0.0/16, destination any", or "" for the whole VRF.
  function scopeText() { return state.rowsScope && state.rowsScope.active ? state.rowsScope.text : ''; }
  function headText() {
    var app = !state.app || state.app === ALL ? 'All applications' : 'Application ' + state.app;
    var v = drawnVrf();
    var vrf = v === '*' ? 'all VRFs' : 'VRF ' + v;
    var range = rangeText(), scope = scopeText();
    return 'ADM Map · ' + app + ' · ' + vrf + (scope ? ' · Prefixes: ' + scope : '') + (range ? ' · ' + range : '');
  }
  function slug(s) { return String(s || '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'all'; }
  function fileBase(prefix) {
    var d = new Date();
    function p(x) { return (x < 10 ? '0' : '') + x; }
    var stamp = d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' + p(d.getHours()) + p(d.getMinutes());
    var vrf = drawnVrf();
    return (prefix || 'adm-map-') + slug(state.app === ALL ? 'all' : state.app) + (vrf !== '*' ? '-' + slug(vrf) : '') + '-' + stamp;
  }
  function saveBlob(blob, name) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(url); if (a.parentNode) a.parentNode.removeChild(a); }, 2000);
  }

  // A standalone copy of the map: computed styles are written onto each element, because the copy carries none
  // of the page's stylesheets. Click targets are dropped and a background is added. The fading of nodes and lines
  // around a hovered or selected node is left out, like in print: it is a screen state, and a fade still running
  // would be caught half way.
  var STYLE_PROPS = ['fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-opacity', 'stroke-dasharray',
    'stroke-linecap', 'stroke-linejoin', 'opacity', 'font-family', 'font-size', 'font-weight', 'text-anchor', 'paint-order'];
  function mapSvg() {
    var live = canvas.querySelector('svg.hsadm-svg');
    if (!live) return null;
    var copy = live.cloneNode(true);
    var a = live.querySelectorAll('*'), b = copy.querySelectorAll('*');
    for (var i = 0; i < a.length; i++) {
      var cs = window.getComputedStyle(a[i]), st = [];
      var faded = a[i].classList && (a[i].classList.contains('node') || a[i].classList.contains('edge'));
      STYLE_PROPS.forEach(function (k) {
        if (faded && k === 'opacity') return;
        var v = cs.getPropertyValue(k);
        if (v) st.push(k + ':' + v);
      });
      b[i].setAttribute('style', st.join(';'));
      if (faded) b[i].classList.remove('dim');
    }
    Array.prototype.forEach.call(copy.querySelectorAll('.edge-hit'), function (x) { x.parentNode.removeChild(x); });
    var w = live.getAttribute('width'), h = live.getAttribute('height');
    copy.setAttribute('xmlns', SVGNS);
    var bg = el('rect', { width: w, height: h, fill: '#11171d' });
    copy.insertBefore(bg, copy.firstChild);
    var title = el('title', {});
    title.textContent = headText();
    copy.insertBefore(title, copy.firstChild);
    return { text: '<?xml version="1.0" encoding="UTF-8"?>\n' + xmlSafe(new XMLSerializer().serializeToString(copy)), w: +w, h: +h };
  }
  function notDrawnText() {
    return 'The map is not drawn: ' + fmtInt(state.notDrawn) + ' boxes. Press Draw anyway first, or narrow the map.';
  }
  function downloadSvg() {
    var m = mapSvg();
    if (!m) { status.textContent = state.notDrawn ? notDrawnText() : 'Nothing to download: the map is empty.'; return; }
    saveBlob(new Blob([m.text], { type: 'image/svg+xml;charset=utf-8' }), fileBase() + '.svg');
  }
  // The map drawn on a canvas at scale, from the same standalone SVG as the downloads. done(err, canvas): canvas is
  // null for an empty map.
  function mapCanvas(scale, done) {
    var m = mapSvg();
    if (!m) { done(null, null); return; }
    // Twice the screen size for sharp text, capped so that very large maps stay within canvas limits.
    var k = Math.min(scale, 8000 / m.w, 8000 / m.h);
    var img = new Image();
    img.onload = function () {
      var c = document.createElement('canvas');
      c.width = Math.max(1, Math.round(m.w * k));
      c.height = Math.max(1, Math.round(m.h * k));
      var ctx = c.getContext('2d');
      ctx.scale(k, k);
      ctx.drawImage(img, 0, 0, m.w, m.h);
      done(null, c);
    };
    img.onerror = function () { done(new Error('the browser could not draw the map as an image')); };
    try {
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(m.text);
    } catch (e) {
      done(e);
    }
  }
  function downloadPng() {
    mapCanvas(2, function (err, c) {
      if (err) { status.textContent = 'PNG download failed. Use SVG.'; return; }
      if (!c) { status.textContent = state.notDrawn ? notDrawnText() : 'Nothing to download: the map is empty.'; return; }
      try {
        c.toBlob(function (blob) {
          if (blob) saveBlob(blob, fileBase() + '.png');
          else status.textContent = 'PNG download failed. Use SVG.';
        }, 'image/png');
      } catch (e) {
        status.textContent = 'This browser blocks PNG export. Use SVG.';
      }
    });
  }
  // For the PDF report (hs_adm_pdf.js, through the Policy tab): the map as a JPEG at twice the screen size, and the
  // application, VRF, time range and file name of the map on screen. image is null for an empty map.
  function mapReport(done) {
    mapCanvas(2, function (err, c) {
      if (err) { done(err); return; }
      var meta = { app: !state.app || state.app === ALL ? 'All applications' : 'Application ' + state.app,
        vrf: drawnVrf() === '*' ? 'all VRFs' : 'VRF ' + drawnVrf(),
        range: rangeText() || 'the selected time range', scope: scopeText(),
        fileBase: fileBase('adm-report-'), image: null,
        note: state.notDrawn ? 'The map has ' + fmtInt(state.notDrawn) + ' boxes, more than it draws at once, so the report has no map image. ' +
          'Use Group view, pick one application or narrow the prefixes for a map.' : '' };
      if (!c) { done(null, meta); return; }
      try {
        var bin = atob(c.toDataURL('image/jpeg', 0.92).split(',')[1]), bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        meta.image = { jpeg: bytes, w: c.width, h: c.height };
        done(null, meta);
      } catch (e) {
        done(e);
      }
    });
  }

  var CLOSE = '<button type="button" class="hsadm-sideclose" title="Hide details" aria-label="Hide details">×</button>';
  function showSide(sel, g) {
    if (!sel) {
      side.innerHTML = CLOSE + '<h3>Details</h3><p class="muted">Click a node or a dependency. ' +
        'Hover a node to trace what it talks to.</p>' +
        '<p class="muted">A loop on a group is traffic between hosts of that group. Dashed boxes are hosts outside any NOG, ' +
        'grouped as the Policy tab proposes them: hosts with the same dependencies, or the rest of a /24 or /64. ' +
        'The Policy tab turns one application\'s dependencies, or with All applications every dependency on the map, into allow rules.</p>' +
        '<p class="muted">Width of a line = number of distinct host pairs. ' +
        'The map covers the whole time range you pick. IPFIX comes from the edge summary, which Splunk extends every ' +
        '15 minutes, so the newest quarter hour appears after its next run. DPU policy logs are read directly.</p>' +
        '<p class="muted">Source and Destination prefixes above the map narrow it inside the VRF. Source is the side ' +
        'that opens the connection. Put ! in front of a prefix to leave it out. Row limit caps the rows the search ' +
        'returns, up to 50,000. Press Submit to search after changing the inputs.</p>';
      return;
    }
    var h = '';
    if (sel.node) {
      var n = sel.node;
      var ins = g.edges.filter(function (e) { return e.to === n; });
      var outs = g.edges.filter(function (e) { return e.from === n; });
      h += '<h3>' + esc(n.label) + '</h3><div class="muted">VRF ' + esc(n.vrf) +
        (n.appname ? ' · application ' + esc(n.appname) : '') +
        (state.mode === 'host' ? ' · group ' + esc(n.group) : '') + '</div>';
      var members = Object.keys(n.members).sort();
      if (n.proposal) {
        h += '<p class="muted">' + (n.proposal.kind === 'net'
          ? fmtInt(members.length) + ' hosts outside any NOG in ' + esc(n.proposal.cidr) + ' whose dependencies differ. The Policy tab ' +
            'proposes them as one NOG, ' + esc(n.proposal.name) + ', so each rule for it lets every host in it do what any one of them did.'
          : fmtInt(members.length) + ' hosts outside any NOG with exactly the same dependencies. The Policy tab proposes them as NOG ' +
            esc(n.proposal.name) + '.') + '</p>';
      }
      h += '<h4>Members (' + fmtInt(members.length) + ')</h4><table>';
      members.slice(0, SIDE_MAX).forEach(function (ip) {
        h += '<tr><td>' + esc(ip) + '</td><td class="muted">' + esc(n.members[ip]) + '</td></tr>';
      });
      h += '</table>' + more(members.length);
      h += '<h4>Consumes (' + outs.length + ')</h4>' + depList(outs, 'to');
      h += '<h4>Provides to (' + ins.length + ')</h4>' + depList(ins, 'from');
    } else {
      var e = sel.edge;
      h += '<h3>' + esc(e.from.label) + ' → ' + esc(e.to.label) + '</h3><div class="muted">VRF ' + esc(e.from.vrf) +
        (e.deny ? ' · <span class="bad">denied</span>' : '') + '</div>';
      h += '<table><tr><td>Flows</td><td>' + e.flows + '</td></tr><tr><td>Bytes</td><td>' + fmtBytes(e.bytes) +
        '</td></tr><tr><td>Host pairs</td><td>' + Object.keys(e.pairs).length + '</td></tr>' +
        '<tr><td>Seen in</td><td>' + (e.ipfix ? 'IPFIX' : 'DPU policy log only') + '</td></tr></table>';
      h += '<h4>Ports</h4><table>';
      Object.keys(e.ports).sort().forEach(function (p) {
        h += '<tr><td>' + esc(p) + '</td><td>' + (e.ipfix ? e.ports[p] + ' flows' : '') + '</td></tr>';
      });
      h += '</table><h4>Matched policy</h4>';
      var pol = Object.keys(e.policies);
      h += pol.length ? '<table>' + pol.map(function (p) {
        return '<tr><td>' + esc(p) + '</td><td class="' + (e.policies[p] === 'permit' ? 'ok' : 'bad') + '">' +
          esc(e.policies[p]) + '</td></tr>';
      }).join('') + '</table>' : '<p class="muted">No FWPOLICY log for this dependency in the time range.</p>';
      var pairs = Object.keys(e.pairs).sort();
      h += '<h4>Host pairs (' + fmtInt(pairs.length) + ')</h4><table>' + pairs.slice(0, SIDE_MAX).map(function (p) {
        return '<tr><td>' + esc(p.replace('>', ' → ')) + '</td></tr>';
      }).join('') + '</table>' + more(pairs.length);
    }
    side.innerHTML = CLOSE + h;
  }

  function depList(list, end) {
    if (!list.length) return '<p class="muted">None seen.</p>';
    return '<table>' + list.slice(0, SIDE_MAX).map(function (e) {
      return '<tr><td' + (e.deny ? ' class="bad"' : '') + '>' + esc(e[end].label) + '</td><td class="muted">' +
        esc(Object.keys(e.ports).join(', ')) + '</td></tr>';
    }).join('') + '</table>' + more(list.length);
  }
  // Long lists in the Details panel stop here, so a box of thousands of hosts opens at once.
  var SIDE_MAX = 200;
  function more(n) { return n > SIDE_MAX ? '<p class="muted">and ' + fmtInt(n - SIDE_MAX) + ' more</p>' : ''; }
});
