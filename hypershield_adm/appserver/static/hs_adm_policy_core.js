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

// Hypershield ADM policy core.
// Builds allow rules from the ADM map rows, checks them, and writes the Hypershield 10.0 REST body
// for POST /api/hs/v1/policies as YAML, JSON and CSV, plus bodies for proposed network object groups.
// Pure functions only (no DOM, no Splunk calls), so the Node tests load the same file the dashboard runs.
(function (root, factory) {
  if (typeof define === 'function' && define.amd) {
    define([], factory);
  } else if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.HsAdmPolicyCore = factory();
  }
}(this, function () {
  'use strict';

  var VERSION = '1.3.0';
  var ROW_LIMIT = 5000;            // the map's default Row limit: its search ends with | head <row limit>
  var ROW_LIMITS = [5000, 10000, 25000, 50000]; // the Row limit choices; Splunk's REST API returns at most 50,000 rows
  var MAX_RULES_WARN = 1000;       // guide p.167: "Single policy exceeds 1K/4K limit"
  var MAX_RULES = 4096;
  var MAX_BYTES = 1.5 * 1024 * 1024; // guide p.177: keep each object below 1.5 MB
  var EPHEMERAL_MIN = 32768;
  var MANY_PORTS = 64;
  var RANGE_MAX = 64;

  // Maps keyed by names from outside data (NOG, NetBox and policy names) have no prototype, so "constructor" is just a name.
  function dict() { return Object.create(null); }
  // Own-property read, so a map passed in as a plain object never answers with Object.prototype members.
  function own(o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined; }

  // ---------- application and tier names (the same rules the map uses) ----------

  // NOG name = <application>-<role>. A name without a known role suffix is its own application.
  var ROLE_RE = /^(.*?)-(app-lb|app-servers|app-subnet|db-lb|db-servers|db-subnet|web|api|lb|app|db|clients|users|admins|world|internet|common-services|shared|dns|ntp|quarantine|vms|vrf-any|partner-[a-z0-9-]+)$/;
  var SINK_ROLE = /^(world|internet|common-services|shared|dns|ntp)$/;

  // Overrides from the hs_app_map lookup (Setup page) win over the name convention.
  function roleOf(group, appMap) {
    var o = own(appMap, group);
    if (o && o.tier) return o.tier;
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
  function appOf(group, kind, appMap) {
    if (kind === 'ip') return null;
    var o = own(appMap, group);
    if (o && o.app) return o.app;
    var m = ROLE_RE.exec(group);
    return m ? m[1] : group;
  }
  function isSinkRole(role) { return SINK_ROLE.test(role || ''); }
  // Sort position of a group: the five tiers, then shared services (and groups with no known role), then the Internet.
  function tierOrder(group, appMap) {
    var role = roleOf(group, appMap);
    if (role === 'world' || role === 'internet') return 6;
    if (!role || SINK_ROLE.test(role)) return 5;
    return tierHint(role);
  }

  // One json_rows record of the map search, in the shape the map and the policy use.
  function normalizeRow(o, appMap) {
    o.flows = +o.flows || 0;
    o.bytes = +o.bytes || 0;
    o.deny = o.deny === true || String(o.deny) === '1';
    o.decision = [].concat(o.decision || []);
    o.policy = [].concat(o.policy || []);
    o.client_appname = appOf(o.client_app, o.client_kind, appMap);
    o.server_appname = appOf(o.server_app, o.server_kind, appMap);
    return o;
  }

  // ---------- IP addresses and CIDRs ----------

  function parseIp(s) {
    s = String(s == null ? '' : s).trim();
    var pct = s.indexOf('%');
    if (pct >= 0) s = s.slice(0, pct);
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    if (m) {
      var b = [+m[1], +m[2], +m[3], +m[4]];
      for (var i = 0; i < 4; i++) if (b[i] > 255) return null;
      return { family: 4, bytes: b };
    }
    if (s.indexOf(':') < 0) return null;
    var v4 = /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
    if (v4) {
      var p4 = parseIp(v4[2]);
      if (!p4) return null;
      s = v4[1] + ((p4.bytes[0] << 8) | p4.bytes[1]).toString(16) + ':' + ((p4.bytes[2] << 8) | p4.bytes[3]).toString(16);
    }
    var parts = s.split('::');
    if (parts.length > 2) return null;
    var head = parts[0] ? parts[0].split(':') : [];
    var groups = head;
    if (parts.length === 2) {
      var rest = parts[1] ? parts[1].split(':') : [];
      var fill = 8 - head.length - rest.length;
      if (fill < 1) return null;
      var zeros = [];
      for (var z = 0; z < fill; z++) zeros.push('0');
      groups = head.concat(zeros, rest);
    }
    if (groups.length !== 8) return null;
    var bytes = [];
    for (var j = 0; j < 8; j++) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(groups[j])) return null;
      var n = parseInt(groups[j], 16);
      bytes.push(n >> 8, n & 255);
    }
    return { family: 6, bytes: bytes };
  }

  function maskBytes(b, prefix) {
    var out = b.slice();
    for (var i = 0; i < out.length; i++) {
      var bits = Math.max(0, Math.min(8, prefix - i * 8));
      out[i] = bits === 0 ? 0 : out[i] & ((0xff << (8 - bits)) & 0xff);
    }
    return out;
  }

  function formatIp(family, b) {
    if (family === 4) return b.join('.');
    var g = [];
    for (var i = 0; i < 16; i += 2) g.push((b[i] << 8) | b[i + 1]);
    // RFC 5952: compress the longest run of two or more zero groups (the first one on a tie).
    var bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
    for (var j = 0; j < 8; j++) {
      if (g[j] === 0) {
        if (curStart < 0) { curStart = j; curLen = 1; } else { curLen++; }
        if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
      } else {
        curStart = -1; curLen = 0;
      }
    }
    var hex = g.map(function (x) { return x.toString(16); });
    if (bestLen < 2) return hex.join(':');
    return hex.slice(0, bestStart).join(':') + '::' + hex.slice(bestStart + bestLen).join(':');
  }

  // "10.1.0.0/16", "2001:db8::/32" or a bare address (host prefix). Host bits are cleared.
  function parseCidr(s) {
    s = String(s == null ? '' : s).trim();
    var slash = s.indexOf('/');
    var ip = parseIp(slash >= 0 ? s.slice(0, slash) : s);
    if (!ip) return null;
    var max = ip.family === 4 ? 32 : 128, prefix = max;
    if (slash >= 0) {
      var p = s.slice(slash + 1);
      if (!/^\d{1,3}$/.test(p)) return null;
      prefix = +p;
      if (prefix > max) return null;
    }
    var bytes = maskBytes(ip.bytes, prefix);
    return { family: ip.family, bytes: bytes, prefix: prefix, text: formatIp(ip.family, bytes) + '/' + prefix };
  }

  function cidrContains(a, b) {
    if (!a || !b || a.family !== b.family || a.prefix > b.prefix) return false;
    var mb = maskBytes(b.bytes, a.prefix);
    for (var i = 0; i < mb.length; i++) if (mb[i] !== a.bytes[i]) return false;
    return true;
  }

  function hostCidr(ip) {
    var c = parseCidr(ip);
    return c ? c.text : null;
  }

  function compareIp(a, b) {
    var x = parseIp(a), y = parseIp(b);
    if (!x || !y) return String(a).localeCompare(String(b));
    if (x.family !== y.family) return x.family - y.family;
    for (var i = 0; i < x.bytes.length; i++) if (x.bytes[i] !== y.bytes[i]) return x.bytes[i] - y.bytes[i];
    return 0;
  }

  // Private, shared, documentation and other special ranges are not "the Internet".
  var SPECIAL = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    '::/128', '::1/128', '::ffff:0:0/96', '64:ff9b::/96', '100::/64', '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8'
  ].map(parseCidr);
  function isPublicIp(ip) {
    var c = parseCidr(ip);
    if (!c) return false;
    for (var i = 0; i < SPECIAL.length; i++) if (cidrContains(SPECIAL[i], c)) return false;
    return true;
  }

  // ---------- prefix scope: the Source prefixes and Destination prefixes fields on the map ----------

  var SCOPE_MAX = 100;   // entries per field
  // The characters the hs_adm_scope macro accepts in a prefix list. Its validation setting checks the same set.
  var SCOPE_SPL_RE = /^[0-9A-Fa-f.:\/! *]*$/;
  // VRF names the map puts into its search: the hs_adm_pairs(4) macro checks the same set. hs_adm_map.js keeps a
  // copy for when this file does not load; test/unit/core.test.js keeps the two identical.
  var VRF_RE = /^(\*|[A-Za-z0-9_.:\/@+-]{1,64})$/;

  function quoted(s) {
    s = String(s);
    return '"' + (s.length > 40 ? s.slice(0, 37) + '...' : s) + '"';
  }

  // One prefix field: CIDRs or single addresses, IPv4 or IPv6, separated by commas, semicolons or spaces. An entry
  // with ! in front leaves that range out. * or "any" alone means any address. Returns:
  //   include, exclude  parsed CIDRs, host bits cleared, without duplicates or entries inside another entry
  //   spl               the list for the hs_adm_scope macro, such as "10.20.0.0/16 !10.20.9.0/24", or * for any
  //   text              the list for people, such as "10.20.0.0/16 except 10.20.9.0/24", or "any"
  //   errors, notes     sentences about entries that are wrong, or that were read differently or add nothing
  function parseScope(text) {
    var out = { include: [], exclude: [], errors: [], notes: [] };
    var parts = String(text == null ? '' : text).split(/[\s,;]+/).filter(Boolean);
    var entries = [];
    for (var i = 0; i < parts.length; i++) {
      var t = parts[i];
      if (t === '!') {
        if (i + 1 < parts.length) t = '!' + parts[++i];
        else { out.errors.push('"!" needs a prefix right after it, such as !10.20.9.0/24.'); continue; }
      }
      if (/^(\*|any)$/i.test(t)) continue;
      entries.push(t);
    }
    if (entries.length > SCOPE_MAX) {
      out.errors.push(entries.length + ' entries. Use at most ' + SCOPE_MAX + ' in one field.');
      entries = [];
    }
    entries.forEach(function (t) {
      var not = t.charAt(0) === '!', body = not ? t.slice(1) : t;
      var c = /%/.test(body) ? null : parseCidr(body);
      if (!c) {
        var slash = body.indexOf('/'), ip = parseIp(slash >= 0 ? body.slice(0, slash) : body);
        out.errors.push(ip && slash >= 0
          ? quoted(t) + ' has a prefix length that does not fit: use /0 to /' + (ip.family === 4 ? 32 : 128) + '.'
          : quoted(t) + ' is not an IPv4 or IPv6 address or prefix.');
        return;
      }
      var given = body.indexOf('/') >= 0 ? parseIp(body.slice(0, body.indexOf('/'))) : null;
      if (given && maskBytes(given.bytes, c.prefix).join('.') !== given.bytes.join('.')) {
        out.notes.push(quoted(body) + ' is read as ' + c.text + '.');
      }
      (not ? out.exclude : out.include).push(c);
    });
    function tidy(list, what) {
      var kept = [];
      list.forEach(function (c) {
        if (kept.some(function (k) { return k.text === c.text; })) return;
        var outer = list.filter(function (o) { return o !== c && o.text !== c.text && cidrContains(o, c); })[0];
        if (outer) { out.notes.push(what + c.text + ' is inside ' + what + outer.text + ', so it adds nothing.'); return; }
        kept.push(c);
      });
      return kept;
    }
    out.include = tidy(out.include, '');
    out.exclude = tidy(out.exclude, '!');
    if (out.include.length && out.exclude.length) {
      if (out.include.every(function (c) { return out.exclude.some(function (x) { return cidrContains(x, c); }); })) {
        out.errors.push('The ! entries leave out every address of the other entries, so nothing would match.');
      }
      out.exclude.forEach(function (x) {
        if (!out.include.some(function (c) { return cidrContains(c, x) || cidrContains(x, c); })) {
          out.notes.push('!' + x.text + ' is outside the other entries, so it changes nothing.');
        }
      });
    }
    var inc = out.include.map(function (c) { return c.text; }), exc = out.exclude.map(function (c) { return c.text; });
    out.spl = inc.concat(exc.map(function (x) { return '!' + x; })).join(' ') || '*';
    out.text = (inc.length ? inc.join(', ') : 'any') + (exc.length ? ' except ' + exc.join(', ') : '');
    return out;
  }

  // The map's prefix fields together. dir: "both" also keeps traffic that runs from a destination prefix to a source
  // prefix. Returns { from, to, dir, active, error, notes, key, text }: error is the first problem, with the field it
  // is in; key changes whenever the search would.
  function scopeOf(fromText, toText, dir) {
    var from = parseScope(fromText), to = parseScope(toText);
    var active = !!(from.include.length || from.exclude.length || to.include.length || to.exclude.length);
    var d = active && dir === 'both' ? 'both' : 'one';
    var error = from.errors.length ? 'Source prefixes: ' + from.errors[0] : to.errors.length ? 'Destination prefixes: ' + to.errors[0] : '';
    var s = {
      from: from, to: to, dir: d, active: active, error: error,
      notes: from.notes.map(function (n) { return 'Source prefixes: ' + n; }).concat(to.notes.map(function (n) { return 'Destination prefixes: ' + n; })),
      key: from.spl + '|' + to.spl + '|' + d
    };
    s.text = scopeText(s);
    return s;
  }

  // "source 10.20.0.0/16 except 10.20.9.0/24, destination any, both directions", or "" when the scope is off.
  // Takes a scope from scopeOf, or a saved one ({ from, to, dir } holding the macro lists).
  function scopeText(s) {
    if (!s) return '';
    var from = typeof s.from === 'string' ? parseScope(s.from) : s.from, to = typeof s.to === 'string' ? parseScope(s.to) : s.to;
    if (!from || !to || (from.spl === '*' && to.spl === '*')) return '';
    return 'source ' + from.text + ', destination ' + to.text + (s.dir === 'both' ? ', both directions' : '');
  }

  // The saved form of a scope, for policy.source.scope: the macro lists and the text, or null when the scope is off.
  function scopeRecord(s) {
    if (!s || !s.active) return null;
    return { from: s.from.spl, to: s.to.spl, dir: s.dir, text: s.text };
  }

  // Does a map row fall in the scope? The same test the hs_adm_scope macro runs in Splunk with cidrmatch.
  function scopeMatch(s, client, server) {
    if (!s || !s.active) return true;
    function inList(list, ip) {
      var c = parseCidr(ip);
      if (!c) return !list.include.length;   // as in Splunk: cidrmatch is false for a value that is not an address
      var inc = !list.include.length || list.include.some(function (x) { return cidrContains(x, c); });
      return inc && !list.exclude.some(function (x) { return cidrContains(x, c); });
    }
    return (inList(s.from, client) && inList(s.to, server)) || (s.dir === 'both' && inList(s.to, client) && inList(s.from, server));
  }

  function vrfError(v) {
    v = v == null ? '' : String(v);
    return VRF_RE.test(v) ? '' : 'The VRF ' + quoted(v) + ' has characters the map does not search for. A VRF name can hold ' +
      'letters, digits and _ . : / @ + - (up to 64), or be * for all VRFs.';
  }

  // The map's macro call for a VRF and a scope from scopeOf: `hs_adm_pairs("prod", "10.20.0.0/16", "*", "one")`.
  // Returns null when the VRF or the scope cannot go into a search.
  function pairsCall(vrf, s) {
    var from = s && s.active ? s.from.spl : '*', to = s && s.active ? s.to.spl : '*', dir = s && s.active ? s.dir : 'one';
    if (vrfError(vrf) || (s && s.error) || !SCOPE_SPL_RE.test(from) || !SCOPE_SPL_RE.test(to)) return null;
    return '`hs_adm_pairs("' + vrf + '", "' + from + '", "' + to + '", "' + dir + '")`';
  }

  // ---------- policies for a VRF and its prefixes, with no application ----------

  // A scope from scopeOf, or a saved one ({ from, to, dir } with the macro lists), with its lists parsed.
  function scopeLists(s) {
    if (!s) return null;
    var from = typeof s.from === 'string' ? parseScope(s.from) : s.from, to = typeof s.to === 'string' ? parseScope(s.to) : s.to;
    if (!from || !to) return null;
    var active = !!(from.include.length || from.exclude.length || to.include.length || to.exclude.length);
    return { from: from, to: to, dir: active && s.dir === 'both' ? 'both' : 'one', active: active };
  }

  // Name base of a policy for the map's VRF and prefixes: the VRF and the first prefix, such as prod-10-20-0-0-16, with
  // -and-2-more when there are more. The policy name and its proposed NOG names start with it.
  function scopeBase(vrf, s) {
    var v = !vrf || vrf === '*' ? 'all-vrfs' : String(vrf), sc = scopeLists(s), entries = [];
    if (sc && sc.active) {
      entries = sc.from.include.concat(sc.to.include).map(function (c) { return c.text; })
        .concat(sc.from.exclude.concat(sc.to.exclude).map(function (c) { return 'not-' + c.text; }));
    }
    var text = v + (entries.length ? '-' + entries[0] + (entries.length > 1 ? '-and-' + (entries.length - 1) + '-more' : '') : '');
    return toK8sName(text, 'adm-scope').slice(0, 50).replace(/-+$/, '') || 'adm-scope';
  }

  // What a policy covers, in words: "application invoice, VRF prod" or "VRF prod, source 10.20.0.0/16, destination any".
  function subjectText(policy) {
    var vrf = policy.vrf && policy.vrf !== '*' ? policy.vrf : 'all';
    if (policy.kind !== 'scope') return 'application ' + policy.app + ', VRF ' + vrf;
    var sc = policy.source && policy.source.scope;
    return 'VRF ' + vrf + (sc && sc.text ? ', ' + sc.text : ', every prefix');
  }

  // Two FNV-1a hashes of a string as 16 hex digits, for KV store keys that would otherwise be too long.
  function hash64(text) {
    function fnv(seed) {
      var h = seed >>> 0;
      for (var i = 0; i < text.length; i++) {
        h ^= text.charCodeAt(i);
        h = ((h & 0xffff) * 16777619 + ((((h >>> 16) * 16777619) & 0xffff) << 16)) >>> 0;
      }
      return ('0000000' + h.toString(16)).slice(-8);
    }
    return fnv(2166136261) + fnv(84696351);
  }
  // KV store key of the draft for a VRF and a set of prefixes. The record keeps the scope key, so the tab can tell
  // two scopes apart even if their hashes met.
  function scopeKeyOf(s) {
    var sc = scopeLists(s);
    return sc && sc.active ? sc.from.spl + '|' + sc.to.spl + '|' + sc.dir : '*|*|one';
  }
  function scopeDraftKey(vrf, s) { return 's.' + keyPart(vrf || '*') + '.' + hash64(scopeKeyOf(s)); }

  // ---------- protocols and ports ----------

  var PROTO_NUMBERS = { '1': 'ICMP', '6': 'TCP', '17': 'UDP', '58': 'ICMPV6' };
  var PROTO_ORDER = { TCP: 0, UDP: 1, ICMP: 2 };

  // protoPorts takes TCP, UDP or ICMP (guide p.192). ICMPv6 is written as ICMP.
  function normProto(p) {
    var s = String(p == null ? '' : p).trim().toUpperCase();
    if (PROTO_NUMBERS[s]) s = PROTO_NUMBERS[s];
    if (s === 'ICMPV6' || s === 'IPV6-ICMP' || s === 'ICMP6') return { protocol: 'ICMP', icmpv6: true };
    if (s === 'TCP' || s === 'UDP' || s === 'ICMP') return { protocol: s };
    return { protocol: null, raw: s || 'unknown' };
  }

  function portKey(e) { return e.protocol + (e.port != null ? '/' + e.port : ''); }

  function sortPorts(list) {
    return list.slice().sort(function (a, b) {
      return (PROTO_ORDER[a.protocol] - PROTO_ORDER[b.protocol]) || ((a.port || 0) - (b.port || 0));
    });
  }

  function uniqPorts(list) {
    var seen = {}, out = [];
    (list || []).forEach(function (e) {
      var k = portKey(e);
      if (seen[k]) return;
      seen[k] = 1;
      out.push(e.port != null ? { protocol: e.protocol, port: e.port } : { protocol: e.protocol });
    });
    return sortPorts(out);
  }

  var SERVICES = {
    'TCP/20': 'FTP data', 'TCP/21': 'FTP', 'TCP/22': 'SSH', 'TCP/23': 'Telnet', 'TCP/25': 'SMTP', 'TCP/53': 'DNS',
    'UDP/53': 'DNS', 'UDP/67': 'DHCP', 'UDP/68': 'DHCP', 'UDP/69': 'TFTP', 'TCP/80': 'HTTP', 'TCP/88': 'Kerberos',
    'UDP/88': 'Kerberos', 'TCP/110': 'POP3', 'UDP/123': 'NTP', 'TCP/135': 'MS RPC', 'UDP/137': 'NetBIOS',
    'UDP/138': 'NetBIOS', 'TCP/139': 'NetBIOS', 'TCP/143': 'IMAP', 'UDP/161': 'SNMP', 'UDP/162': 'SNMP trap',
    'TCP/179': 'BGP', 'TCP/389': 'LDAP', 'UDP/389': 'LDAP', 'TCP/443': 'HTTPS', 'UDP/443': 'QUIC', 'TCP/445': 'SMB',
    'TCP/464': 'Kerberos password', 'UDP/464': 'Kerberos password', 'TCP/465': 'SMTPS', 'TCP/514': 'Syslog',
    'UDP/514': 'Syslog', 'TCP/587': 'SMTP submission', 'TCP/636': 'LDAPS', 'TCP/873': 'rsync', 'TCP/993': 'IMAPS',
    'TCP/995': 'POP3S', 'TCP/1433': 'SQL Server', 'TCP/1521': 'Oracle', 'TCP/2049': 'NFS', 'UDP/2049': 'NFS',
    'TCP/2379': 'etcd', 'TCP/2380': 'etcd', 'TCP/3268': 'Global Catalog', 'TCP/3269': 'Global Catalog TLS',
    'TCP/3306': 'MySQL', 'TCP/3389': 'RDP', 'UDP/4739': 'IPFIX', 'TCP/5432': 'PostgreSQL', 'TCP/5671': 'AMQPS',
    'TCP/5672': 'AMQP', 'TCP/5985': 'WinRM', 'TCP/5986': 'WinRM HTTPS', 'TCP/6379': 'Redis', 'TCP/6443': 'Kubernetes API',
    'TCP/8080': 'HTTP alt', 'TCP/8089': 'Splunk management', 'TCP/8443': 'HTTPS alt', 'TCP/9092': 'Kafka',
    'TCP/9200': 'Elasticsearch', 'TCP/9997': 'Splunk forwarding', 'TCP/27017': 'MongoDB'
  };
  function serviceName(e) { return SERVICES[portKey(e)] || ''; }
  // "TCP : 80 (HTTP)", the style of the policy table in the screenshots.
  function portLabel(e) {
    if (e.port == null) return e.protocol;
    var s = serviceName(e);
    return e.protocol + ' : ' + e.port + (s ? ' (' + s + ')' : '');
  }

  // "TCP 80, 443; UDP 53; ICMP" for the edit box.
  function formatPortsText(entries) {
    var by = { TCP: [], UDP: [], ICMP: false };
    uniqPorts(entries).forEach(function (e) {
      if (e.protocol === 'ICMP') by.ICMP = true;
      else by[e.protocol].push(e.port);
    });
    var parts = [];
    if (by.TCP.length) parts.push('TCP ' + by.TCP.join(', '));
    if (by.UDP.length) parts.push('UDP ' + by.UDP.join(', '));
    if (by.ICMP) parts.push('ICMP');
    return parts.join('; ');
  }

  // Accepts "TCP 80, 443; UDP 53; ICMP", "tcp:80", "443/tcp" and short ranges such as "TCP 8000-8010".
  function parsePortsText(text) {
    var entries = [], errors = [];
    var s = String(text || '')
      .replace(/\([^)]*\)/g, ' ')
      .replace(/(\d+(?:\s*-\s*\d+)?)\s*\/\s*(tcp|udp)\b/gi, ' $2 $1 ;')
      .replace(/(\d)\s*-\s*(\d)/g, '$1-$2');
    var tokens = s.split(/[\s,;:]+/).filter(Boolean);
    var cur = null;
    tokens.forEach(function (t) {
      var u = t.toUpperCase();
      if (u === 'TCP' || u === 'UDP') { cur = u; return; }
      if (u === 'ICMP' || u === 'ICMPV6' || u === 'ICMP6') { entries.push({ protocol: 'ICMP' }); cur = 'ICMP'; return; }
      var m = /^(\d+)(?:-(\d+))?$/.exec(t);
      if (m) {
        if (!cur) { errors.push('Port ' + t + ' has no protocol. Write it as TCP ' + t + ' or UDP ' + t + '.'); return; }
        if (cur === 'ICMP') { errors.push('ICMP takes no port number (' + t + ').'); return; }
        var a = +m[1], b = m[2] != null ? +m[2] : a;
        if (a < 1 || a > 65535 || b < 1 || b > 65535) { errors.push('Port ' + t + ' is outside 1-65535.'); return; }
        if (b < a) { errors.push('Range ' + t + ' runs backwards.'); return; }
        if (b - a + 1 > RANGE_MAX) {
          errors.push('Range ' + t + ' covers ' + (b - a + 1) + ' ports. The guide\'s REST examples show only single ports, so each port ' +
            'becomes its own entry, and ranges here stop at ' + RANGE_MAX + ' ports.');
          return;
        }
        for (var p = a; p <= b; p++) entries.push({ protocol: cur, port: p });
        return;
      }
      if (u === 'ANY' || u === 'ALL') { errors.push('To match every protocol and port, tick All traffic instead.'); return; }
      errors.push('Unknown protocol "' + t + '". Use TCP, UDP or ICMP.');
    });
    return { entries: uniqPorts(entries), errors: errors };
  }

  // ---------- names and labels ----------

  var LABEL_PART = /^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/;
  function isDns1123Label(s) { return typeof s === 'string' && s.length <= 63 && /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(s); }
  function isDns1123Subdomain(s) {
    return typeof s === 'string' && s.length > 0 && s.length <= 253 &&
      /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/.test(s);
  }
  // Lowercase, letters, digits and hyphens, at most 63 characters.
  function toK8sName(text, fallback) {
    var s = String(text || '').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-+/g, '-').replace(/^-+|-+$/g, '');
    s = s.slice(0, 63).replace(/-+$/g, '');
    return s || fallback || 'policy';
  }
  function toLabelValue(text) {
    var s = String(text || '').replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '');
    s = s.slice(0, 63).replace(/[^A-Za-z0-9]+$/g, '');
    return s;
  }
  function labelError(k, v) {
    if (!k) return 'A label needs a key before "=".';
    var slash = k.lastIndexOf('/');
    var prefix = slash >= 0 ? k.slice(0, slash) : '', name = slash >= 0 ? k.slice(slash + 1) : k;
    if (slash >= 0 && !isDns1123Subdomain(prefix)) return 'Label key "' + k + '" has an invalid prefix.';
    if (name.length > 63 || !LABEL_PART.test(name)) return 'Label key "' + k + '" is not valid: up to 63 letters, digits, "-", "_" or ".", starting and ending with a letter or digit.';
    if (v.length > 63 || (v && !LABEL_PART.test(v))) return 'Label value "' + v + '" is not valid: up to 63 letters, digits, "-", "_" or ".", starting and ending with a letter or digit.';
    return '';
  }
  function parseLabelsText(text) {
    var labels = [], errors = [], seen = {};
    String(text || '').split(/[\n,]+/).forEach(function (part) {
      part = part.trim();
      if (!part) return;
      var i = part.indexOf('=');
      var k = (i >= 0 ? part.slice(0, i) : part).trim(), v = i >= 0 ? part.slice(i + 1).trim() : '';
      var e = labelError(k, v);
      if (e) errors.push(e);
      if (seen[k]) errors.push('Label key "' + k + '" appears twice.');
      seen[k] = 1;
      labels.push([k, v]);
    });
    return { labels: labels, errors: errors };
  }
  function formatLabelsText(labels) {
    return (labels || []).map(function (l) { return l[0] + '=' + l[1]; }).join(', ');
  }

  // ---------- building rules from the map rows ----------

  function shortList(list, max) {
    max = max || 3;
    return list.length > max ? list.slice(0, max).join(', ') + ' and ' + (list.length - max) + ' more' : list.join(', ');
  }
  function autoDescription(sources, destinations) {
    var s = shortList(sources) + ' to ' + shortList(destinations);
    return s.length > 200 ? s.slice(0, 197) + '...' : s;
  }

  // KV store key of the draft for one application and VRF. Every character other than letters, digits and "-"
  // is written as _XXXX (hex), so the key is reversible and two different pairs never share one.
  function keyPart(s) {
    return String(s).replace(/[^A-Za-z0-9-]/g, function (c) { return '_' + ('000' + c.charCodeAt(0).toString(16)).slice(-4); });
  }
  function draftKey(app, vrf) { return 'p.' + keyPart(app || '') + '.' + keyPart(vrf || '*'); }

  // Draft versions. The latest version keeps the draft's own key, as in 1.2, so the map and older pages read it as
  // before. Each older version is a read-only copy under <draft key>~<version>. A key part never holds "~"
  // (keyPart writes it as _007e), so a version key never equals a draft key. A record saved before 1.3 has no
  // version and counts as version 1.
  function versionKey(key, n) { return key + '~' + n; }
  function draftVersion(rec) {
    var n = rec ? Math.floor(+rec.version) : 0;
    return n >= 1 ? n : 1;
  }
  // The highest version number the draft has used. The latest record keeps it as max_version, so a number freed
  // by deleting the latest version is not given to other content: the next version gets topVersion + 1.
  function topVersion(rec) {
    var m = rec ? Math.floor(+rec.max_version) : 0;
    return Math.max(draftVersion(rec), m >= 1 ? m : 0);
  }
  // Key of an imported policy: "i." and a time-based id, so an import never replaces another draft.
  function importKey(nowMs, rnd) {
    return 'i.' + Math.floor(nowMs).toString(36) + '.' + keyPart(String(rnd == null ? '' : rnd).replace(/[^a-z0-9]/gi, '').slice(0, 8) || '0');
  }
  // name, or name-2, name-3 ... : the first one that taken (a list of names) does not hold. The name is kept as it
  // is when it is free (the checks report a name Hypershield would refuse); a suffix keeps it within 63 characters.
  function uniqueName(name, taken) {
    var used = dict();
    (taken || []).forEach(function (n) { used[n] = 1; });
    var base = String(name == null ? '' : name).trim() || 'imported-policy';
    if (!used[base]) return base;
    for (var i = 2; ; i++) {
      var tail = '-' + i, cand = base.slice(0, Math.max(1, 63 - tail.length)).replace(/[-.]+$/, '') + tail;
      if (!used[cand]) return cand;
    }
  }

  var CATEGORIES = {
    client: { suffix: 'clients', tier: 'users', order: 0, verb: 'call' },
    member: { suffix: 'hosts', tier: 'app', order: 1, verb: 'are part of' },
    hosts: { suffix: 'hosts', tier: 'app', order: 2, verb: 'talk to' },
    shared: { suffix: 'shared', tier: 'shared', order: 3, verb: 'serve' },
    internet: { suffix: 'internet', tier: 'internet', order: 4, verb: 'serve' }
  };
  // The same, for a policy that covers a VRF and its prefixes instead of one application.
  var SCOPE_VERB = {
    client: 'that only open connections', member: 'inside the map prefixes', hosts: 'that open and accept connections',
    shared: 'that only accept connections', internet: 'on the Internet that only accept connections'
  };

  function newEvidence() { return { flows: 0, bytes: 0, pairs: {}, seen: {}, policies: {}, denied: false, unsupported: {} }; }
  function addEvidence(ev, d) {
    ev.flows += d.flows;
    ev.bytes += d.bytes;
    Object.keys(d.pairs).forEach(function (k) { ev.pairs[k] = 1; });
    Object.keys(d.seen).forEach(function (k) { ev.seen[k] = 1; });
    Object.keys(d.policies).forEach(function (k) { ev.policies[k] = d.policies[k]; });
    Object.keys(d.unsupported).forEach(function (k) { ev.unsupported[k] = (ev.unsupported[k] || 0) + d.unsupported[k]; });
    if (d.denied) ev.denied = true;
  }
  function finishEvidence(ev) {
    return {
      flows: ev.flows,
      bytes: ev.bytes,
      pairs: Object.keys(ev.pairs).length,
      seen: Object.keys(ev.seen).sort(),
      policies: Object.keys(ev.policies).sort().map(function (k) { return { name: k, verdict: ev.policies[k] }; }),
      denied: ev.denied,
      unsupported: Object.keys(ev.unsupported).sort()
    };
  }

  // rows: normalized map rows. opts: { app, appMap, includeDenied, knownNames: { nogName: 1 }, mergeTiers }
  // Returns { rules, nogs (proposed), stats, appMap (with proposed NOGs mapped to the application) }.
  // opts.app: the application whose dependencies become rules. Without it, every row does (a policy for the map's
  // VRF and prefixes): opts.scope holds the prefixes, whose hosts count as the policy's own, and opts.base starts the
  // proposed NOG names. Hosts outside any NOG with exactly the same dependencies share one proposed NOG; the others
  // share one per /24 (IPv4) or /64 (IPv6) when there are two or more in it. result.groups lists every proposed
  // group, kind "same", "net" or "one", for the map; result.nogs only the ones the rules use.
  function deriveRules(rows, opts) {
    opts = opts || {};
    var app = opts.app || '', appMap = opts.appMap || {};
    var scopeMode = !app, sc = scopeMode ? scopeLists(opts.scope) : null;
    var base = scopeMode ? (opts.base || scopeBase(opts.vrf, opts.scope)) : app;
    function inScope(ip) {
      if (!sc || !sc.active) return false;
      var c = parseCidr(ip);
      if (!c) return false;
      function has(list) {
        return list.include.length > 0 && list.include.some(function (x) { return cidrContains(x, c); }) &&
          !list.exclude.some(function (x) { return cidrContains(x, c); });
      }
      return has(sc.from) || has(sc.to);
    }
    var stats = { rows: 0, denied: 0, noPort: 0, icmpv6: 0, unsupported: {}, dropped: [], noPortDeps: [] };
    var deps = dict(), depOrder = [];
    // Hosts outside any NOG. Hosts with the same NetBox name are one unit, as the map draws them as one group.
    var units = dict();

    function endpoint(r, side) {
      var kind = r[side + '_kind'], inApp = scopeMode ? inScope(r[side]) : r[side + '_appname'] === app;
      if (kind === 'nog') return { key: 'nog:' + r[side + '_app'], nog: r[side + '_app'], inApp: inApp };
      var vrf = r.vrf_name || '', ip = String(r[side] == null ? '' : r[side]), name = r[side + '_name'] || '';
      var fam = (parseIp(ip) || { family: 4 }).family;
      var key = kind === 'netbox' && name ? 'nb:' + vrf + '|' + fam + '|' + name : 'ip:' + vrf + '|' + ip;
      var u = units[key];
      if (!u) u = units[key] = { key: key, name: name, vrf: vrf, family: fam, ips: dict(), inApp: inApp };
      u.ips[ip] = 1;
      return { key: key, unit: u, inApp: inApp };
    }
    function label(ep) {
      if (ep.nog) return ep.nog;
      return ep.unit.name || Object.keys(ep.unit.ips)[0];
    }

    (rows || []).forEach(function (r) {
      if (!scopeMode && r.client_appname !== app && r.server_appname !== app) return;
      stats.rows++;
      if (r.deny && !opts.includeDenied) { stats.denied++; return; }
      var c = endpoint(r, 'client'), s = endpoint(r, 'server');
      var k = c.key + '>' + s.key, d = deps[k];
      if (!d) {
        d = deps[k] = { c: c, s: s, ports: dict(), flows: 0, bytes: 0, pairs: {}, seen: {}, policies: {}, denied: false, unsupported: {}, noPort: false };
        depOrder.push(k);
      }
      d.flows += r.flows || 0;
      d.bytes += r.bytes || 0;
      d.pairs[r.client + '>' + r.server] = 1;
      d.seen[r.seen === 'ipfix' ? 'IPFIX' : 'DPU policy log'] = 1;
      (r.policy || []).forEach(function (p) { if (p) d.policies[p] = r.deny ? 'deny' : 'permit'; });
      if (r.deny) d.denied = true;
      var pr = normProto(r.proto);
      if (!pr.protocol) {
        d.unsupported[pr.raw] = (d.unsupported[pr.raw] || 0) + 1;
        stats.unsupported[pr.raw] = (stats.unsupported[pr.raw] || 0) + 1;
        return;
      }
      if (pr.protocol === 'ICMP') {
        if (pr.icmpv6) stats.icmpv6++;
        d.ports.ICMP = { protocol: 'ICMP' };
        return;
      }
      var n = parseInt(r.server_port, 10);
      if (!(n >= 1 && n <= 65535)) { stats.noPort++; d.noPort = true; return; }
      var e = { protocol: pr.protocol, port: n };
      d.ports[portKey(e)] = e;
    });

    // Units with exactly the same dependencies share one proposed NOG.
    var recs = dict(), recOrder = [];
    depOrder.forEach(function (k) {
      var d = deps[k], pk = Object.keys(d.ports).sort().join(',');
      if (!pk) return;
      [[d.c, 'out', d.s], [d.s, 'in', d.c]].forEach(function (x) {
        var h = x[0];
        if (!h.unit) return;
        var rec = recs[h.key];
        if (!rec) { rec = recs[h.key] = { unit: h.unit, sig: dict(), dirs: dict() }; recOrder.push(h.key); }
        rec.sig[x[1] + '|' + x[2].key + '|' + pk] = 1;
        rec.dirs[x[1]] = 1;
      });
    });

    function category(rec) {
      var u = rec.unit;
      if (u.inApp) return 'member';
      if (rec.dirs.out && !rec.dirs['in']) return 'client';
      if (rec.dirs['in'] && !rec.dirs.out) return Object.keys(u.ips).every(isPublicIp) ? 'internet' : 'shared';
      return 'hosts';
    }

    var groups = dict(), groupList = [];
    recOrder.forEach(function (hk) {
      var rec = recs[hk], u = rec.unit, cat = category(rec);
      var gk = u.vrf + '|' + u.family + '|' + cat + '|' + Object.keys(rec.sig).sort().join(';');
      var g = groups[gk];
      if (!g) {
        g = groups[gk] = { vrf: u.vrf, family: u.family, category: cat, hosts: [], keys: [], kind: 'one' };
        groupList.push(g);
      }
      Object.keys(u.ips).forEach(function (ip) { g.hosts.push({ ip: ip, name: u.name }); });
      g.keys.push(hk);
      if (g.keys.length > 1) g.kind = 'same';
      if (cat === 'member') {
        var role = roleOf(u.name, appMap);
        if (role && !g.role) g.role = role;
      }
    });
    groupList.forEach(function (g) { g.hosts.sort(function (a, b) { return compareIp(a.ip, b.ip); }); });
    // Hosts whose dependencies no other host shares: two or more in one /24 (IPv4) or /64 (IPv6) become one group.
    var blocks = dict(), blockOrder = [];
    groupList.forEach(function (g) {
      if (g.kind !== 'one') return;
      var c = parseCidr(g.hosts[0].ip + '/' + (g.family === 6 ? 64 : 24));
      if (!c) return;
      var bk = g.vrf + '|' + c.text;
      if (!blocks[bk]) { blocks[bk] = { cidr: c.text, list: [] }; blockOrder.push(bk); }
      blocks[bk].list.push(g);
    });
    blockOrder.forEach(function (bk) {
      var b = blocks[bk];
      if (b.list.length < 2) return;
      var first = b.list[0], cats = uniqueStrings(b.list.map(function (g) { return g.category; }));
      var net = { vrf: first.vrf, family: first.family, category: cats.length === 1 ? cats[0] : 'hosts', hosts: [], keys: [],
        kind: 'net', cidr: b.cidr };
      b.list.forEach(function (g) {
        net.hosts = net.hosts.concat(g.hosts);
        net.keys = net.keys.concat(g.keys);
        if (g.role && !net.role && net.category === 'member') net.role = g.role;
        g.merged = true;
      });
      net.hosts.sort(function (x, y) { return compareIp(x.ip, y.ip); });
      groupList.push(net);
    });
    groupList = groupList.filter(function (g) { return !g.merged; });
    groupList.sort(function (a, b) {
      return CATEGORIES[a.category].order - CATEGORIES[b.category].order || a.family - b.family ||
        b.hosts.length - a.hosts.length || compareIp(a.hosts[0].ip, b.hosts[0].ip);
    });

    var taken = dict();
    Object.keys(opts.knownNames || {}).forEach(function (n) { taken[n] = 1; });
    (rows || []).forEach(function (r) {
      if (r.client_kind === 'nog') taken[r.client_app] = 1;
      if (r.server_kind === 'nog') taken[r.server_app] = 1;
    });
    var vrfsSeen = dict();
    groupList.forEach(function (g) { vrfsSeen[g.vrf] = 1; });
    var manyVrfs = Object.keys(vrfsSeen).length > 1;
    var hostNog = dict(), appMapX = dict();
    Object.keys(appMap).forEach(function (k) { appMapX[k] = appMap[k]; });

    var proposed = groupList.map(function (g, i) {
      var cat = CATEGORIES[g.category];
      var suffix = g.kind === 'net' ? g.cidr : g.category === 'member' && g.role ? g.role : cat.suffix;
      var nb = toK8sName(base + '-' + suffix, 'adm-hosts');
      if (g.family === 6 && g.kind !== 'net') nb = toK8sName(nb + '-v6');
      if (manyVrfs) nb = toK8sName(nb + '-' + (g.vrf || 'novrf'));
      var name = nb, n = 2;
      while (taken[name]) name = toK8sName(nb.slice(0, 58) + '-' + (n++));
      taken[name] = 1;
      g.keys.forEach(function (hk) { hostNog[hk] = name; });
      var tier = g.category === 'member' ? (g.role || cat.tier) : cat.tier;
      appMapX[name] = { app: base, tier: tier };
      var names = uniqueStrings(g.hosts.map(function (h) { return h.name || h.ip; }));
      var where = g.vrf ? ' in VRF ' + g.vrf : '';
      var description = g.kind === 'net'
        ? 'Hosts outside any NOG in ' + g.cidr + where + ' whose dependencies differ: ' + shortList(names, 4) +
          '. Every rule for this group covers all of them. Proposed by Hypershield ADM.'
        : 'Hosts outside any NOG ' + (scopeMode ? SCOPE_VERB[g.category] : 'that ' + cat.verb + ' ' + app) + where + ': ' +
          shortList(names, 4) + '. Proposed by Hypershield ADM.';
      var out = {
        id: 'n' + (i + 1),
        name: name,
        vrf: g.vrf,
        family: g.family,
        category: g.category,
        tier: tier,
        kind: g.kind,
        hosts: g.hosts,
        description: description
      };
      if (g.kind === 'net') out.cidr = g.cidr;
      return out;
    });

    // Group-level rules: one per consumer -> provider pair, with every port seen between them.
    var pairs = dict(), pairOrder = [], pending = [];
    depOrder.forEach(function (k) {
      var d = deps[k];
      var plist = Object.keys(d.ports).map(function (x) { return d.ports[x]; });
      var cn = d.c.nog || hostNog[d.c.key], sn = d.s.nog || hostNog[d.s.key];
      var pk = (cn || d.c.key) + '>' + (sn || d.s.key);
      if (!plist.length) { pending.push({ pk: pk, d: d }); return; }
      var p = pairs[pk];
      if (!p) {
        // A policy for a VRF merges every source, an application policy only its own tiers (see below).
        p = pairs[pk] = { sources: [cn], destinations: [sn], ports: dict(), ev: newEvidence(), cIn: scopeMode || d.c.inApp, self: cn === sn };
        pairOrder.push(pk);
      }
      plist.forEach(function (e) { p.ports[portKey(e)] = e; });
      addEvidence(p.ev, d);
    });
    pending.forEach(function (x) {
      if (pairs[x.pk]) { addEvidence(pairs[x.pk].ev, x.d); return; }
      var item = { from: label(x.d.c), to: label(x.d.s) };
      var prot = Object.keys(x.d.unsupported).sort();
      if (prot.length) { item.protocols = prot; stats.dropped.push(item); } else stats.noPortDeps.push(item);
    });

    var list = pairOrder.map(function (k) { return pairs[k]; });
    // Tiers of the application that call the same provider on the same ports share one rule. Same access, fewer rules.
    // In a policy for a VRF, every source that does.
    if (opts.mergeTiers !== false) {
      var buckets = dict(), merged = [];
      list.forEach(function (p) {
        if (p.cIn && !p.self) {
          var bk = p.destinations[0] + '|' + Object.keys(p.ports).sort().join(',');
          var into = buckets[bk];
          if (into) {
            into.sources.push(p.sources[0]);
            addEvidence(into.ev, { flows: p.ev.flows, bytes: p.ev.bytes, pairs: p.ev.pairs, seen: p.ev.seen,
              policies: p.ev.policies, denied: p.ev.denied, unsupported: p.ev.unsupported });
            return;
          }
          buckets[bk] = p;
        }
        merged.push(p);
      });
      list = merged;
    }

    function minTier(names) {
      return Math.min.apply(null, names.map(function (n) { return tierOrder(n, appMapX); }));
    }
    function byTier(a, b) { return tierOrder(a, appMapX) - tierOrder(b, appMapX) || a.localeCompare(b); }
    list.forEach(function (p) { p.sources.sort(byTier); });
    list.sort(function (a, b) {
      return minTier(a.destinations) - minTier(b.destinations) || minTier(a.sources) - minTier(b.sources) ||
        (a.self ? 1 : 0) - (b.self ? 1 : 0) || a.destinations.join(',').localeCompare(b.destinations.join(',')) ||
        a.sources.join(',').localeCompare(b.sources.join(','));
    });

    var rules = list.map(function (p, i) {
      return {
        id: 'r' + (i + 1),
        enabled: true,
        action: 'allow',
        sources: p.sources.slice(),
        destinations: p.destinations.slice(),
        ports: uniqPorts(Object.keys(p.ports).map(function (k) { return p.ports[k]; })),
        allTraffic: false,
        description: autoDescription(p.sources, p.destinations),
        autoDescription: true,
        origin: 'observed',
        evidence: finishEvidence(p.ev)
      };
    });
    // Only proposed groups that a rule uses.
    var used = dict();
    rules.forEach(function (r) { r.sources.concat(r.destinations).forEach(function (n) { used[n] = 1; }); });
    return { rules: rules, nogs: proposed.filter(function (g) { return used[g.name]; }), groups: proposed, stats: stats, appMap: appMapX };
  }

  // One of the Row limit choices; anything else, such as a draft saved before 1.2.0, reads as the default 5,000.
  function rowLimitOf(v) {
    var n = +v;
    return ROW_LIMITS.indexOf(n) >= 0 ? n : ROW_LIMIT;
  }

  // o.app for an application's policy; o.kind 'scope' (and o.scope) for one that covers the map's VRF and prefixes.
  function newPolicy(o) {
    o = o || {};
    var scoped = o.kind === 'scope', app = scoped ? '' : (o.app || '');
    var base = scoped ? (o.base || scopeBase(o.vrf, o.scope)) : '';
    return {
      version: 1,
      kind: scoped ? 'scope' : 'app',
      app: app,
      base: base,
      vrf: o.vrf || '*',
      name: toK8sName((scoped ? base : app) + '-allow'),
      namespace: o.namespace || 'hypershield',
      labels: scoped ? [['scope', toLabelValue(base) || 'adm'], ['generated-by', 'hypershield-adm']]
        : [['app', toLabelValue(app) || 'adm'], ['generated-by', 'hypershield-adm']],
      includeDenied: !!o.includeDenied,
      rules: [],
      nogs: [],
      ignored: [],
      source: {
        earliest: o.earliest || '', latest: o.latest || '', from: o.from || '', to: o.to || '',
        builtAt: o.now || new Date().toISOString(), truncated: !!o.truncated, rowLimit: rowLimitOf(o.rowLimit), stats: null,
        scope: scopeRecord(o.scope)
      }
    };
  }

  // A new policy built from the current map rows.
  function buildPolicy(rows, o) {
    var p = newPolicy(o);
    var d = deriveRules(rows, { app: p.app, scope: o.scope, base: p.base, vrf: p.vrf, appMap: o.appMap, includeDenied: p.includeDenied,
      knownNames: o.knownNames });
    p.rules = d.rules;
    p.nogs = d.nogs;
    p.source.stats = d.stats;
    return p;
  }

  function nextId(list, prefix) {
    var max = 0;
    list.forEach(function (x) {
      var m = new RegExp('^' + prefix + '(\\d+)$').exec(x.id || '');
      if (m) max = Math.max(max, +m[1]);
    });
    return prefix + (max + 1);
  }

  // ---------- checks ----------

  // results of: | inputlookup hs_nog_members | eval m=vrf."|".cidr | stats values(m) AS members values(namespace) AS namespaces BY nog
  function buildNogIndex(results) {
    var idx = dict();
    (results || []).forEach(function (r) {
      var name = r && r.nog;
      if (!name || typeof name !== 'string') return;
      var e = idx[name] || (idx[name] = { members: [], namespaces: [] });
      [].concat(r.members || []).forEach(function (m) {
        m = String(m);
        var i = m.indexOf('|');
        var c = parseCidr(i >= 0 ? m.slice(i + 1) : m);
        if (c) e.members.push({ vrf: (i >= 0 ? m.slice(0, i) : '') || '*', cidr: c });
      });
      [].concat(r.namespaces || []).forEach(function (n) { if (n && e.namespaces.indexOf(n) < 0) e.namespaces.push(n); });
    });
    return idx;
  }

  function proposedMembers(g) {
    return (g.hosts || []).map(function (h) { return { vrf: h.vrf || g.vrf || '*', cidr: parseCidr(h.ip) }; })
      .filter(function (m) { return m.cidr; });
  }

  // Resolves a NOG name to its addresses: a proposed NOG from nogList, a NOG from the lookup, or unknown.
  // scope tells apart two sets of proposed NOGs (the draft's and a new build's) that can reuse the same names.
  function makeResolver(nogList, idx, scope) {
    var prop = dict();
    (nogList || []).forEach(function (g) { if (g && g.name && !prop[g.name]) prop[g.name] = g; });
    return function (name) {
      if (prop[name]) return { name: name, kind: 'proposed', scope: scope, members: proposedMembers(prop[name]), namespaces: [] };
      var e = own(idx, name);
      if (e) return { name: name, kind: 'known', scope: scope, members: e.members || [], namespaces: e.namespaces || [] };
      return { name: name, kind: 'unknown', scope: scope, members: null, namespaces: [] };
    };
  }
  // The same name is the same group, except for proposed NOGs from different builds: those compare by hosts.
  function sameRef(a, b) {
    return a.name === b.name && ((a.kind !== 'proposed' && b.kind !== 'proposed') || a.scope === b.scope);
  }

  function memberCovered(a, b) { return (a.vrf === '*' || a.vrf === b.vrf) && cidrContains(a.cidr, b.cidr); }
  function memberMeets(a, b) {
    return (a.vrf === '*' || b.vrf === '*' || a.vrf === b.vrf) && (cidrContains(a.cidr, b.cidr) || cidrContains(b.cidr, a.cidr));
  }
  // Does group set A hold every address of group set B?
  function setCovers(A, B) {
    return B.every(function (b) {
      if (A.some(function (a) { return sameRef(a, b); })) return true;
      if (!b.members || !b.members.length) return false;
      return b.members.every(function (bm) {
        return A.some(function (a) { return a.members && a.members.some(function (am) { return memberCovered(am, bm); }); });
      });
    });
  }
  function setMeets(A, B) {
    return A.some(function (a) {
      return B.some(function (b) {
        if (sameRef(a, b)) return true;
        if (!a.members || !b.members) return false;
        return a.members.some(function (am) { return b.members.some(function (bm) { return memberMeets(am, bm); }); });
      });
    });
  }
  function portSet(r) {
    var keys = dict();
    (r.ports || []).forEach(function (e) { keys[portKey(e)] = 1; });
    return { all: !!r.allTraffic, keys: keys };
  }
  function portsMeet(a, b) {
    if (a.all || b.all) return true;
    return Object.keys(b.keys).some(function (k) { return a.keys[k]; });
  }
  function portsCover(a, b) {
    if (a.all) return true;
    if (b.all) return false;
    return Object.keys(b.keys).every(function (k) { return a.keys[k]; });
  }
  function prepRule(r, resolve) {
    return { r: r, src: r.sources.map(resolve), dst: r.destinations.map(resolve), ports: portSet(r) };
  }
  // Address families in a group set, or null when the set is empty or a group's addresses are unknown.
  function families(set) {
    if (!set.length) return null;
    var f = {};
    for (var i = 0; i < set.length; i++) {
      if (!set[i].members || !set[i].members.length) return null;
      set[i].members.forEach(function (m) { f[m.cidr.family] = 1; });
    }
    return f;
  }

  function utf8Length(s) {
    var n = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) n += 1;
      else if (c < 0x800) n += 2;
      else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
      else n += 3;
    }
    return n;
  }

  function cidrList(members) {
    return uniqueStrings(members.map(function (m) { return m.cidr.text; })).sort().join(',');
  }
  // new: not in the lookup. created: in the lookup with the same addresses. clash: in the lookup with others.
  function nogStatus(g, idx) {
    var e = own(idx, g.name);
    if (!e) return 'new';
    return cidrList(proposedMembers(g)) === cidrList(e.members || []) ? 'created' : 'clash';
  }

  // ctx: { nogIndex (null when the lookup could not be read), truncated, rowLimit (else the policy's own) }.
  // Returns { issues, byRule, counts, usedNogs (proposed NOGs to create), createdNogs, bytes }.
  function validate(policy, ctx) {
    ctx = ctx || {};
    var refChecks = ctx.nogIndex !== null;
    var idx = ctx.nogIndex || dict(), issues = [], byRule = dict();
    var counts = { error: 0, warning: 0, info: 0 };
    function add(level, text, ruleId, code) {
      var it = { level: level, text: text, rule: ruleId || null, code: code || '' };
      issues.push(it);
      counts[level]++;
      if (ruleId) (byRule[ruleId] = byRule[ruleId] || []).push(it);
    }
    var number = dict();
    policy.rules.forEach(function (r, i) { number[r.id] = i + 1; });

    if (!policy.name) add('error', 'The policy needs a name.', null, 'name');
    else if (!isDns1123Subdomain(policy.name)) {
      add('error', 'Policy name "' + policy.name + '" is not a valid Kubernetes name. Use lowercase letters, digits and ' +
        'hyphens, and start and end with a letter or digit.', null, 'name');
    } else if (policy.name.length > 63) add('warning', 'The policy name is over 63 characters. Some Kubernetes names stop at 63.', null, 'name');
    if (!isDns1123Label(policy.namespace || '')) {
      add('error', 'Namespace "' + (policy.namespace || '') + '" is not valid. Use up to 63 lowercase letters, digits and hyphens.', null, 'namespace');
    }
    var lseen = dict();
    (policy.labels || []).forEach(function (l) {
      var e = labelError(l[0], l[1]);
      if (e) add('error', e, null, 'labels');
      if (lseen[l[0]]) add('error', 'Label key "' + l[0] + '" appears twice.', null, 'labels');
      lseen[l[0]] = 1;
    });

    var enabled = policy.rules.filter(function (r) { return r.enabled; });
    if (!enabled.length) add('error', 'No rules are enabled, so the file would allow nothing.', null, 'empty');
    if (enabled.length > MAX_RULES) {
      add('error', enabled.length + ' rules. The guide puts the per-policy limit at "1K/4K" (p.167), and this is over 4,096. Split the policy.', null, 'count');
    } else if (enabled.length > MAX_RULES_WARN) {
      add('warning', enabled.length + ' rules. The guide puts the per-policy limit at "1K/4K" without saying which applies (p.167).', null, 'count');
    }
    if (ctx.truncated) {
      var lim = rowLimitOf(ctx.rowLimit || (policy.source && policy.source.rowLimit));
      add('warning', 'The map search stopped at its ' + lim.toLocaleString('en-US') + '-row limit, so some dependencies may be missing. ' +
        (lim < ROW_LIMITS[ROW_LIMITS.length - 1] ? 'Raise the Row limit on the map, pick' : 'Pick') +
        ' a VRF, narrow the prefixes or shorten the time range.', null, 'truncated');
    }
    var scope = policy.source && policy.source.scope;
    if (scope && scope.text && policy.kind !== 'scope') {
      add('warning', 'The map was limited to prefixes (' + scope.text + '), so dependencies outside them are not in this policy. ' +
        'Clear the Source and Destination prefixes on the map, then rebuild, to cover the whole VRF.', null, 'scope');
    }
    if (!refChecks) {
      add('warning', 'The NOG lookup could not be read, so references, namespaces and IPv4/IPv6 pairs are not checked, ' +
        'and proposed NOG names may clash with existing NOGs.', null, 'nolookup');
    }
    var st = policy.source && policy.source.stats;
    if (st) {
      var dropped = (st.dropped || []).filter(function (d) { return d.protocols && d.protocols.length; });
      if (dropped.length) {
        add('warning', dropped.length + ' dependenc' + (dropped.length === 1 ? 'y uses' : 'ies use') + ' only protocols that protoPorts ' +
          'cannot express (' + shortList(uniqueStrings([].concat.apply([], dropped.map(function (d) { return d.protocols; })))) +
          '), so ' + (dropped.length === 1 ? 'it is' : 'they are') + ' not in the policy: ' +
          shortList(dropped.map(function (d) { return d.from + ' to ' + d.to; })) + '.', null, 'dropped');
      }
      var portless = st.noPortDeps || [];
      if (portless.length) {
        add('info', portless.length + ' dependenc' + (portless.length === 1 ? 'y has' : 'ies have') + ' only TCP or UDP records without ' +
          'a destination port, so ' + (portless.length === 1 ? 'it is' : 'they are') + ' not in the policy: ' +
          shortList(portless.map(function (d) { return d.from + ' to ' + d.to; })) + '.', null, 'noportdep');
      } else if (st.noPort) {
        add('info', st.noPort + ' TCP or UDP record' + (st.noPort === 1 ? ' has' : 's have') + ' no destination port and ' +
          (st.noPort === 1 ? 'was' : 'were') + ' skipped.', null, 'noport');
      }
      if (st.icmpv6) add('info', 'ICMPv6 traffic is written as protocol ICMP; the guide lists only TCP, UDP and ICMP (p.192).', null, 'icmpv6');
      if (st.denied && !policy.includeDenied) add('info', st.denied + ' denied flow record' + (st.denied === 1 ? ' is' : 's are') + ' left out. Tick Include denied flows to add them.', null, 'denied');
    }

    var resolve = makeResolver(policy.nogs, refChecks ? idx : null, 'p');
    var proposedByName = dict(), usedProposed = dict();
    (policy.nogs || []).forEach(function (g) { proposedByName[g.name] = g; });

    enabled.forEach(function (r) {
      var id = r.id;
      if (!r.sources.length) add('error', 'No consumer.', id, 'source');
      if (!r.destinations.length) add('error', 'No provider.', id, 'destination');
      if (!r.allTraffic && !r.ports.length) add('error', 'No protocols or ports. Add ports, or tick All traffic to match everything.', id, 'ports');
      if (r.action !== 'allow' && r.action !== 'deny') add('error', 'Action must be allow or deny.', id, 'action');
      if (r.allTraffic) add('warning', 'Matches every protocol and port between these groups (a rule without protoPorts, guide p.192).', id, 'all');
      var refSeen = dict();
      r.sources.concat(r.destinations).forEach(function (n) {
        if (refSeen[n]) return;
        refSeen[n] = 1;
        if (proposedByName[n]) { usedProposed[n] = 1; return; }
        if (!refChecks) return;
        var e = own(idx, n);
        if (!e) {
          add('error', 'No network object group named "' + n + '" in the NOG lookup. Check the name, or run the context refresh on the Setup page.', id, 'ref');
        } else if (e.namespaces && e.namespaces.length && e.namespaces.indexOf(policy.namespace) < 0) {
          add('warning', '"' + n + '" is in namespace ' + e.namespaces.join(', ') + ', not ' + policy.namespace +
            '. The guide only shows a policy referencing NOGs in its own namespace.', id, 'namespace');
        }
      });
      var eph = r.allTraffic ? [] : r.ports.filter(function (p) { return p.port >= EPHEMERAL_MIN; }).map(function (p) { return p.protocol + ' ' + p.port; });
      if (eph.length) {
        add('warning', shortList(eph, 4) + (eph.length === 1 ? ' is' : ' are') + ' in the ephemeral range (32768 and up). ' +
          'This can be return traffic logged as a new flow. Remove ' + (eph.length === 1 ? 'it' : 'them') + ' if so.', id, 'ephemeral');
      }
      if (!r.allTraffic && r.ports.length > MANY_PORTS) {
        add('warning', r.ports.length + ' ports, each written as its own entry. The guide recommends port ranges to save capacity (p.168) ' +
          'but shows no range syntax for the REST body.', id, 'many');
      }
      var fs = families(r.sources.map(resolve)), fd = families(r.destinations.map(resolve));
      if (fs && fd && !Object.keys(fs).some(function (f) { return fd[f]; })) {
        add('error', 'The consumer is IPv' + Object.keys(fs).join('/') + ' only and the provider is IPv' + Object.keys(fd).join('/') +
          ' only. Hypershield leaves a rule that pairs IPv4 with IPv6 Pending (p.178).', id, 'family');
      }
      if (r.evidence && r.evidence.denied) add('info', 'Some of this traffic was denied in the time range.', id, 'denied');
      if (r.evidence && r.evidence.unsupported && r.evidence.unsupported.length) {
        add('warning', 'Also seen: ' + r.evidence.unsupported.join(', ') + '. protoPorts only takes TCP, UDP and ICMP, so that traffic is not in this rule.', id, 'unsupported');
      }
    });

    var usedAll = (policy.nogs || []).filter(function (g) { return usedProposed[g.name]; });
    var nameCount = dict(), toCreate = [], created = [];
    usedAll.forEach(function (g) { nameCount[g.name] = (nameCount[g.name] || 0) + 1; });
    usedAll.forEach(function (g) {
      var n = g.name;
      if (nameCount[n] > 1) {
        add('error', 'Two proposed NOGs are named "' + n + '". Rules that use the name refer to the first one listed. Rename the other one.', null, 'nogname');
        nameCount[n] = 0;
      }
      if (!isDns1123Subdomain(n)) add('error', 'Proposed NOG name "' + n + '" is not a valid Kubernetes name.', null, 'nogname');
      var status = refChecks ? nogStatus(g, idx) : 'new';
      if (status === 'clash') add('error', 'A different NOG named "' + n + '" already exists. Rename the proposed group.', null, 'nogname');
      if (status === 'created') { created.push(n); return; }
      toCreate.push(g);
      if (!g.vrf) add('warning', 'Proposed NOG "' + n + '": the VRF is unknown, so the file has no VRF scope for it. Add one before you create it.', null, 'nogvrf');
    });
    if (toCreate.length) {
      add('info', 'Create ' + (toCreate.length === 1 ? 'this network object group' : 'these ' + toCreate.length + ' network object groups') +
        ' before the policy: ' + shortList(toCreate.map(function (g) { return g.name; }), 6) + '.', null, 'create');
    }
    if (created.length) {
      add('info', shortList(created, 6) + (created.length === 1 ? ' is' : ' are') + ' now in the NOG lookup with the same hosts, so ' +
        (created.length === 1 ? 'it is' : 'they are') + ' no longer in the NOG download.', null, 'created');
    }
    var nets = toCreate.filter(function (g) { return g.kind === 'net'; });
    if (nets.length) {
      add('info', shortList(nets.map(function (g) { return g.name + ' (' + g.cidr + ', ' + g.hosts.length + ' hosts)'; }), 4) +
        (nets.length === 1 ? ' groups hosts' : ' group hosts') + ' outside any NOG by subnet. Their dependencies differ, so each rule ' +
        'for such a group lets every host in it do what any one of them did. To keep hosts apart, put them in NOGs of their own in ' +
        'Hypershield, run the context refresh and rebuild.', null, 'netgroup');
    }

    // Rules are checked in order (guide p.18 and p.192). A rule that an earlier rule fully covers is never reached.
    var prep = enabled.map(function (r) { return prepRule(r, resolve); });
    for (var i = 1; i < prep.length; i++) {
      var b = prep[i];
      for (var j = 0; j < i; j++) {
        var a = prep[j];
        if (!portsMeet(a.ports, b.ports)) continue;
        if (portsCover(a.ports, b.ports) && setCovers(a.src, b.src) && setCovers(a.dst, b.dst)) {
          var verb = a.r.action === 'deny' ? 'denies' : 'allows';
          if (a.r.action !== b.r.action) add('error', 'Never reached: rule ' + number[a.r.id] + ' matches all of this traffic first and ' + verb + ' it.', b.r.id, 'shadow');
          else add('warning', 'Adds nothing: rule ' + number[a.r.id] + ' already ' + verb + ' all of this traffic.', b.r.id, 'redundant');
          break;
        }
        if (a.r.action !== b.r.action && setMeets(a.src, b.src) && setMeets(a.dst, b.dst)) {
          add('warning', 'Rule ' + number[a.r.id] + ' ' + (a.r.action === 'deny' ? 'denies' : 'allows') + ' part of this traffic first.', b.r.id, 'overlap');
        }
      }
    }

    var size = utf8Length(toJson(toRestBody(policy)));
    if (size > MAX_BYTES) add('error', 'The policy is ' + (size / 1048576).toFixed(2) + ' MB. The guide says to keep each object below 1.5 MB (p.177).', null, 'size');
    return { issues: issues, byRule: byRule, counts: counts, usedNogs: toCreate, createdNogs: created, bytes: size };
  }

  function uniqueStrings(list) {
    var seen = dict(), out = [];
    list.forEach(function (x) { if (!seen[x]) { seen[x] = 1; out.push(x); } });
    return out;
  }

  // Key of one observed dependency and port, used to remember the ones the user chose to ignore.
  // A proposed NOG is keyed by its hosts, since a later build can give the same name to other hosts.
  function sideKey(names, resolve) {
    return names.map(function (n) {
      var r = resolve ? resolve(n) : { kind: 'unknown' };
      if (r.kind !== 'proposed') return 'n:' + n;
      return 'h:' + uniqueStrings(r.members.map(function (m) { return m.vrf + '|' + m.cidr.text; })).sort().join(',');
    }).sort().join('+');
  }
  function depKey(r, e, resolve) {
    return sideKey(r.sources, resolve) + '>' + sideKey(r.destinations, resolve) + '|' + portKey(e);
  }
  // rules and nogs come from a fresh build (deriveRules); ctx.nogIndex is the NOG lookup.
  function ignoreRules(policy, rules, nogs, ctx) {
    var resolve = makeResolver(nogs, ctx && ctx.nogIndex, 'n');
    var have = dict();
    policy.ignored = policy.ignored || [];
    policy.ignored.forEach(function (k) { have[k] = 1; });
    rules.forEach(function (r) {
      r.ports.forEach(function (e) {
        var k = depKey(r, e, resolve);
        if (!have[k]) { have[k] = 1; policy.ignored.push(k); }
      });
    });
  }

  // Observed dependencies (from a fresh build) that the policy does not allow, with only the ports still missing.
  // The draft's proposed NOGs and the new build's are compared by hosts, never by name.
  // Dependencies listed in policy.ignored are left out.
  function uncovered(policy, derived, ctx) {
    var idx = ctx && ctx.nogIndex;
    var rp = makeResolver(policy.nogs, idx, 'p'), rn = makeResolver(derived.nogs, idx, 'n');
    var rules = policy.rules.filter(function (r) { return r.enabled; }).map(function (r) { return prepRule(r, rp); });
    function allowed(d, pk) {
      for (var i = 0; i < rules.length; i++) {
        var a = rules[i];
        if (!a.ports.all && !a.ports.keys[pk]) continue;
        if (setCovers(a.src, d.src) && setCovers(a.dst, d.dst)) return a.r.action === 'allow';
        if (a.r.action === 'deny' && setMeets(a.src, d.src) && setMeets(a.dst, d.dst)) return false;
      }
      return false;
    }
    var out = [], ignored = dict();
    (policy.ignored || []).forEach(function (k) { ignored[k] = 1; });
    derived.rules.forEach(function (r) {
      var d = prepRule(r, rn);
      var rest = r.ports.filter(function (p) { return !ignored[depKey(r, p, rn)] && !allowed(d, portKey(p)); });
      if (rest.length) {
        var copy = JSON.parse(JSON.stringify(r));
        copy.ports = rest;
        out.push(copy);
      }
    });
    return out;
  }

  function sameHosts(a, b) {
    var ha = (a.hosts || []).map(function (h) { return h.ip + '@' + (h.vrf || ''); }).sort().join(',');
    var hb = (b.hosts || []).map(function (h) { return h.ip + '@' + (h.vrf || ''); }).sort().join(',');
    return (a.vrf || '') === (b.vrf || '') && ha === hb;
  }

  // Appends rules from a fresh build (uncovered) to the policy, with the proposed NOGs they need.
  // A new NOG with the same hosts as one in the draft reuses the draft's name, so a rename in the draft holds.
  // A new NOG whose name the draft already uses for other hosts gets a new name, so no access moves to other hosts.
  function addRules(policy, rules, nogs, ctx) {
    var idx = (ctx && ctx.nogIndex) || dict();
    var fresh = dict(), map = dict(), taken = dict();
    (nogs || []).forEach(function (g) { fresh[g.name] = g; });
    policy.nogs.forEach(function (g) { taken[g.name] = 1; });
    Object.keys(idx).forEach(function (n) { taken[n] = 1; });
    policy.rules.forEach(function (r) { r.sources.concat(r.destinations).forEach(function (n) { taken[n] = 1; }); });
    rules.forEach(function (r) {
      r.sources.concat(r.destinations).forEach(function (n) {
        if (map[n] || !fresh[n]) return;
        var g = fresh[n];
        var same = policy.nogs.filter(function (x) { return sameHosts(x, g); })[0];
        if (same) { map[n] = same.name; return; }
        var name = n, k = 2, base = n.replace(/-\d+$/, '');
        while (taken[name]) name = toK8sName(base.slice(0, 58) + '-' + (k++));
        taken[name] = 1;
        var copy = JSON.parse(JSON.stringify(g));
        copy.name = name;
        copy.id = nextId(policy.nogs, 'n');
        policy.nogs.push(copy);
        map[n] = name;
      });
    });
    rules.forEach(function (r) {
      var copy = JSON.parse(JSON.stringify(r));
      copy.id = nextId(policy.rules, 'r');
      copy.sources = copy.sources.map(function (n) { return map[n] || n; });
      copy.destinations = copy.destinations.map(function (n) { return map[n] || n; });
      if (copy.autoDescription) copy.description = autoDescription(copy.sources, copy.destinations);
      policy.rules.push(copy);
    });
  }

  // Why a proposed NOG cannot take newName, or '' when it can.
  function renameError(policy, idx, oldName, newName) {
    if (!newName) return 'A proposed NOG needs a name.';
    if (newName === oldName) return '';
    if (!isDns1123Subdomain(newName)) return '"' + newName + '" is not a valid Kubernetes name. Use lowercase letters, digits and hyphens.';
    if (own(idx, newName)) return '"' + newName + '" is an existing NOG. Choose another name.';
    if (policy.nogs.some(function (g) { return g.name === newName; })) return '"' + newName + '" is the name of another proposed NOG.';
    for (var i = 0; i < policy.rules.length; i++) {
      var r = policy.rules[i];
      if (r.sources.indexOf(newName) >= 0 || r.destinations.indexOf(newName) >= 0) return '"' + newName + '" is already used in rule ' + (i + 1) + '.';
    }
    return '';
  }

  // Renames one proposed NOG (the one with this id, or the first with oldName) and every reference to it.
  // Check renameError first, so that names stay unique. If a damaged draft has two proposed NOGs with one name,
  // the rules refer to the first (as in makeResolver), so the references move only when that one is renamed.
  function renameNog(policy, oldName, newName, id) {
    var same = policy.nogs.filter(function (g) { return g.name === oldName; });
    var target = id == null ? same[0] : same.filter(function (g) { return g.id === id; })[0];
    if (!target) return;
    target.name = newName;
    if (target !== same[0]) return;
    policy.rules.forEach(function (r) {
      var changed = false;
      ['sources', 'destinations'].forEach(function (side) {
        r[side] = r[side].map(function (n) { if (n === oldName) { changed = true; return newName; } return n; });
      });
      if (changed && r.autoDescription) r.description = autoDescription(r.sources, r.destinations);
    });
  }

  // ---------- output ----------

  function labelsObject(labels) {
    var o = dict(), out = {};
    (labels || []).forEach(function (l) { if (l[0] && !(l[0] in o)) o[l[0]] = l[1]; });
    Object.keys(o).forEach(function (k) { Object.defineProperty(out, k, { value: o[k], enumerable: true, writable: true, configurable: true }); });
    return out;
  }

  // Request body for POST /api/hs/v1/policies, in the order of the guide's example:
  // namespace, name, labels, spec.rules[] { description, action, source, destination { networkRefs, protoPorts } }.
  function toRestBody(policy) {
    var body = { namespace: policy.namespace, name: policy.name };
    var labels = labelsObject(policy.labels);
    if (Object.keys(labels).length) body.labels = labels;
    body.spec = {
      rules: policy.rules.filter(function (r) { return r.enabled; }).map(function (r) {
        var rule = {};
        if (r.description) rule.description = r.description;
        rule.action = r.action;
        rule.source = { networkRefs: r.sources.map(function (n) { return { name: n }; }) };
        rule.destination = { networkRefs: r.destinations.map(function (n) { return { name: n }; }) };
        if (!r.allTraffic) {
          rule.destination.protoPorts = uniqPorts(r.ports).map(function (e) {
            return e.port != null ? { protocol: e.protocol, port: e.port } : { protocol: e.protocol };
          });
        }
        return rule;
      })
    };
    return body;
  }

  // Bodies for POST /api/hs/v1/network-object-groups, one per proposed NOG that an enabled rule uses.
  // With the NOG lookup (idx), a proposed NOG that now exists with the same hosts is left out.
  // spec.virtualNetwork.vrfs is the field the context refresh reads from the NOG API; the guide does not show it.
  function toNogBodies(policy, idx) {
    var used = dict();
    policy.rules.forEach(function (r) {
      if (r.enabled) r.sources.concat(r.destinations).forEach(function (n) { used[n] = 1; });
    });
    return (policy.nogs || []).filter(function (g) { return used[g.name] && nogStatus(g, idx) !== 'created'; }).map(function (g) {
      var body = { namespace: policy.namespace, name: g.name };
      var labels = labelsObject(policy.labels);
      if (Object.keys(labels).length) body.labels = labels;
      body.spec = { description: g.description, cidrs: uniqueStrings(g.hosts.map(function (h) { return hostCidr(h.ip); }).filter(Boolean)) };
      // An imported group can span several VRFs: then each host carries its own.
      var vrfs = [];
      g.hosts.forEach(function (h) { if (h.vrf && vrfs.indexOf(h.vrf) < 0) vrfs.push(h.vrf); });
      if (!vrfs.length && g.vrf) vrfs = [g.vrf];
      if (vrfs.length) body.spec.virtualNetwork = { vrfs: vrfs };
      return body;
    });
  }

  function toJson(obj) { return JSON.stringify(obj, null, 2) + '\n'; }

  // YAML: block style, keys in insertion order. A string is written plain only when it starts with a letter and
  // holds nothing but letters, digits and . _ / -, and is not a YAML 1.1 boolean or null word. Anything else is
  // double-quoted with JSON escapes, plus \uXXXX for characters YAML does not allow raw or reads as line breaks.
  var YAML_RESERVED = /^(y|yes|n|no|true|false|on|off|null|nil)$/i;
  function yamlQuote(s) {
    return JSON.stringify(s).replace(/[\u007f-\u009f\u2028\u2029\ufeff\ufffe\uffff]/g, function (c) {
      return '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4);
    });
  }
  function yamlScalar(v) {
    if (v === null || v === undefined) return 'null';
    if (typeof v === 'number') return isFinite(v) ? String(v) : yamlQuote(String(v));
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    var s = String(v);
    if (/^[A-Za-z][A-Za-z0-9._\/-]*$/.test(s) && !YAML_RESERVED.test(s)) return s;
    return yamlQuote(s);
  }
  function isScalar(v) { return v === null || typeof v !== 'object'; }
  function pad(n) { return new Array(n + 1).join(' '); }
  function definedKeys(o) { return Object.keys(o).filter(function (k) { return o[k] !== undefined; }); }
  function emitMap(obj, ind, out, firstPrefix) {
    definedKeys(obj).forEach(function (k, i) {
      var pre = i === 0 && firstPrefix != null ? firstPrefix : pad(ind);
      var val = obj[k], key = yamlScalar(k);
      if (isScalar(val)) out.push(pre + key + ': ' + yamlScalar(val));
      else if (Array.isArray(val)) {
        if (!val.length) out.push(pre + key + ': []');
        else { out.push(pre + key + ':'); emitSeq(val, ind + 2, out); }
      } else if (!definedKeys(val).length) out.push(pre + key + ': {}');
      else { out.push(pre + key + ':'); emitMap(val, ind + 2, out); }
    });
  }
  function emitSeq(arr, ind, out) {
    arr.forEach(function (item) {
      if (isScalar(item)) out.push(pad(ind) + '- ' + yamlScalar(item));
      else if (Array.isArray(item)) {
        if (!item.length) out.push(pad(ind) + '- []');
        else { out.push(pad(ind) + '-'); emitSeq(item, ind + 2, out); }
      } else if (!definedKeys(item).length) out.push(pad(ind) + '- {}');
      else emitMap(item, ind + 2, out, pad(ind) + '- ');
    });
  }
  function toYaml(value, comments) {
    var out = [];
    (comments || []).forEach(function (c) {
      out.push('# ' + String(c).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\ufeff\ufffe\uffff]+/g, ' '));
    });
    if (Array.isArray(value)) emitSeq(value, 0, out);
    else emitMap(value, 0, out);
    return out.join('\n') + '\n';
  }
  function toYamlDocs(values, comments) {
    return values.map(function (v, i) { return toYaml(v, i === 0 ? comments : null); }).join('---\n');
  }

  // "2026-11-27T14:00:00.000+00:00" -> "2026-11-27 14:00"; the offset is returned separately.
  var ISO_RE = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)(?::\d\d(?:\.\d+)?)?(Z|[+-]\d\d:?\d\d)?$/;
  function shortTime(iso) {
    var m = ISO_RE.exec(String(iso || ''));
    return m ? { text: m[1] + ' ' + m[2], zone: m[3] === 'Z' ? '+00:00' : (m[3] || '') } : { text: String(iso || ''), zone: '' };
  }
  function rangeText(src) {
    if (src && src.from && src.to) {
      var a = shortTime(src.from), b = shortTime(src.to);
      var zone = a.zone && a.zone === b.zone ? ' UTC' + a.zone : '';
      return a.text + ' to ' + b.text + zone;
    }
    if (src && (src.earliest || src.latest)) return (src.earliest || 'all time') + ' to ' + (src.latest || 'now');
    return 'the selected time range';
  }

  function headerComments(policy, kind, idx) {
    var src = policy.source || {};
    var what = kind === 'nogs'
      ? 'Hypershield network object groups: request bodies for POST /api/hs/v1/network-object-groups, one per document.'
      : 'Hypershield security policy: request body for POST /api/hs/v1/policies.';
    var lines = [
      what,
      'Built by Hypershield ADM ' + VERSION + ' for ' + (policy.kind === 'scope' ? 'every dependency on the map in ' : '') +
        subjectText(policy).replace(/, (source|every prefix).*$/, '') + ', from flows seen ' + rangeText(src) + '.'
    ];
    if (src.scope && src.scope.text) lines.push('Only flows inside the map prefixes: ' + src.scope.text + '.');
    if (kind === 'nogs') {
      lines.push('Create these groups before the policy that references them. Check spec.virtualNetwork against a NOG from your Timescape API.');
    } else {
      var nogs = toNogBodies(policy, idx);
      if (nogs.length) lines.push('Create these network object groups first: ' + shortList(nogs.map(function (g) { return g.name; }), 6) + '.');
      lines.push('Rules are checked in order. Traffic that matches no rule is denied by the Hypershield default.');
    }
    return lines;
  }

  function csvCell(v, text) {
    var s = v == null ? '' : String(v);
    // A text cell that starts like a formula is prefixed so spreadsheets do not run it.
    if (text && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function toCsv(policy, checks) {
    var head = ['Order', 'Enabled', 'Action', 'Consumer', 'Provider', 'Protocols and ports', 'Description',
      'Flows', 'Bytes', 'Host pairs', 'Seen in', 'Matched policies', 'Checks'];
    var lines = [head.map(function (h) { return csvCell(h, true); }).join(',')];
    policy.rules.forEach(function (r, i) {
      var ev = r.evidence || {};
      var msgs = ((checks && checks.byRule[r.id]) || []).map(function (x) { return x.level + ': ' + x.text; });
      lines.push([
        csvCell(i + 1), csvCell(r.enabled ? 'yes' : 'no', true), csvCell(r.action, true),
        csvCell(r.sources.join('; '), true), csvCell(r.destinations.join('; '), true),
        csvCell(r.allTraffic ? 'All traffic' : r.ports.map(portLabel).join('; '), true), csvCell(r.description, true),
        csvCell(ev.flows != null ? ev.flows : ''), csvCell(ev.bytes != null ? ev.bytes : ''), csvCell(ev.pairs != null ? ev.pairs : ''),
        csvCell((ev.seen || []).join('; '), true),
        csvCell((ev.policies || []).map(function (p) { return p.name + ' (' + p.verdict + ')'; }).join('; '), true),
        csvCell(msgs.join(' | '), true)
      ].join(','));
    });
    return lines.join('\r\n') + '\r\n';
  }

  // Setup page override lines (nog,app,tier) so the map keeps the proposed groups that enabled rules use with the
  // application, before and after they are created in Hypershield.
  function overrideLines(policy) {
    var used = dict(), seen = dict();
    policy.rules.forEach(function (r) {
      if (r.enabled) r.sources.concat(r.destinations).forEach(function (n) { used[n] = 1; });
    });
    if (policy.kind === 'scope') return [];   // no application to keep them with
    return (policy.nogs || []).filter(function (g) {
      if (!used[g.name] || seen[g.name]) return false;
      seen[g.name] = 1;
      return true;
    }).map(function (g) { return g.name + ',' + policy.app + ',' + (g.tier || 'app'); });
  }

  // ---------- replay ----------

  // A flow in a replay: the key of its port (TCP/443, UDP/53, ICMP), or null for a protocol that protoPorts cannot
  // name (only all-traffic rules match it). ICMPv6 counts as ICMP, as in the policy file.
  function flowPortKey(proto, port) {
    var p = normProto(proto);
    if (!p.protocol) return null;
    if (p.protocol === 'ICMP') return 'ICMP';
    var n = +port;
    return n >= 1 && n <= 65535 && n % 1 === 0 ? p.protocol + '/' + n : null;
  }

  // The key a Keep denied choice is saved under: VRF, client, server and the port key, or P/<protocol> for a protocol
  // without ports. The replay search builds the same key (hs_fk).
  function replayFlowKey(row) {
    var pk = flowPortKey(row.proto, row.server_port);
    return [row.vrf_name, row.client, row.server, pk || 'P/' + String(row.proto == null ? '' : row.proto).toUpperCase()].join('|');
  }

  // What the policy decides for one flow { vrf_name, client, server, server_port, proto }, as Hypershield would:
  // the first enabled rule whose ports take the flow and whose sources and destinations hold the client and the
  // server (a member in the flow's VRF or in any VRF) decides; with no such rule, the default denies.
  // NOGs of the draft (proposed or imported) stand in for lookup NOGs of the same name; an unknown NOG holds nothing.
  // Returns { n (rule number from 1, or 0), id, action }.
  function replayDecider(policy, idx) {
    var resolve = makeResolver(policy.nogs, idx || dict(), 'p');
    var rules = [];
    policy.rules.forEach(function (r) { if (r.enabled) rules.push({ r: r, n: rules.length + 1, src: r.sources.map(resolve), dst: r.destinations.map(resolve), ports: portSet(r) }); });
    function holds(set, ip, vrf) {
      return !!ip && set.some(function (g) {
        return !!g.members && g.members.some(function (m) { return (m.vrf === '*' || m.vrf === vrf) && cidrContains(m.cidr, ip); });
      });
    }
    return function (row) {
      var c = parseCidr(row.client), sv = parseCidr(row.server), vrf = String(row.vrf_name == null ? '' : row.vrf_name);
      var pk = flowPortKey(row.proto, row.server_port);
      for (var i = 0; i < rules.length; i++) {
        var a = rules[i];
        if (!a.ports.all && !(pk && a.ports.keys[pk])) continue;
        if (holds(a.src, c, vrf) && holds(a.dst, sv, vrf)) return { n: a.n, id: a.r.id, action: a.r.action };
      }
      return { n: 0, id: null, action: 'deny' };
    };
  }

  var TOKEN_WIDTH = 5;   // rules are numbered 00001 to 99999 in the replay; a policy holds at most 4,096
  function ruleToken(n) { var s = String(n); while (s.length < TOKEN_WIDTH) s = '0' + s; return s; }
  function ipv4Mask(len) {
    var b = [];
    for (var i = 0; i < 4; i++) { var bits = Math.max(0, Math.min(8, len - 8 * i)); b.push(bits ? (0xff << (8 - bits)) & 0xff : 0); }
    return b.join('.');
  }

  // The policy as tables for the replay search in Splunk (replaySpl). Each enabled rule gets a token, its number
  // padded to five digits, so tokens sort in rule order.
  //   members: rows { k, s, d }. k is "<vrf>|<address>" for an IPv4 or IPv6 host and "<vrf>|<network>/<length>" for
  //            an IPv4 prefix, with vrf "*" for a member in any VRF; s and d list the tokens of the rules that hold k
  //            as a source and as a destination.
  //   lens:    the IPv4 prefix lengths in members, longest first, with their masks for ipmask().
  //   v6:      IPv6 prefixes, matched with cidrmatch(): { vrf, cidr, s, d }.
  //   ports:   rows { pk, r }: the tokens of the rules that take that port key, all-traffic rules included.
  //   allTraffic, deny: tokens of all-traffic rules and of deny rules.
  //   rules:   { token, n, id, action } in order. unknown: NOG names that hold no address.
  function compileReplay(policy, idx) {
    var resolve = makeResolver(policy.nogs, idx || dict(), 'p');
    var keys = dict(), lens = dict(), v6 = dict(), ports = dict(), allT = [], deny = [], rules = [], unknown = dict();
    function add(map, k, side, tok, extra) {
      var e = map[k] || (map[k] = extra || { s: [], d: [] });
      if (e[side][e[side].length - 1] !== tok) e[side].push(tok);
    }
    policy.rules.forEach(function (r) {
      if (!r.enabled) return;
      var n = rules.length + 1, tok = ruleToken(n);
      rules.push({ token: tok, n: n, id: r.id, action: r.action });
      if (r.action === 'deny') deny.push(tok);
      if (r.allTraffic) allT.push(tok);
      else uniqPorts(r.ports).forEach(function (e) { var pk = portKey(e); (ports[pk] = ports[pk] || []).push(tok); });
      [['s', r.sources], ['d', r.destinations]].forEach(function (side) {
        side[1].forEach(function (name) {
          var g = resolve(name);
          if (!g.members || !g.members.length) { unknown[name] = 1; return; }
          g.members.forEach(function (m) {
            var c = m.cidr, vrf = m.vrf || '*', max = c.family === 4 ? 32 : 128;
            if (c.prefix === max) add(keys, vrf + '|' + formatIp(c.family, c.bytes), side[0], tok);
            else if (c.family === 4) { lens[c.prefix] = 1; add(keys, vrf + '|' + c.text, side[0], tok); }
            else add(v6, vrf + '|' + c.text, side[0], tok, { vrf: vrf, cidr: c.text, s: [], d: [] });
          });
        });
      });
    });
    var all = allT.join(',');
    return {
      rules: rules,
      members: Object.keys(keys).sort().map(function (k) { return { k: k, s: keys[k].s.join(','), d: keys[k].d.join(',') }; }),
      lens: Object.keys(lens).map(Number).sort(function (a, b) { return b - a; }).map(function (l) { return { len: l, mask: ipv4Mask(l) }; }),
      v6: Object.keys(v6).sort().map(function (k) { var e = v6[k]; return { vrf: e.vrf, cidr: e.cidr, s: e.s.join(','), d: e.d.join(',') }; }),
      ports: Object.keys(ports).sort().map(function (pk) {
        var list = ports[pk].concat(allT).sort();
        return { pk: pk, r: list.filter(function (t, i) { return t !== list[i - 1]; }).join(',') };
      }),
      allTraffic: all,
      deny: deny.join(','),
      unknown: Object.keys(unknown).sort()
    };
  }

  // The decision the compiled tables give for one flow: the same steps as the replay search, in JavaScript.
  // Tests compare it with replayDecider, and the search with it.
  function replayDecideCompiled(comp, row) {
    var vrf = String(row.vrf_name == null ? '' : row.vrf_name), table = dict();
    comp.members.forEach(function (m) { table[m.k] = m; });
    function lists(ip, side) {
      var out = [], p = parseIp(ip);
      if (!p) return out;
      var text = formatIp(p.family, p.bytes);
      [vrf, '*'].forEach(function (v) {
        var e = table[v + '|' + text];
        if (e && e[side]) out = out.concat(e[side].split(','));
        if (p.family === 4) comp.lens.forEach(function (l) {
          var c = parseCidr(text + '/' + l.len), f = c && table[v + '|' + c.text];
          if (f && f[side]) out = out.concat(f[side].split(','));
        });
      });
      if (p.family === 6) comp.v6.forEach(function (e) {
        if (e[side] && (e.vrf === '*' || e.vrf === vrf) && cidrContains(parseCidr(e.cidr), parseCidr(text))) out = out.concat(e[side].split(','));
      });
      return out;
    }
    var src = lists(row.client, 's'), dst = ',' + lists(row.server, 'd').join(',') + ',';
    var pk = flowPortKey(row.proto, row.server_port), pr = null;
    comp.ports.forEach(function (x) { if (x.pk === pk) pr = x.r; });
    var pj = ',' + (pr == null ? comp.allTraffic : pr) + ',';
    var cand = src.filter(function (t) { return t.length === TOKEN_WIDTH && dst.indexOf(',' + t + ',') >= 0 && pj.indexOf(',' + t + ',') >= 0; }).sort();
    if (!cand.length) return { n: 0, action: 'deny' };
    var tok = cand[0];
    return { n: +tok, action: (',' + comp.deny + ',').indexOf(',' + tok + ',') >= 0 ? 'deny' : 'allow' };
  }

  function splStr(v) { return '"' + String(v == null ? '' : v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; }

  // The replay steps after o.base, the map's search of host pairs (one row per VRF, client, server, port and
  // protocol, with deny = 1 when the flow was denied). o.app limits the rows to flows to or from that application,
  // as the map names it. o.members and o.ports are the lookup files holding comp.members and comp.ports.
  // Adds hs_rule (the deciding rule's token, or none), hs_decision (allow or deny), hs_today (allowed or denied:
  // what the telemetry recorded) and category: same_allowed, would_deny, would_allow or same_denied.
  function replaySpl(comp, o) {
    var app = function (side) {
      var RE = ROLE_RE.source;
      return 'if(' + side + '_kind=="ip", null(), coalesce(' + side + '_map_app, if(match(' + side + '_app, "' + RE + '"), replace(' + side + '_app, "' + RE + '", "\\1"), ' + side + '_app)))';
    };
    var spl = o.base;
    if (o.app) spl += ' | eval hs_ca=' + app('client') + ', hs_sa=' + app('server') + ' | where hs_ca==' + splStr(o.app) + ' OR hs_sa==' + splStr(o.app);
    var e = ['hs_pr=upper(proto)', 'hs_pn=tonumber(server_port)',
      'hs_pk=case((hs_pr=="TCP" OR hs_pr=="6") AND hs_pn>=1 AND hs_pn<=65535 AND hs_pn==floor(hs_pn), "TCP/".hs_pn, ' +
        '(hs_pr=="UDP" OR hs_pr=="17") AND hs_pn>=1 AND hs_pn<=65535 AND hs_pn==floor(hs_pn), "UDP/".hs_pn, ' +
        'hs_pr=="ICMP" OR hs_pr=="1" OR hs_pr=="ICMPV6" OR hs_pr=="58" OR hs_pr=="IPV6-ICMP" OR hs_pr=="ICMP6", "ICMP", true(), "*")'];
    var drop = ['hs_pr', 'hs_pn', 'hs_pk', 'hs_ck', 'hs_sk', 'hs_s', 'hs_d', 'hs_pl', 'hs_sl', 'hs_dj', 'hs_pj', 'hs_cand'];
    ['client', 'server'].forEach(function (side, i) {
      var keys = ['vrf_name."|".' + side, '"*|".' + side];
      comp.lens.forEach(function (l, j) {
        var f = 'hs_n' + i + '_' + j;
        drop.push(f);
        e.push(f + '=ipmask("' + l.mask + '", ' + side + ')."/' + l.len + '"');
        keys.push('vrf_name."|".' + f, '"*|".' + f);
      });
      e.push((i ? 'hs_sk' : 'hs_ck') + '=mvappend(' + keys.join(', ') + ')');
    });
    e.push('hs_fk=vrf_name."|".client."|".server."|".if(hs_pk=="*", "P/".hs_pr, hs_pk)');
    spl += ' | eval ' + e.join(', ') +
      ' | lookup ' + o.members + ' k AS hs_ck OUTPUT s AS hs_s | lookup ' + o.members + ' k AS hs_sk OUTPUT d AS hs_d' +
      ' | lookup ' + o.ports + ' pk AS hs_pk OUTPUT r AS hs_pl' +
      (o.kept ? ' | lookup ' + o.kept + ' fk AS hs_fk OUTPUT kept AS hs_kept' : '');
    var f = [];
    // IPv6 prefixes: one cidrmatch each, on IPv6 addresses only.
    ['s', 'd'].forEach(function (side) {
      var list = comp.v6.filter(function (x) { return x[side]; });
      if (!list.length) return;
      var ip = side === 's' ? 'client' : 'server';
      f.push('hs_' + side + '=mvappend(hs_' + side + ', if(like(' + ip + ', "%:%"), mvappend(' + list.map(function (x) {
        return 'if(cidrmatch("' + x.cidr + '", ' + ip + ')' + (x.vrf === '*' ? '' : ' AND vrf_name==' + splStr(x.vrf)) + ', "' + x[side] + '", null())';
      }).join(', ') + '), null()))');
    });
    // Rule tokens: the client's sources, kept when the server's destinations and the port hold them too. Membership is
    // tested with split on ",<token>," (no regular expression), and the lowest token is the first rule in order.
    f.push('hs_sl=split(mvjoin(hs_s, ","), ",")', 'hs_dj=",".mvjoin(hs_d, ",").","', 'hs_pj=",".coalesce(hs_pl, "' + comp.allTraffic + '").","',
      'hs_cand=mvmap(hs_sl, if(len(hs_sl)==' + TOKEN_WIDTH + ' AND mvcount(split(hs_dj, ",".hs_sl.",")) > 1 AND mvcount(split(hs_pj, ",".hs_sl.",")) > 1, hs_sl, null()))',
      'hs_rule=mvindex(mvsort(hs_cand), 0)',
      'hs_decision=if(isnull(hs_rule), "deny", if(mvcount(split(",' + comp.deny + ',", ",".hs_rule.",")) > 1, "deny", "allow"))',
      'hs_today=if(deny==1, "denied", "allowed")',
      'category=case(hs_today=="allowed" AND hs_decision=="allow", "same_allowed", hs_today=="allowed", "would_deny", hs_decision=="allow", "would_allow", true(), "same_denied")');
    return spl + ' | eval ' + f.join(', ') + ' | fields - ' + drop.join(' ');
  }

  // A fingerprint of what a replay decides with: the enabled rules in order and the policy's own NOGs. The Policy tab
  // compares it with the last replay's to say that the draft changed since.
  function replayHash(p) {
    return hash64(JSON.stringify({ r: p.rules.filter(function (r) { return r.enabled; }).map(function (r) {
      return [r.id, r.action, r.sources, r.destinations, !!r.allTraffic, r.allTraffic ? [] : uniqPorts(r.ports).map(portKey)];
    }), n: (p.nogs || []).map(function (g) { return [g.name, g.vrf || '', (g.hosts || []).map(function (h) { return h.ip + '@' + (h.vrf || ''); })]; }) }));
  }

  // After replaySpl: the rows the Replay tab reads. "sum" rows count host pairs, flows and bytes per category and
  // deciding rule (token 00000 for the default deny). The other rows are the flows whose outcome would change, most
  // flows first. One appendpipe over trimmed rows: on 1M host pairs this stage took about a tenth of the time that
  // two appendpipes over the full rows did.
  var DEFAULT_TOKEN = '00000';
  var REPLAY_FIELDS = ['vrf_name', 'client', 'client_app', 'client_name', 'client_kind', 'server', 'server_app', 'server_name', 'server_kind',
    'server_port', 'proto', 'flows', 'bytes', 'first_seen', 'last_seen', 'seen', 'policy', 'hs_fk', 'hs_kept', 'hs_rk', 'hs_decision', 'category'];
  function replayOutputSpl() {
    return ' | eval hs_rk=coalesce(hs_rule, "' + DEFAULT_TOKEN + '"), hs_kept=if(hs_kept=="1", 1, null()) | fields ' + REPLAY_FIELDS.join(' ') +
      ' | eval hs_row="flow" | appendpipe [ stats count AS pairs sum(flows) AS flows sum(bytes) AS bytes sum(hs_kept) AS kept BY category hs_rk | eval hs_row="sum" ]' +
      ' | where hs_row="sum" OR category="would_deny" OR category="would_allow" | eval hs_ord=if(hs_row=="sum", 0, 1) | sort 0 hs_ord -flows';
  }

  // Searches that write rows into a lookup file private to the user who runs them. The rows travel inside one SPL
  // string, a line per row and a tab between fields, which mvexpand splits again: makeresults takes at most 30,000
  // characters of inline data, while a string has no such limit (1.5 MB, 42,413 rows, wrote in 2 s on the test
  // container). Each search carries at most size rows; the first replaces the file and the others append to it.
  // A value with a tab or a line break cannot travel this way: replayUploads returns { error } then.
  var UPLOAD_ROWS = 20000;
  function replayUploads(rows, fields, name, size) {
    size = size || UPLOAD_ROWS;
    var bad = null;
    var lines = rows.map(function (r) {
      return fields.map(function (f) {
        var v = r[f] == null ? '' : String(r[f]);
        if (/[\t\r\n]/.test(v)) bad = v;
        return v;
      }).join('\t');
    });
    if (bad != null) return { error: 'The value ' + JSON.stringify(bad) + ' has a tab or a line break, which the replay cannot send to Splunk.' };
    var out = [];
    for (var i = 0; i < lines.length || i === 0; i += size) {
      // SPL strings do not read \n or \t as escapes, so the separators are the characters themselves.
      out.push('| makeresults | eval hs_r=split(' + splStr(lines.slice(i, i + size).join('\n')) + ', "\n") | mvexpand hs_r' +
        ' | eval hs_f=split(hs_r, "\t"), ' + fields.map(function (f, j) { return f + '=mvindex(hs_f, ' + j + '), ' + f + '=if(len(' + f + ')>0, ' + f + ', null())'; }).join(', ') +
        ' | where isnotnull(hs_r) AND hs_r!="" | fields ' + fields.join(' ') + ' | outputlookup create_context=user' + (i ? ' append=true' : '') + ' ' + name);
    }
    return { searches: out };
  }

  // ---------- imported policy files ----------

  // The documents in a policy or NOG file: JSON, or YAML when yaml (js-yaml) is given. YAML is read with the
  // failsafe schema, so every value is a string: dates, times such as 12:30 (js-yaml 3 reads that as 750 in its
  // other schemas) and yes/no stay as written. Ports given as numbers arrive as strings of digits, which the
  // readers below accept. A list, a YAML stream or an "items" list gives several documents.
  // Returns { docs } or { error }.
  function readDocs(text, yaml) {
    var s = String(text == null ? '' : text).replace(/^﻿/, '');
    if (!s.trim()) return { error: 'The file is empty.' };
    var docs = null, t = s.trim(), jsonErr = '';
    if (t.charAt(0) === '{' || t.charAt(0) === '[') {
      try { docs = [JSON.parse(t)]; } catch (e) { jsonErr = e.message; }
    }
    if (!docs) {
      if (!yaml) return { error: 'The file is not valid JSON' + (jsonErr ? ' (' + jsonErr + ')' : '') + '.' };
      try {
        docs = [];
        // js-yaml 3 (bundled as js-yaml.js) loads safely with safeLoadAll; js-yaml 4 removed it and loadAll is safe.
        var all = yaml.DEFAULT_FULL_SCHEMA ? yaml.safeLoadAll : yaml.loadAll;
        all.call(yaml, s, function (d) { if (d != null) docs.push(d); }, { schema: yaml.FAILSAFE_SCHEMA });
      } catch (e) {
        return { error: 'The file is not valid YAML or JSON (' + (e.reason || e.message) + (e.mark ? ', line ' + (e.mark.line + 1) : '') + ').' };
      }
    }
    var out = [];
    docs.forEach(function (d) {
      if (Array.isArray(d)) out = out.concat(d);
      else if (isObj(d) && Array.isArray(d.items) && !d.spec) out = out.concat(d.items);
      else out.push(d);
    });
    return { docs: out };
  }

  // name, namespace and labels, at the top of a request body or under metadata.
  function metaOf(d) {
    var m = isObj(d.metadata) ? d.metadata : {};
    return { name: str(d.name != null ? d.name : m.name).trim(), namespace: str(d.namespace != null ? d.namespace : m.namespace).trim(),
      labels: isObj(d.labels) ? d.labels : isObj(m.labels) ? m.labels : null };
  }

  var RULE_KEYS = { description: 1, action: 1, source: 1, destination: 1 };
  var REF_KEYS = { networkRefs: 1, protoPorts: 1 };

  function refNames(side, where, errs) {
    var list = isObj(side) ? side.networkRefs : null, out = [];
    if (!Array.isArray(list) || !list.length) { errs.push(where + ' has no networkRefs.'); return out; }
    list.forEach(function (x, i) {
      var n = typeof x === 'string' ? x : isObj(x) && typeof x.name === 'string' ? x.name : '';
      if (!n.trim()) errs.push(where + ', networkRefs item ' + (i + 1) + ' has no name.');
      else if (out.indexOf(n.trim()) < 0) out.push(n.trim());
    });
    return out;
  }

  // protoPorts entries: TCP or UDP with a port from 1 to 65535, or ICMP without one (guide p.192).
  function protoPortsOf(list, where, errs) {
    var out = [];
    if (!Array.isArray(list) || !list.length) { errs.push(where + ' has an empty protoPorts list. Leave protoPorts out for all traffic.'); return out; }
    list.forEach(function (e, i) {
      var at = where + ', protoPorts item ' + (i + 1);
      if (!isObj(e)) { errs.push(at + ' is not a protocol and port.'); return; }
      var extra = Object.keys(e).filter(function (k) { return k !== 'protocol' && k !== 'port'; });
      if (extra.length) { errs.push(at + ' has ' + extra.join(', ') + ', which the replay does not support.'); return; }
      var pr = normProto(e.protocol);
      if (!pr.protocol || pr.icmpv6) { errs.push(at + ': protocol ' + JSON.stringify(e.protocol) + ' is not TCP, UDP or ICMP.'); return; }
      if (pr.protocol === 'ICMP') {
        if (e.port != null) errs.push(at + ': ICMP takes no port.');
        else out.push({ protocol: 'ICMP' });
        return;
      }
      var port = typeof e.port === 'string' && /^\d{1,5}$/.test(e.port.trim()) ? +e.port.trim() : e.port;
      if (typeof port !== 'number' || port % 1 !== 0 || port < 1 || port > 65535) {
        errs.push(at + ': port ' + JSON.stringify(e.port == null ? null : e.port) + ' is not a whole number from 1 to 65535.');
        return;
      }
      out.push({ protocol: pr.protocol, port: port });
    });
    return uniqPorts(out);
  }

  // Reads a policy file (text) into { body, rules, name, namespace, labels, errors, notes }. errors stop the import;
  // notes are shown with it. yaml: js-yaml, to read YAML.
  function readPolicyFile(text, yaml) {
    var r = readDocs(text, yaml);
    if (r.error) return { errors: [r.error], notes: [] };
    var pols = r.docs.filter(function (d) { return isObj(d) && isObj(d.spec) && Array.isArray(d.spec.rules); });
    if (!pols.length) {
      var nogLike = r.docs.some(function (d) { return isObj(d) && isObj(d.spec) && Array.isArray(d.spec.cidrs); });
      return { errors: [nogLike ? 'This is a NOG file. Choose it as the NOG file, and a policy file as the policy.' :
        'No policy found. The file needs spec.rules, as in a policy that the Policy tab downloads or a request body for POST /api/hs/v1/policies.'], notes: [] };
    }
    if (pols.length > 1) {
      return { errors: ['The file holds ' + pols.length + ' policies (' + shortList(pols.map(function (d) { return metaOf(d).name || 'no name'; }), 4) +
        '). Import one policy at a time.'], notes: [] };
    }
    var d = pols[0], meta = metaOf(d), errs = [], notes = [];
    var labels = [];
    if (meta.labels) Object.keys(meta.labels).forEach(function (k) { labels.push([k, str(meta.labels[k])]); });
    var rules = d.spec.rules.map(function (x, i) {
      var where = 'Rule ' + (i + 1);
      if (!isObj(x)) { errs.push(where + ' is not a rule.'); return null; }
      var extra = Object.keys(x).filter(function (k) { return !RULE_KEYS[k]; });
      if (extra.length) notes.push(where + ': ' + extra.join(', ') + (extra.length === 1 ? ' is' : ' are') + ' not used by the replay.');
      var act = String(x.action == null ? '' : x.action).trim().toLowerCase();
      if (act !== 'allow' && act !== 'deny') errs.push(where + ': action ' + JSON.stringify(x.action == null ? null : x.action) + ' is not allow or deny.');
      var src = refNames(x.source, where + ' source', errs), dst = refNames(x.destination, where + ' destination', errs);
      [['source', x.source], ['destination', x.destination]].forEach(function (sd) {
        if (!isObj(sd[1])) return;
        var bad = Object.keys(sd[1]).filter(function (k) { return !REF_KEYS[k] || (sd[0] === 'source' && k === 'protoPorts'); });
        if (bad.length) errs.push(where + ' ' + sd[0] + ': ' + bad.join(', ') + (bad.length === 1 ? ' is' : ' are') + ' not supported by the replay.');
      });
      var dest = isObj(x.destination) ? x.destination : {};
      var all = !('protoPorts' in dest);
      var ports = all ? [] : protoPortsOf(dest.protoPorts, where, errs);
      return { id: 'r' + (i + 1), enabled: true, action: act === 'deny' ? 'deny' : 'allow', sources: src, destinations: dst, ports: ports,
        allTraffic: all, description: str(x.description), autoDescription: false, origin: 'import', evidence: null };
    }).filter(Boolean);
    if (!rules.length && !errs.length) errs.push('The policy has no rules.');
    return { name: meta.name, namespace: meta.namespace, labels: labels, rules: rules, errors: errs, notes: notes };
  }

  // Reads a NOG file: request bodies for POST /api/hs/v1/network-object-groups, as the Policy tab downloads them.
  // Returns { nogs, errors, notes }. A group's VRF is spec.virtualNetwork.vrfs; with several, each host keeps its VRF.
  function readNogFile(text, yaml) {
    var r = readDocs(text, yaml);
    if (r.error) return { nogs: [], errors: [r.error], notes: [] };
    var errs = [], notes = [], seen = dict(), nogs = [];
    var docs = r.docs.filter(function (d) { return isObj(d) && isObj(d.spec) && Array.isArray(d.spec.cidrs); });
    if (!docs.length) {
      var pol = r.docs.some(function (d) { return isObj(d) && isObj(d.spec) && Array.isArray(d.spec.rules); });
      return { nogs: [], errors: [pol ? 'This is a policy file. Choose it as the policy, and a NOG file as the NOG file.' :
        'No network object groups found. Each needs a name and spec.cidrs, as in the NOG file that the Policy tab downloads.'], notes: [] };
    }
    docs.forEach(function (d, i) {
      var meta = metaOf(d), name = meta.name, where = 'NOG ' + (name || i + 1);
      if (!name) { errs.push('NOG ' + (i + 1) + ' has no name.'); return; }
      if (seen[name]) { errs.push(where + ' is in the file twice.'); return; }
      seen[name] = 1;
      var vn = isObj(d.spec.virtualNetwork) ? d.spec.virtualNetwork : {};
      var vrfs = strList(vn.vrfs).map(function (v) { return v.trim(); }).filter(Boolean);
      var hosts = [], fam = 0;
      d.spec.cidrs.forEach(function (c) {
        var p = typeof c === 'string' ? parseCidr(c) : null;
        if (!p) { errs.push(where + ': ' + JSON.stringify(c) + ' is not an address or prefix.'); return; }
        fam = fam || p.family;
        var ip = p.prefix === (p.family === 4 ? 32 : 128) ? p.text.replace(/\/\d+$/, '') : p.text;
        if (vrfs.length > 1) vrfs.forEach(function (v) { hosts.push({ ip: ip, name: '', vrf: v }); });
        else hosts.push({ ip: ip, name: '' });
      });
      if (!d.spec.cidrs.length) notes.push(where + ' has no addresses, so it matches no flows.');
      nogs.push({ id: 'n' + (nogs.length + 1), name: name, vrf: vrfs.length === 1 ? vrfs[0] : '', family: fam === 6 ? 6 : 4, category: 'hosts',
        tier: 'app', kind: 'one', hosts: hosts, description: str(d.spec.description) });
    });
    return { nogs: nogs, errors: errs, notes: notes };
  }

  // A draft from an imported policy (read by readPolicyFile) and its NOGs (readNogFile, or none). The NOGs of the
  // file count as proposed NOGs: in the replay they stand in for NOGs of the same name in the lookup.
  function importPolicy(pol, nogs, o) {
    o = o || {};
    var p = newPolicy({ kind: 'app', app: '', vrf: '*', now: o.now });
    p.kind = 'import';
    p.name = pol.name || 'imported-policy';
    p.namespace = pol.namespace || 'hypershield';
    p.labels = (pol.labels || []).map(function (l) { return [l[0], l[1]]; });
    p.rules = JSON.parse(JSON.stringify(pol.rules || []));
    p.nogs = JSON.parse(JSON.stringify(nogs || []));
    p.source.file = str(o.file);
    return p;
  }

  // ---------- drafts ----------

  function toDraftDoc(policy) { return JSON.parse(JSON.stringify(policy)); }

  function str(v) { return typeof v === 'string' ? v : (v == null ? '' : String(v)); }
  function strList(v) { return Array.isArray(v) ? v.filter(function (x) { return typeof x === 'string' && x; }) : []; }
  function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
  function validPort(e) {
    return isObj(e) && (e.protocol === 'ICMP' ||
      ((e.protocol === 'TCP' || e.protocol === 'UDP') && typeof e.port === 'number' && e.port % 1 === 0 && e.port >= 1 && e.port <= 65535));
  }
  function depList(v) {
    return Array.isArray(v) ? v.filter(isObj).map(function (d) {
      var o = { from: str(d.from), to: str(d.to) };
      if (d.protocols) o.protocols = strList(d.protocols);
      return o;
    }) : [];
  }

  // Where a rule came from: built from the map, written by hand, read from an imported file, or added from a replay.
  var ORIGINS = { observed: 1, manual: 1, 'import': 1, replay: 1 };

  // Reads a saved draft. Every field is checked and given its expected type, so a damaged record cannot break the tab.
  function fromDraftDoc(doc) {
    var p = typeof doc === 'string' ? JSON.parse(doc) : JSON.parse(JSON.stringify(doc));
    if (!isObj(p) || p.version !== 1 || !Array.isArray(p.rules)) throw new Error('The saved draft has an unknown format.');
    var kind = p.kind === 'scope' || p.kind === 'import' ? p.kind : 'app';
    var out = {
      version: 1,
      kind: kind,
      app: kind === 'app' ? str(p.app) : '',
      base: kind === 'scope' ? toK8sName(str(p.base), 'adm-scope') : '',
      vrf: str(p.vrf) || '*',
      name: str(p.name),
      namespace: str(p.namespace),
      labels: Array.isArray(p.labels) ? p.labels.filter(function (l) { return Array.isArray(l) && l.length; })
        .map(function (l) { return [str(l[0]), str(l[1])]; }) : [],
      includeDenied: !!p.includeDenied,
      rules: [],
      nogs: [],
      ignored: strList(p.ignored),
      source: {}
    };
    var src = isObj(p.source) ? p.source : {};
    ['earliest', 'latest', 'from', 'to', 'builtAt'].forEach(function (k) { out.source[k] = str(src[k]); });
    if (kind === 'import') out.source.file = str(src.file);   // the imported file's name
    out.source.truncated = !!src.truncated;
    out.source.rowLimit = rowLimitOf(src.rowLimit);
    var sc = isObj(src.scope) ? src.scope : null;
    out.source.scope = sc && typeof sc.from === 'string' && typeof sc.to === 'string' && SCOPE_SPL_RE.test(sc.from) && SCOPE_SPL_RE.test(sc.to)
      ? { from: sc.from || '*', to: sc.to || '*', dir: sc.dir === 'both' ? 'both' : 'one', text: '' } : null;
    if (out.source.scope) {
      out.source.scope.text = scopeText(out.source.scope);
      if (!out.source.scope.text) out.source.scope = null;
    }
    var st = isObj(src.stats) ? src.stats : null;
    out.source.stats = st ? {
      rows: +st.rows || 0, denied: +st.denied || 0, noPort: +st.noPort || 0, icmpv6: +st.icmpv6 || 0,
      unsupported: isObj(st.unsupported) ? st.unsupported : {}, dropped: depList(st.dropped), noPortDeps: depList(st.noPortDeps)
    } : null;
    out.nogs = (Array.isArray(p.nogs) ? p.nogs : []).filter(isObj).map(function (g, i) {
      var o = {
        id: str(g.id) || 'n' + (i + 1), name: str(g.name), vrf: str(g.vrf), family: g.family === 6 ? 6 : 4,
        category: CATEGORIES[g.category] ? g.category : 'hosts', tier: str(g.tier) || 'app',
        kind: g.kind === 'same' || g.kind === 'net' ? g.kind : 'one',
        // A host is an address, or for an imported group a prefix, with its own VRF when the group spans several.
        hosts: (Array.isArray(g.hosts) ? g.hosts : []).filter(function (h) { return isObj(h) && typeof h.ip === 'string' && parseCidr(h.ip); })
          .map(function (h) { var o = { ip: h.ip, name: str(h.name) }; if (h.vrf && typeof h.vrf === 'string') o.vrf = h.vrf; return o; }),
        description: str(g.description)
      };
      var c = o.kind === 'net' && typeof g.cidr === 'string' ? parseCidr(g.cidr) : null;
      if (o.kind === 'net') {
        if (c && c.text === g.cidr) o.cidr = c.text; else o.kind = 'one';
      }
      return o;
    }).filter(function (g) { return g.name; });
    var nogIds = dict();
    out.nogs.forEach(function (g) {
      if (nogIds[g.id]) g.id = nextId(out.nogs, 'n');
      nogIds[g.id] = 1;
    });
    var ids = dict();
    out.rules = p.rules.filter(isObj).map(function (r, i) {
      var e = isObj(r.evidence) ? r.evidence : null;
      var id = str(r.id) || 'r' + (i + 1);
      return {
        id: id, enabled: r.enabled !== false, action: r.action === 'deny' ? 'deny' : 'allow',
        sources: strList(r.sources), destinations: strList(r.destinations),
        ports: uniqPorts((Array.isArray(r.ports) ? r.ports : []).filter(validPort)), allTraffic: !!r.allTraffic,
        description: str(r.description), autoDescription: !!r.autoDescription, origin: ORIGINS[r.origin] ? r.origin : 'observed',
        evidence: e ? {
          flows: +e.flows || 0, bytes: +e.bytes || 0, pairs: +e.pairs || 0, seen: strList(e.seen),
          policies: (Array.isArray(e.policies) ? e.policies : []).filter(function (x) { return isObj(x) && typeof x.name === 'string'; })
            .map(function (x) { return { name: x.name, verdict: x.verdict === 'deny' ? 'deny' : 'permit' }; }),
          denied: !!e.denied, unsupported: strList(e.unsupported)
        } : null
      };
    });
    out.rules.forEach(function (r) {
      if (ids[r.id]) r.id = nextId(out.rules, 'r');
      ids[r.id] = 1;
    });
    return out;
  }

  return {
    VERSION: VERSION,
    ROW_LIMIT: ROW_LIMIT,
    ROW_LIMITS: ROW_LIMITS,
    rowLimitOf: rowLimitOf,
    EPHEMERAL_MIN: EPHEMERAL_MIN,
    ROLE_RE: ROLE_RE,
    SINK_ROLE: SINK_ROLE,
    roleOf: roleOf,
    tierHint: tierHint,
    appOf: appOf,
    isSinkRole: isSinkRole,
    tierOrder: tierOrder,
    normalizeRow: normalizeRow,
    parseIp: parseIp,
    parseCidr: parseCidr,
    cidrContains: cidrContains,
    hostCidr: hostCidr,
    compareIp: compareIp,
    isPublicIp: isPublicIp,
    SCOPE_MAX: SCOPE_MAX,
    VRF_RE: VRF_RE,
    parseScope: parseScope,
    scopeOf: scopeOf,
    scopeText: scopeText,
    scopeRecord: scopeRecord,
    scopeMatch: scopeMatch,
    vrfError: vrfError,
    pairsCall: pairsCall,
    normProto: normProto,
    portKey: portKey,
    uniqPorts: uniqPorts,
    serviceName: serviceName,
    portLabel: portLabel,
    formatPortsText: formatPortsText,
    parsePortsText: parsePortsText,
    isDns1123Label: isDns1123Label,
    isDns1123Subdomain: isDns1123Subdomain,
    toK8sName: toK8sName,
    toLabelValue: toLabelValue,
    parseLabelsText: parseLabelsText,
    formatLabelsText: formatLabelsText,
    autoDescription: autoDescription,
    draftKey: draftKey,
    versionKey: versionKey,
    draftVersion: draftVersion,
    topVersion: topVersion,
    importKey: importKey,
    uniqueName: uniqueName,
    deriveRules: deriveRules,
    newPolicy: newPolicy,
    buildPolicy: buildPolicy,
    nextId: nextId,
    buildNogIndex: buildNogIndex,
    validate: validate,
    uncovered: uncovered,
    scopeLists: scopeLists,
    scopeBase: scopeBase,
    scopeKeyOf: scopeKeyOf,
    scopeDraftKey: scopeDraftKey,
    subjectText: subjectText,
    hash64: hash64,
    ignoreRules: ignoreRules,
    depKey: depKey,
    addRules: addRules,
    renameNog: renameNog,
    renameError: renameError,
    nogStatus: nogStatus,
    makeResolver: makeResolver,
    toRestBody: toRestBody,
    toNogBodies: toNogBodies,
    toJson: toJson,
    toYaml: toYaml,
    toYamlDocs: toYamlDocs,
    headerComments: headerComments,
    toCsv: toCsv,
    overrideLines: overrideLines,
    rangeText: rangeText,
    shortTime: shortTime,
    toDraftDoc: toDraftDoc,
    fromDraftDoc: fromDraftDoc,
    flowPortKey: flowPortKey,
    replayFlowKey: replayFlowKey,
    replayDecider: replayDecider,
    compileReplay: compileReplay,
    replayDecideCompiled: replayDecideCompiled,
    replaySpl: replaySpl,
    replayOutputSpl: replayOutputSpl,
    replayHash: replayHash,
    replayUploads: replayUploads,
    DEFAULT_TOKEN: DEFAULT_TOKEN,
    readPolicyFile: readPolicyFile,
    readNogFile: readNogFile,
    importPolicy: importPolicy,
    shortList: shortList
  };
}));
