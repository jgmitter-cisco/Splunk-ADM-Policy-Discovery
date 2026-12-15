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

// Unit tests for hs_adm_policy_core.js. Run: node --test test/unit/
'use strict';
var test = require('node:test');
var assert = require('node:assert/strict');
var fs = require('fs');
var path = require('path');
var cp = require('child_process');

var W = path.resolve(__dirname, '..', '..');
var core = require(path.join(W, 'hypershield_adm/appserver/static/hs_adm_policy_core.js'));
var fx = require(path.join(W, 'test/fixtures/invoice.js'));

function py(script, args, input) {
  var r = cp.spawnSync('python3', ['-I', path.join(__dirname, script)].concat(args || []), { input: input, encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
}
function yamlParse(text) {
  var r = py('yaml_check.py', [], text);
  assert.equal(r.code, 0, r.err);
  return JSON.parse(r.out);
}
function schema(kind, obj) {
  var r = py('schema_check.py', [kind], JSON.stringify(obj));
  return { ok: r.code === 0, text: (r.out + r.err).trim() };
}

// Rows the way the map hands them over: json_rows -> objects, appMap from overrides, then normalizeRow.
function mapRows(data) {
  var appMap = {};
  var objs = data.rows.map(function (r) {
    var o = {};
    data.fields.forEach(function (k, i) { o[k] = r[i]; });
    if (o.client_map_app || o.client_map_tier) appMap[o.client_app] = { app: o.client_map_app, tier: o.client_map_tier };
    if (o.server_map_app || o.server_map_tier) appMap[o.server_app] = { app: o.server_map_app, tier: o.server_map_tier };
    return o;
  });
  return { rows: objs.map(function (o) { return core.normalizeRow(o, appMap); }), appMap: appMap };
}
var M = mapRows(fx);
var IDX = core.buildNogIndex(fx.nogResults);
var KNOWN = {};
Object.keys(IDX).forEach(function (k) { KNOWN[k] = 1; });

function build(extra) {
  var o = { app: 'invoice', vrf: 'prod', appMap: M.appMap, knownNames: KNOWN, now: '2026-12-04T14:05:00.000Z',
    from: '2026-11-27T14:00:00.000+00:00', to: '2026-12-04T14:00:00.000+00:00' };
  Object.keys(extra || {}).forEach(function (k) { o[k] = extra[k]; });
  return core.buildPolicy(M.rows, o);
}
function summary(rules) {
  return rules.map(function (r) {
    return r.sources.join('+') + ' > ' + r.destinations.join('+') + ' : ' + r.ports.map(core.portKey).join(',');
  });
}
function rule(id, action, src, dst, ports, extra) {
  var r = { id: id, enabled: true, action: action, sources: src, destinations: dst,
    ports: core.parsePortsText(ports).entries, allTraffic: false, description: '', autoDescription: false, origin: 'manual' };
  Object.keys(extra || {}).forEach(function (k) { r[k] = extra[k]; });
  return r;
}
function codes(checks, ruleId) {
  return checks.issues.filter(function (i) { return ruleId === undefined || i.rule === ruleId; })
    .map(function (i) { return i.level + ':' + i.code; }).sort();
}

// ---------- classification: same results as the 1.0.0 map code ----------

function mapFunctions(file) {
  var src = fs.readFileSync(path.join(W, file), 'utf8');
  var start = src.indexOf('var SVGNS'), end = src.indexOf('var SPL =');
  if (end < 0) end = src.indexOf('var TABLE =');   // 1.2.0 builds the search text from the checked inputs
  assert.ok(start > 0 && end > start, 'found the declarations in ' + file);
  return new Function(src.slice(start, end) +
    '\nreturn { roleOf: roleOf, tierHint: tierHint, appOf: appOf, SINK_ROLE: SINK_ROLE, setMap: function (m) { appMap = m; } };')();
}

['test/fixtures/hs_adm_map-1.0.0.js', 'hypershield_adm/appserver/static/hs_adm_map.js'].forEach(function (file) {
test('classification matches the map functions in ' + file.split('/')[0] + ' ' + path.basename(file), function () {
  var orig = mapFunctions(file);
  var names = ['billing-app-lb', 'billing-db-servers', 'invoice-app', 'invoice-app-lb', 'invoice-db-lb', 'invoice-db',
    'campus-users', 'corp-dns', 'corp-ntp', 'pseudoco-internet', 'world', 'foo', 'a-b-c-app', 'x-partner-acme-1',
    'web', '', 'invoice-clients-2', 'my-vrf-any', 'shared', 'hr-common-services', 'x-quarantine', 'inv-web',
    'backup01', '10.1.2.3', 'team-a-api', 'svc-app-subnet', 'svc-db-subnet', 'svc-db-servers'];
  var maps = [{}, { foo: { app: 'billing', tier: 'app' }, 'campus-users': { app: 'invoice', tier: '' }, web: { app: '', tier: 'lb' } }];
  maps.forEach(function (m) {
    orig.setMap(m);
    names.forEach(function (n) {
      ['nog', 'netbox', 'ip'].forEach(function (kind) {
        assert.equal(core.appOf(n, kind, m), orig.appOf(n, kind), 'appOf ' + n + ' ' + kind);
      });
      assert.equal(core.roleOf(n, m), orig.roleOf(n), 'roleOf ' + n);
      assert.equal(core.tierHint(core.roleOf(n, m)), orig.tierHint(orig.roleOf(n)), 'tierHint ' + n);
      assert.equal(core.isSinkRole(core.roleOf(n, m)), orig.SINK_ROLE.test(orig.roleOf(n)), 'sink ' + n);
    });
  });
});
});

test('map row conversion is unchanged from 1.0.0 and matches normalizeRow', function () {
  function block(file) {
    var src = fs.readFileSync(path.join(W, file), 'utf8');
    var a = src.indexOf('o.flows = +o.flows || 0;'), b = src.indexOf('return o;', a);
    assert.ok(a > 0 && b > a, 'row conversion found in ' + file);
    return src.slice(a, b).replace(/\s+/g, ' ');
  }
  assert.equal(block('hypershield_adm/appserver/static/hs_adm_map.js'), block('test/fixtures/hs_adm_map-1.0.0.js'));
  var conv = new Function('o', 'appOf', block('hypershield_adm/appserver/static/hs_adm_map.js') + ' return o;');
  var samples = fx.rows.map(function (r) { var o = {}; fx.fields.forEach(function (k, i) { o[k] = r[i]; }); return o; });
  samples.forEach(function (s) {
    var a = conv(JSON.parse(JSON.stringify(s)), function (g, k) { return core.appOf(g, k, {}); });
    var b = core.normalizeRow(JSON.parse(JSON.stringify(s)), {});
    assert.deepEqual(a, b);
  });
});

test('normalizeRow matches the 1.0.0 conversion and can run twice', function () {
  var o = core.normalizeRow({ flows: '12', bytes: 'x', deny: '1', decision: 'permit', policy: null,
    client_app: 'invoice-app', client_kind: 'nog', server_app: '10.1.1.1', server_kind: 'ip' }, {});
  assert.deepEqual([o.flows, o.bytes, o.deny, o.decision, o.policy, o.client_appname, o.server_appname],
    [12, 0, true, ['permit'], [], 'invoice', null]);
  core.normalizeRow(o, {});
  assert.equal(o.deny, true);
  assert.equal(core.normalizeRow({ deny: '0' }, {}).deny, false);
});

// ---------- addresses ----------

test('IP and CIDR parsing, containment and formatting', function () {
  assert.equal(core.parseCidr('10.1.2.3/8').text, '10.0.0.0/8');
  assert.equal(core.parseCidr('10.1.2.3').text, '10.1.2.3/32');
  assert.equal(core.parseCidr('2001:DB8:0:0:1:0:0:1').text, '2001:db8::1:0:0:1/128');
  assert.equal(core.parseCidr('2001:db8::/32').text, '2001:db8::/32');
  assert.equal(core.parseCidr('::').text, '::/128');
  assert.equal(core.parseCidr('::ffff:192.0.2.1').text, '::ffff:c000:201/128');
  assert.equal(core.parseCidr('fe80::1%eth0').text, 'fe80::1/128');
  assert.equal(core.parseCidr('1:0:0:2:0:0:0:3').text, '1:0:0:2::3/128');
  assert.equal(core.parseCidr('1:2:3:4:5:6:7::').text, '1:2:3:4:5:6:7:0/128');
  ['', '1.2.3', '256.1.1.1', '10.0.0.0/33', '1::2::3', '1:2:3:4:5:6:7:8:9', 'gggg::', '::/129', '10.0.0.0/x', '1:2:3:4:5:6:7:8::']
    .forEach(function (s) { assert.equal(core.parseCidr(s), null, s); });
  var c = core.parseCidr;
  assert.ok(core.cidrContains(c('10.0.0.0/8'), c('10.20.4.31')));
  assert.ok(core.cidrContains(c('0.0.0.0/0'), c('192.168.1.0/24')));
  assert.ok(!core.cidrContains(c('10.20.4.0/24'), c('10.20.5.1')));
  assert.ok(!core.cidrContains(c('10.20.4.0/24'), c('10.20.0.0/16')));
  assert.ok(!core.cidrContains(c('::/0'), c('10.0.0.1')), 'families never mix');
  assert.ok(core.cidrContains(c('2001:db8::/32'), c('2001:db8:ffff::1')));
  assert.ok(core.isPublicIp('151.101.1.69'));
  ['10.30.1.77', '172.20.1.1', '192.168.0.4', '100.64.3.3', '169.254.1.1', '127.0.0.1', 'fd00::1', 'fe80::2', '2001:db8::5', 'junk']
    .forEach(function (ip) { assert.ok(!core.isPublicIp(ip), ip); });
  assert.ok(core.isPublicIp('2606:4700::1111'));
  assert.deepEqual(['10.0.0.10', '10.0.0.9', '9.9.9.9', '::1'].sort(core.compareIp), ['9.9.9.9', '10.0.0.9', '10.0.0.10', '::1']);
});

// ---------- ports ----------

test('ports text parser', function () {
  function p(t) { var r = core.parsePortsText(t); return { keys: r.entries.map(core.portKey), errors: r.errors.length }; }
  assert.deepEqual(p('TCP 80, 443; UDP 53; ICMP'), { keys: ['TCP/80', 'TCP/443', 'UDP/53', 'ICMP'], errors: 0 });
  assert.deepEqual(p('tcp:8443 tcp:8080'), { keys: ['TCP/8080', 'TCP/8443'], errors: 0 });
  assert.deepEqual(p('443/tcp, 53/udp'), { keys: ['TCP/443', 'UDP/53'], errors: 0 });
  assert.deepEqual(p('TCP : 80 (HTTP); TCP : 443 (HTTPS)'), { keys: ['TCP/80', 'TCP/443'], errors: 0 });
  assert.deepEqual(p('TCP 8000-8003'), { keys: ['TCP/8000', 'TCP/8001', 'TCP/8002', 'TCP/8003'], errors: 0 });
  assert.deepEqual(p('TCP 8000 - 8001'), { keys: ['TCP/8000', 'TCP/8001'], errors: 0 });
  assert.deepEqual(p('icmpv6'), { keys: ['ICMP'], errors: 0 });
  assert.deepEqual(p('UDP 53, 53'), { keys: ['UDP/53'], errors: 0 });
  assert.equal(p('80').errors, 1, 'port without protocol');
  assert.equal(p('TCP 0').errors, 1);
  assert.equal(p('TCP 70000').errors, 1);
  assert.equal(p('TCP 9000-8000').errors, 1);
  assert.equal(p('TCP 1-1000').errors, 1, 'range over 64 ports');
  assert.equal(p('SCTP 9').errors, 2, 'unknown protocol, then a port with no protocol');
  assert.equal(p('ICMP 8').errors, 1);
  assert.equal(p('any').errors, 1);
  assert.equal(core.formatPortsText(core.parsePortsText('udp 53; icmp; tcp 443, 80').entries), 'TCP 80, 443; UDP 53; ICMP');
  assert.equal(core.portLabel({ protocol: 'TCP', port: 5432 }), 'TCP : 5432 (PostgreSQL)');
  assert.equal(core.portLabel({ protocol: 'TCP', port: 51544 }), 'TCP : 51544');
  assert.equal(core.portLabel({ protocol: 'ICMP' }), 'ICMP');
  assert.deepEqual(core.normProto('17'), { protocol: 'UDP' });
  assert.deepEqual(core.normProto('ipv6-icmp'), { protocol: 'ICMP', icmpv6: true });
  assert.deepEqual(core.normProto('112'), { protocol: null, raw: '112' });
});

// ---------- names ----------

test('Kubernetes names and labels', function () {
  assert.equal(core.toK8sName('Invoice App (Agent)!'), 'invoice-app-agent');
  assert.equal(core.toK8sName('---'), 'policy');
  assert.equal(core.toK8sName(new Array(80).join('ab-')).length <= 63, true);
  assert.ok(core.isDns1123Subdomain('invoice-allow'));
  assert.ok(core.isDns1123Subdomain('a.b-c'));
  assert.ok(!core.isDns1123Subdomain('Invoice'));
  assert.ok(!core.isDns1123Subdomain('-a'));
  assert.ok(core.isDns1123Label('hypershield'));
  assert.ok(!core.isDns1123Label('a.b'));
  var l = core.parseLabelsText('app=invoice, generated-by=hypershield-adm\nexample.com/team=net');
  assert.deepEqual(l, { labels: [['app', 'invoice'], ['generated-by', 'hypershield-adm'], ['example.com/team', 'net']], errors: [] });
  assert.equal(core.parseLabelsText('bad key=x').errors.length, 1);
  assert.equal(core.parseLabelsText('app=-x').errors.length, 1);
  assert.equal(core.parseLabelsText('app=a, app=b').errors.length, 1);
  assert.equal(core.toLabelValue('invoice app/2'), 'invoice-app-2');
  assert.equal(core.draftKey('invoice', '*'), 'p.invoice._002a');
  assert.equal(core.draftKey('invoice', 'prod'), 'p.invoice.prod');
  assert.equal(core.draftKey('a b/c', 'prod'), 'p.a_0020b_002fc.prod');
  // Pairs that shared a key in the first build no longer do.
  [[['a', 'b__c'], ['a__b', 'c']], [['x', '*'], ['x', 'all']], [['Invoice App', 'prod'], ['Invoice_App', 'prod']], [['a.b', 'c'], ['a', 'b.c']]]
    .forEach(function (pair) { assert.notEqual(core.draftKey(pair[0][0], pair[0][1]), core.draftKey(pair[1][0], pair[1][1]), JSON.stringify(pair)); });
  assert.match(core.draftKey('ünï/\u2028', 'v'), /^[A-Za-z0-9_.-]+$/);
});

// ---------- building rules ----------

var EXPECTED = [
  'campus-users > invoice-app-lb : TCP/80,TCP/443',
  'invoice-clients > invoice-app-lb : TCP/443',
  'jumphost-admins > invoice-app-lb : TCP/80',
  'jumphost-admins > invoice-app : TCP/22',
  'invoice-app-lb > invoice-app : TCP/8080,TCP/8443,ICMP',
  'invoice-db > invoice-app : TCP/51544',
  'invoice-app > invoice-db-lb : TCP/5432',
  'invoice-clients-2 > invoice-db : TCP/5432',
  'invoice-db-lb > invoice-db : TCP/5432',
  'invoice-db > invoice-db : TCP/5432',
  'invoice-app-lb+invoice-app+invoice-db > corp-ntp : UDP/123',
  'invoice-app+invoice-db > corp-dns : UDP/53',
  'invoice-app > invoice-internet : TCP/443',
  'invoice-app > pseudoco-internet : TCP/80,TCP/443'
];

test('builds the Invoice App rules in tier order', function () {
  var p = build();
  assert.deepEqual(summary(p.rules), EXPECTED);
  assert.deepEqual(p.rules.map(function (r) { return r.id; }), EXPECTED.map(function (x, i) { return 'r' + (i + 1); }));
  p.rules.forEach(function (r) { assert.equal(r.action, 'allow'); assert.equal(r.enabled, true); assert.equal(r.origin, 'observed'); });
  var r1 = p.rules[0];
  assert.equal(r1.description, 'campus-users to invoice-app-lb');
  assert.deepEqual([r1.evidence.flows, r1.evidence.pairs, r1.evidence.seen], [1451, 3, ['IPFIX']]);
  assert.deepEqual(r1.evidence.policies, [{ name: 'redvrf-allow', verdict: 'permit' }]);
  var r4 = p.rules[3];
  assert.deepEqual([r4.evidence.flows, r4.evidence.seen], [0, ['DPU policy log']], 'flow seen only in policy logs');
  assert.equal(p.rules[10].description, 'invoice-app-lb, invoice-app, invoice-db to corp-ntp');
  assert.equal(p.name, 'invoice-allow');
  assert.equal(p.namespace, 'hypershield');
  assert.deepEqual(p.labels, [['app', 'invoice'], ['generated-by', 'hypershield-adm']]);
});

test('proposes NOGs for hosts outside any NOG', function () {
  var p = build();
  assert.deepEqual(p.nogs.map(function (g) {
    return [g.name, g.category, g.tier, g.vrf, g.hosts.map(function (h) { return h.ip + (h.name ? ' ' + h.name : ''); }).join(',')];
  }), [
    ['invoice-clients', 'client', 'users', 'prod', '10.30.1.77,10.30.1.78'],
    ['invoice-clients-2', 'client', 'users', 'prod', '10.40.9.15 backup01'],
    ['invoice-internet', 'internet', 'internet', 'prod', '151.101.1.69']
  ]);
  assert.match(p.nogs[1].description, /backup01/);
  assert.deepEqual(core.overrideLines(p), ['invoice-clients,invoice,users', 'invoice-clients-2,invoice,users', 'invoice-internet,invoice,internet']);
});

test('records what it left out', function () {
  var s = build().source.stats;
  assert.equal(s.denied, 1);
  assert.equal(s.noPort, 0);
  assert.deepEqual(s.dropped, [{ from: 'invoice-app-lb', to: 'invoice-app-lb', protocols: ['112'] }]);
});

test('Include denied flows adds the denied dependency', function () {
  var p = build({ includeDenied: true });
  var r = p.rules.filter(function (x) { return x.sources[0] === 'campus-users' && x.destinations[0] === 'invoice-db'; });
  assert.equal(r.length, 1);
  assert.equal(r[0].evidence.denied, true);
  assert.deepEqual(r[0].evidence.policies, [{ name: 'invoice-legacy-deny', verdict: 'deny' }]);
});

test('tier merge can be turned off and never merges self-dependencies', function () {
  var d = core.deriveRules(M.rows, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN, mergeTiers: false });
  var ntp = d.rules.filter(function (r) { return r.destinations[0] === 'corp-ntp'; });
  assert.equal(ntp.length, 3);
  assert.equal(d.rules.length, EXPECTED.length + 3);
  var self = build().rules.filter(function (r) { return r.sources[0] === r.destinations[0]; });
  assert.deepEqual(summary(self), ['invoice-db > invoice-db : TCP/5432']);
});

test('member hosts, IPv6 groups and several VRFs get distinct proposed names', function () {
  var rows = [
    { vrf_name: 'red', client: '10.1.1.5', client_app: 'shop-web', client_name: 'shop-web', client_kind: 'netbox',
      server: '10.1.2.5', server_app: 'shop-db', server_kind: 'nog', server_port: '5432', proto: 'TCP' },
    { vrf_name: 'blue', client: '10.1.1.5', client_app: '10.1.1.5', client_kind: 'ip',
      server: '10.1.2.5', server_app: 'shop-db', server_kind: 'nog', server_port: '5432', proto: 'TCP' },
    { vrf_name: 'red', client: '2001:db8:1::5', client_app: '2001:db8:1::5', client_kind: 'ip',
      server: '10.1.2.5', server_app: 'shop-db', server_kind: 'nog', server_port: '443', proto: 'TCP' }
  ].map(function (o) { return core.normalizeRow(o, {}); });
  var d = core.deriveRules(rows, { app: 'shop', appMap: {} });
  assert.deepEqual(d.nogs.map(function (g) { return g.name + ':' + g.category + ':' + g.tier; }).sort(), [
    'shop-clients-blue:client:users', 'shop-clients-v6-red:client:users', 'shop-web-red:member:web'
  ]);
});

// ---------- checks ----------

test('checks on the Invoice App policy', function () {
  var p = build();
  var v = core.validate(p, { nogIndex: IDX });
  assert.equal(v.counts.error, 0, JSON.stringify(v.issues, null, 1));
  assert.deepEqual(codes(v, null), ['info:create', 'info:denied', 'warning:dropped']);
  assert.deepEqual(codes(v, 'r6'), ['warning:ephemeral']);
  assert.deepEqual(codes(v, 'r11'), ['warning:namespace']);
  assert.match(v.issues.filter(function (i) { return i.code === 'create'; })[0].text, /invoice-clients, invoice-clients-2, invoice-internet/);
  assert.deepEqual(v.usedNogs.map(function (g) { return g.name; }), ['invoice-clients', 'invoice-clients-2', 'invoice-internet']);
  assert.ok(v.bytes > 1000 && v.bytes < 20000);
  var t = core.validate(p, { nogIndex: IDX, truncated: true });
  assert.ok(codes(t, null).indexOf('warning:truncated') >= 0);
});

test('policy field checks', function () {
  var p = build();
  p.name = 'Invoice_Allow';
  p.namespace = 'Hyper.shield';
  p.labels.push(['app', 'x']);
  var v = core.validate(p, { nogIndex: IDX });
  assert.deepEqual(codes(v, null).filter(function (c) { return /^error/.test(c); }), ['error:labels', 'error:name', 'error:namespace']);
});

test('rule checks: refs, ports, families, disabled rules', function () {
  var idx = core.buildNogIndex(fx.nogResults.concat([{ nog: 'v6-clients', members: 'prod|2001:db8:9::/48', namespaces: 'hypershield' }]));
  var p = core.newPolicy({ app: 'invoice' });
  p.rules = [
    rule('r1', 'allow', ['no-such-nog'], ['invoice-app'], 'TCP 80'),
    rule('r2', 'allow', ['campus-users'], [], ''),
    rule('r3', 'allow', ['campus-users'], ['invoice-app'], '', { allTraffic: true }),
    rule('r4', 'allow', ['v6-clients'], ['invoice-app'], 'TCP 443'),
    rule('r5', 'allow', ['campus-users'], ['invoice-db'], 'TCP 40000, 50000'),
    rule('r6', 'allow', ['no-such-nog-2'], ['invoice-db'], 'TCP 1', { enabled: false })
  ];
  var v = core.validate(p, { nogIndex: idx });
  assert.deepEqual(codes(v, 'r1'), ['error:ref']);
  assert.deepEqual(codes(v, 'r2'), ['error:destination', 'error:ports']);
  assert.deepEqual(codes(v, 'r3'), ['warning:all']);
  assert.deepEqual(codes(v, 'r4'), ['error:family']);
  assert.deepEqual(codes(v, 'r5'), ['warning:ephemeral']);
  assert.deepEqual(codes(v, 'r6'), [], 'disabled rules are not checked');
  var many = core.newPolicy({ app: 'invoice' });
  many.rules = [rule('r1', 'allow', ['campus-users'], ['invoice-app'], 'TCP 1000-1063; TCP 2000-2010')];
  assert.deepEqual(codes(core.validate(many, { nogIndex: idx }), 'r1'), ['warning:many']);
  var none = core.newPolicy({ app: 'invoice' });
  none.rules = [rule('r1', 'allow', ['campus-users'], ['invoice-app'], 'TCP 80', { enabled: false })];
  assert.ok(codes(core.validate(none, { nogIndex: idx }), null).indexOf('error:empty') >= 0);
});

test('rule order: never reached, adds nothing, partial overlap, CIDR cover', function () {
  var idx = core.buildNogIndex(fx.nogResults.concat([{ nog: 'all-private', members: '*|10.0.0.0/8', namespaces: 'hypershield' }]));
  var p = core.newPolicy({ app: 'invoice' });
  p.rules = [
    rule('a', 'allow', ['campus-users'], ['invoice-app-lb'], 'TCP 80, 443'),
    rule('b', 'deny', ['campus-users'], ['invoice-app-lb'], 'TCP 443'),
    rule('c', 'allow', ['campus-users'], ['invoice-app-lb'], 'TCP 80'),
    rule('d', 'deny', ['invoice-db-lb'], ['invoice-db'], 'TCP 5432'),
    rule('e', 'allow', ['invoice-db-lb'], ['invoice-db'], 'TCP 5432, 6432'),
    rule('f', 'allow', ['all-private'], ['corp-dns'], 'UDP 53'),
    rule('g', 'allow', ['campus-users'], ['corp-dns'], 'UDP 53'),
    rule('h', 'allow', ['pseudoco-internet'], ['corp-dns'], 'UDP 53')
  ];
  var v = core.validate(p, { nogIndex: idx });
  assert.deepEqual(codes(v, 'b'), ['error:shadow']);
  assert.match(v.byRule.b[0].text, /rule 1 matches all of this traffic first and allows it/);
  assert.deepEqual(codes(v, 'c'), ['warning:redundant']);
  assert.deepEqual(codes(v, 'e'), ['warning:overlap']);
  assert.deepEqual(codes(v, 'g'), ['warning:redundant'], 'covered through 10.0.0.0/8 in any VRF');
  assert.deepEqual(codes(v, 'h'), [], 'public ranges are not inside 10.0.0.0/8');
});

// ---------- coverage of new data against a saved draft ----------

test('uncovered dependencies', function () {
  var derived = core.deriveRules(M.rows, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN });
  var p = build();
  assert.deepEqual(core.uncovered(p, derived, { nogIndex: IDX }), []);
  p.rules.splice(6, 1);
  p.rules[0].ports = p.rules[0].ports.filter(function (e) { return e.port !== 443; });
  var u = core.uncovered(p, derived, { nogIndex: IDX });
  assert.deepEqual(summary(u), ['campus-users > invoice-app-lb : TCP/443', 'invoice-app > invoice-db-lb : TCP/5432']);
  core.addRules(p, u, derived.nogs, { nogIndex: IDX });
  assert.deepEqual(core.uncovered(p, derived, { nogIndex: IDX }), []);
  assert.deepEqual(p.rules.slice(-2).map(function (r) { return r.id; }), ['r15', 'r16']);
  // An earlier deny wins over a later allow.
  p.rules.unshift(rule('r99', 'deny', ['invoice-app'], ['invoice-db-lb'], 'TCP 5432'));
  assert.deepEqual(summary(core.uncovered(p, derived, { nogIndex: IDX })), ['invoice-app > invoice-db-lb : TCP/5432']);
  // Ignored dependencies are not suggested again, and the list survives a draft round trip.
  var g = build();
  g.rules.splice(5, 1);
  var gu = core.uncovered(g, derived, { nogIndex: IDX });
  assert.deepEqual(summary(gu), ['invoice-db > invoice-app : TCP/51544']);
  core.ignoreRules(g, gu, derived.nogs, { nogIndex: IDX });
  core.ignoreRules(g, gu, derived.nogs, { nogIndex: IDX });
  assert.deepEqual(g.ignored, ['n:invoice-db>n:invoice-app|TCP/51544']);
  assert.deepEqual(core.uncovered(core.fromDraftDoc(JSON.stringify(g)), derived, { nogIndex: IDX }), []);
  assert.equal(core.toRestBody(g).spec.rules.length, EXPECTED.length - 1, 'ignoring changes nothing in the export');
  // A renamed proposed NOG still covers the same hosts.
  var q = build();
  core.renameNog(q, 'invoice-clients', 'campus-unmapped');
  assert.equal(q.rules[1].sources[0], 'campus-unmapped');
  assert.equal(q.rules[1].description, 'campus-unmapped to invoice-app-lb');
  assert.deepEqual(core.uncovered(q, derived, { nogIndex: IDX }), []);
});

// ---------- output ----------

test('REST body follows the documented layout and passes the schema', function () {
  var p = build();
  var body = core.toRestBody(p);
  assert.deepEqual(Object.keys(body), ['namespace', 'name', 'labels', 'spec']);
  assert.deepEqual(Object.keys(body.spec.rules[0]), ['description', 'action', 'source', 'destination']);
  assert.deepEqual(body.spec.rules[0].destination, {
    networkRefs: [{ name: 'invoice-app-lb' }],
    protoPorts: [{ protocol: 'TCP', port: 80 }, { protocol: 'TCP', port: 443 }]
  });
  assert.deepEqual(body.spec.rules[4].destination.protoPorts[2], { protocol: 'ICMP' });
  assert.deepEqual(body.spec.rules[10].source, { networkRefs: [{ name: 'invoice-app-lb' }, { name: 'invoice-app' }, { name: 'invoice-db' }] });
  var s = schema('policy', body);
  assert.ok(s.ok, s.text);
  p.rules[2].enabled = false;
  p.rules[3].allTraffic = true;
  var b2 = core.toRestBody(p);
  assert.equal(b2.spec.rules.length, EXPECTED.length - 1);
  assert.equal(b2.spec.rules[2].destination.protoPorts, undefined, 'All traffic leaves protoPorts out');
  assert.ok(schema('policy', b2).ok);
  p.labels = [];
  assert.equal(core.toRestBody(p).labels, undefined);
  var bad = JSON.parse(JSON.stringify(body));
  bad.spec.rules[0].destination.protoPorts[0].protocol = 'SCTP';
  assert.ok(!schema('policy', bad).ok, 'the schema check catches a bad protocol');
});

test('NOG bodies pass the schema and list host prefixes', function () {
  var p = build();
  var nogs = core.toNogBodies(p);
  assert.deepEqual(nogs.map(function (n) { return n.name + ' ' + n.spec.cidrs.join(','); }),
    ['invoice-clients 10.30.1.77/32,10.30.1.78/32', 'invoice-clients-2 10.40.9.15/32', 'invoice-internet 151.101.1.69/32']);
  assert.deepEqual(nogs[0].spec.virtualNetwork, { vrfs: ['prod'] });
  var s = schema('nogs', nogs);
  assert.ok(s.ok, s.text);
  p.rules = p.rules.filter(function (r) { return r.sources.indexOf('invoice-clients') < 0; });
  assert.equal(core.toNogBodies(p).length, 2, 'only groups an enabled rule uses');
});

test('YAML parses to exactly the JSON body', function () {
  var p = build();
  var body = core.toRestBody(p);
  var yaml = core.toYaml(body, core.headerComments(p, 'policy'));
  assert.match(yaml, /^# Hypershield security policy: request body for POST \/api\/hs\/v1\/policies\.\n/);
  assert.match(yaml, /\nnamespace: hypershield\nname: invoice-allow\nlabels:\n  app: invoice\n  generated-by: hypershield-adm\nspec:\n  rules:\n    - description: "campus-users to invoice-app-lb"\n      action: allow\n      source:\n        networkRefs:\n          - name: campus-users\n      destination:\n        networkRefs:\n          - name: invoice-app-lb\n        protoPorts:\n          - protocol: TCP\n            port: 80\n/);
  assert.deepEqual(yamlParse(yaml), [body]);
  var nogs = core.toNogBodies(p);
  assert.deepEqual(yamlParse(core.toYamlDocs(nogs, core.headerComments(p, 'nogs'))), nogs);
});

test('YAML quoting keeps every string a string', function () {
  var tricky = ['yes', 'No', 'on', 'OFF', 'y', 'N', 'true', 'null', '~', '', ' lead', 'trail ', '1e3', '0x1F', '0o17', '0b101',
    '.inf', '-.inf', '.nan', '1.0', '.5', '+1', '-1', '012', '1_000', '12:30', '1:20:30', '2026-12-04', '2026-12-04T10:00:00Z',
    '-dash', '#hash', 'a: b', 'a #b', 'quote"s', "apos'", 'back\\slash', 'tab\there', 'multi\nline', 'unicode é ✓',
    '@at', '`tick', '*star', '&anchor', '!bang', '%pct', '{brace', '[bracket', '|pipe', '>gt', '?q', ',comma', 'x,y',
    '10.30.1.77/32', '2001:db8::/32', 'invoice-app', 'example.com/team', '...', '---', '- x', '=eq'];
  var obj = { values: tricky, map: {} };
  tricky.forEach(function (t, i) { obj.map['k' + i] = t; });
  obj.map.yes = 'key that looks like a boolean';
  obj.map['a: b'] = 'key with a colon';
  obj.nested = [{ a: 1, b: [true, false, null] }, [], {}];
  assert.deepEqual(yamlParse(core.toYaml(obj)), [obj]);
});

test('CSV quotes fields and guards formula cells', function () {
  var p = build();
  p.rules[0].description = '=HYPERLINK("http://x")';
  p.rules[1].description = 'a, "b"\nc';
  var csv = core.toCsv(p, core.validate(p, { nogIndex: IDX }));
  var lines = csv.split('\r\n');
  assert.equal(lines[0], 'Order,Enabled,Action,Consumer,Provider,Protocols and ports,Description,Flows,Bytes,Host pairs,Seen in,Matched policies,Checks');
  assert.match(lines[1], /^1,yes,allow,campus-users,invoice-app-lb,TCP : 80 \(HTTP\); TCP : 443 \(HTTPS\),"'=HYPERLINK\(""http:\/\/x""\)",1451,/);
  assert.match(csv, /"a, ""b""\nc"/);
  assert.match(csv, /warning: TCP 51544 is in the ephemeral range/);
});

test('drafts round-trip', function () {
  var p = build();
  var back = core.fromDraftDoc(JSON.stringify(core.toDraftDoc(p)));
  assert.deepEqual(back, p);
  assert.throws(function () { core.fromDraftDoc('{"version":2}'); }, /unknown format/);
  var minimal = core.fromDraftDoc({ version: 1, rules: [{ id: 'r1', ports: [{ protocol: 'UDP', port: 53 }, { protocol: 'TCP', port: 1 }] }] });
  assert.deepEqual(minimal.rules[0], { id: 'r1', enabled: true, action: 'allow', sources: [], destinations: [],
    ports: [{ protocol: 'TCP', port: 1 }, { protocol: 'UDP', port: 53 }], allTraffic: false, description: '',
    autoDescription: false, origin: 'observed', evidence: null });
  // A damaged record is repaired, not fatal.
  var bad = core.fromDraftDoc({ version: 1, name: 7, labels: 'x', nogs: [null, { name: 'g', hosts: [{ ip: 'nope' }, { ip: '10.0.0.1' }, 'x'] }],
    rules: [null, { id: 'r1', sources: 'a', destinations: ['b', 3], ports: [{ protocol: 'TCP', port: '80' }, { protocol: 'SCTP', port: 1 }, { protocol: 'UDP', port: 53.5 }],
      evidence: { flows: 'x', seen: 'IPFIX', policies: [{ name: 'p', verdict: 'drop' }, 5] } }, { id: 'r1', ports: [{ protocol: 'ICMP' }] }] });
  assert.equal(bad.name, '7');
  assert.deepEqual(bad.labels, []);
  assert.deepEqual(bad.nogs.map(function (g) { return [g.name, g.hosts.length]; }), [['g', 1]]);
  assert.deepEqual(bad.rules.map(function (r) { return [r.id, r.sources, r.destinations, r.ports.length]; }), [['r1', [], ['b'], 0], ['r2', [], [], 1]]);
  assert.deepEqual(bad.rules[0].evidence, { flows: 0, bytes: 0, pairs: 0, seen: [], policies: [{ name: 'p', verdict: 'permit' }], denied: false, unsupported: [] });
  assert.doesNotThrow(function () { core.validate(bad, { nogIndex: IDX }); core.toYaml(core.toRestBody(bad)); });
});

// ---------- findings from the independent review ----------

test('review 1: a proposed NOG cannot be renamed to a name in use', function () {
  var p = build();
  assert.match(core.renameError(p, IDX, 'invoice-clients', 'campus-users'), /existing NOG/);
  assert.match(core.renameError(p, IDX, 'invoice-clients-2', 'invoice-clients'), /another proposed NOG/);
  assert.match(core.renameError(p, IDX, 'invoice-clients', 'Bad Name'), /not a valid Kubernetes name/);
  assert.match(core.renameError(p, IDX, 'invoice-clients', ''), /needs a name/);
  p.rules[0].sources.push('typed-by-hand');
  assert.match(core.renameError(p, IDX, 'invoice-clients', 'typed-by-hand'), /already used in rule 1/);
  assert.equal(core.renameError(p, IDX, 'invoice-clients', 'campus-unmapped'), '');
  // Two proposed NOGs with the same name are an error even if they got there another way.
  var q = build();
  q.nogs[1].name = 'invoice-clients';
  q.rules[7].sources = ['invoice-clients'];
  var v = core.validate(q, { nogIndex: IDX });
  assert.ok(v.issues.some(function (i) { return i.code === 'nogname' && /Two proposed NOGs are named "invoice-clients"/.test(i.text); }));
});

function reviewRow(o) {
  var base = { vrf_name: 'prod', client_name: null, server_name: null, server_kind: 'nog', proto: 'TCP', flows: '5', bytes: '100',
    deny: '0', seen: 'ipfix', decision: 'permit', policy: 'p1' };
  Object.keys(o).forEach(function (k) { base[k] = o[k]; });
  return core.normalizeRow(base, {});
}

test('review 2: a reopened draft compares proposed NOGs by hosts, not by name', function () {
  var draft = build();
  assert.deepEqual(draft.nogs[1].hosts.map(function (h) { return h.ip; }), ['10.40.9.15'], 'invoice-clients-2 is backup01 in the draft');
  [['invoice-db', '10.20.4.31'], ['invoice-db-lb', '10.20.3.10']].forEach(function (c) {
    var week = M.rows.filter(function (r) { return r.client !== '10.40.9.15'; }).concat([reviewRow({
      client: '10.77.0.1', client_app: '10.77.0.1', client_kind: 'ip', server: c[1], server_app: c[0], server_port: '5432' })]);
    var derived = core.deriveRules(week, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN });
    var u = core.uncovered(draft, derived, { nogIndex: IDX });
    assert.deepEqual(summary(u), ['invoice-clients-2 > ' + c[0] + ' : TCP/5432'], 'reported for ' + c[0]);
    var p = JSON.parse(JSON.stringify(draft));
    core.addRules(p, u, derived.nogs, { nogIndex: IDX });
    var added = p.rules[p.rules.length - 1];
    assert.deepEqual(added.sources, ['invoice-clients-3'], 'the new host gets a new name');
    var byName = {};
    p.nogs.forEach(function (g) { byName[g.name] = g.hosts.map(function (h) { return h.ip; }); });
    assert.deepEqual(byName['invoice-clients-2'], ['10.40.9.15'], 'backup01 keeps its group');
    assert.deepEqual(byName['invoice-clients-3'], ['10.77.0.1']);
    assert.deepEqual(core.uncovered(p, derived, { nogIndex: IDX }), []);
  });
  // A new host that joins an existing group's dependency is reported too.
  var more = M.rows.concat([reviewRow({ client: '10.30.1.79', client_app: '10.30.1.79', client_kind: 'ip', server: '10.20.1.10',
    server_app: 'invoice-app-lb', server_port: '443' })]);
  var d2 = core.deriveRules(more, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN });
  assert.deepEqual(summary(core.uncovered(draft, d2, { nogIndex: IDX })), ['invoice-clients > invoice-app-lb : TCP/443']);
  // The same hosts under a name the user chose are still covered, and Add them reuses that name.
  var r = build();
  core.renameNog(r, 'invoice-clients', 'campus-unmapped');
  r.rules.splice(1, 1);
  var u3 = core.uncovered(r, core.deriveRules(M.rows, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN }), { nogIndex: IDX });
  assert.deepEqual(summary(u3), ['invoice-clients > invoice-app-lb : TCP/443']);
  core.addRules(r, u3, core.deriveRules(M.rows, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN }).nogs, { nogIndex: IDX });
  assert.deepEqual(r.rules[r.rules.length - 1].sources, ['campus-unmapped']);
  assert.equal(r.nogs.length, 3, 'no duplicate group for the same hosts');
  // Ignore keys use the hosts, so a later build that reuses a name for other hosts is not hidden.
  var ig = build();
  ig.rules.splice(7, 1);
  var dA = core.deriveRules(M.rows, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN });
  core.ignoreRules(ig, core.uncovered(ig, dA, { nogIndex: IDX }), dA.nogs, { nogIndex: IDX });
  assert.deepEqual(ig.ignored, ['h:prod|10.40.9.15/32>n:invoice-db|TCP/5432']);
  var weekB = M.rows.filter(function (x) { return x.client !== '10.40.9.15'; }).concat([reviewRow({
    client: '10.77.0.1', client_app: '10.77.0.1', client_kind: 'ip', server: '10.20.4.31', server_app: 'invoice-db', server_port: '5432' })]);
  var dB = core.deriveRules(weekB, { app: 'invoice', appMap: M.appMap, knownNames: KNOWN });
  assert.deepEqual(summary(core.uncovered(ig, dB, { nogIndex: IDX })), ['invoice-clients-2 > invoice-db : TCP/5432']);
});

test('review 4: names like constructor and __proto__ do not break anything', function () {
  var names = ['constructor', '__proto__', 'toString', 'hasOwnProperty'];
  var idx = core.buildNogIndex(names.map(function (n, i) { return { nog: n, members: 'prod|10.9.' + i + '.0/24', namespaces: 'hypershield' }; }));
  assert.deepEqual(Object.keys(idx).sort(), names.slice().sort());
  var p = core.newPolicy({ app: 'x' });
  p.rules = [rule('r1', 'allow', ['constructor'], ['__proto__'], 'TCP 80'), rule('r2', 'allow', ['toString'], ['hasOwnProperty'], 'TCP 80')];
  var v = core.validate(p, { nogIndex: idx });
  assert.equal(v.counts.error, 0, JSON.stringify(v.issues));
  var rows = [{ vrf_name: 'prod', client: '10.9.0.5', client_app: 'constructor', client_kind: 'nog', server: '10.9.1.5', server_app: '__proto__',
    server_kind: 'nog', server_port: '80', proto: 'TCP' }].map(function (o) { return core.normalizeRow(o, {}); });
  assert.doesNotThrow(function () { core.deriveRules(rows, { app: 'constructor', appMap: {}, knownNames: idx }); });
  assert.equal(core.validate(p, { nogIndex: core.buildNogIndex([]) }).counts.error, 4, 'unknown names are reported, not crashed on');
});

test('review 5: YAML stays identical to the JSON for control characters, numbers with _ and odd line breaks', function () {
  var weird = ['\u007f', 'a\u0085b', 'c\u009fd', 'e f', 'g h', '﻿i', 'j￾', '0.5_1', '1.5_0', '1_000.5', '+.5', '-1_0',
    '12:30:45', '2026-12-04', 'TRUE', 'Off', 'y', 'nil', '.inf', '1e5', '0x1F'];
  var obj = { labels: {}, list: weird };
  weird.forEach(function (w, i) { obj.labels['k' + i] = w; });
  assert.deepEqual(yamlParse(core.toYaml(obj, ['app name with   line  breaks\u0085 and \u0007 bell'])), [obj]);
  var p = build();
  p.app = 'inv oice';
  p.labels = [['app', '0.5_1'], ['generated-by', 'hypershield-adm']];
  var body = core.toRestBody(p);
  assert.deepEqual(yamlParse(core.toYaml(body, core.headerComments(p, 'policy')))[0], body);
});

test('review 10: hosts with the same NetBox name form one proposed NOG, like the map', function () {
  var ips = ['10.60.0.1', '10.60.0.2', '10.60.0.3'], rows = [];
  ips.forEach(function (a) {
    ips.forEach(function (b) {
      if (a !== b) rows.push({ vrf_name: 'prod', client: a, client_app: 'shop-db', client_name: 'shop-db', client_kind: 'netbox',
        server: b, server_app: 'shop-db', server_name: 'shop-db', server_kind: 'netbox', server_port: '5432', proto: 'TCP' });
    });
    rows.push({ vrf_name: 'prod', client: '10.60.1.9', client_app: 'shop-app', client_kind: 'nog', server: a, server_app: 'shop-db',
      server_name: 'shop-db', server_kind: 'netbox', server_port: '5432', proto: 'TCP' });
  });
  var d = core.deriveRules(rows.map(function (o) { return core.normalizeRow(o, {}); }), { app: 'shop', appMap: {} });
  assert.deepEqual(d.nogs.map(function (g) { return g.name + ':' + g.hosts.map(function (h) { return h.ip; }).join(','); }), ['shop-db:10.60.0.1,10.60.0.2,10.60.0.3']);
  assert.deepEqual(summary(d.rules), ['shop-app > shop-db : TCP/5432', 'shop-db > shop-db : TCP/5432']);
});

test('review nits: port-less dependencies, unknown roles sort with shared services', function () {
  var rows = [
    { vrf_name: 'prod', client: '10.20.2.21', client_app: 'invoice-app', client_kind: 'nog', server: '10.0.5.5', server_app: 'corp-ldap', server_kind: 'nog', server_port: '389', proto: 'TCP' },
    { vrf_name: 'prod', client: '10.10.4.21', client_app: 'campus-users', client_kind: 'nog', server: '10.20.1.10', server_app: 'invoice-app-lb', server_kind: 'nog', server_port: '443', proto: 'TCP' },
    { vrf_name: 'prod', client: '10.20.2.21', client_app: 'invoice-app', client_kind: 'nog', server: '10.20.4.31', server_app: 'invoice-db', server_kind: 'nog', server_port: '', proto: 'TCP' }
  ].map(function (o) { return core.normalizeRow(o, {}); });
  var p = core.buildPolicy(rows, { app: 'invoice', appMap: {} });
  assert.deepEqual(summary(p.rules), ['campus-users > invoice-app-lb : TCP/443', 'invoice-app > corp-ldap : TCP/389']);
  var v = core.validate(p, { nogIndex: core.buildNogIndex([]) });
  var codes2 = v.issues.map(function (i) { return i.code; });
  assert.ok(codes2.indexOf('noportdep') >= 0 && codes2.indexOf('dropped') < 0, codes2.join(','));
  assert.match(v.issues.filter(function (i) { return i.code === 'noportdep'; })[0].text, /invoice-app to invoice-db/);
});

test('review 6: with the NOG lookup unavailable, reference checks are off and say so', function () {
  var p = build();
  var v = core.validate(p, { nogIndex: null });
  assert.equal(v.counts.error, 0, JSON.stringify(v.issues.filter(function (i) { return i.level === 'error'; })));
  assert.ok(v.issues.some(function (i) { return i.code === 'nolookup'; }));
});

test('proposed NOGs created in Hypershield since the draft are recognised', function () {
  var p = build();
  var idx = core.buildNogIndex(fx.nogResults.concat([
    { nog: 'invoice-clients', members: ['prod|10.30.1.77/32', 'prod|10.30.1.78/32'], namespaces: 'hypershield' },
    { nog: 'invoice-internet', members: 'prod|151.101.9.9/32', namespaces: 'hypershield' }
  ]));
  assert.equal(core.nogStatus(p.nogs[0], idx), 'created');
  assert.equal(core.nogStatus(p.nogs[2], idx), 'clash');
  assert.equal(core.nogStatus(p.nogs[1], idx), 'new');
  var v = core.validate(p, { nogIndex: idx });
  assert.ok(v.issues.some(function (i) { return i.code === 'created' && /invoice-clients is now in the NOG lookup/.test(i.text); }));
  assert.ok(v.issues.some(function (i) { return i.level === 'error' && /A different NOG named "invoice-internet"/.test(i.text); }));
  assert.deepEqual(core.toNogBodies(p, idx).map(function (b) { return b.name; }), ['invoice-clients-2', 'invoice-internet']);
  assert.deepEqual(v.usedNogs.map(function (g) { return g.name; }), ['invoice-clients-2', 'invoice-internet']);
});

test('review 1: two proposed NOGs with one name (a damaged draft) can be told apart again', function () {
  var p = core.fromDraftDoc(core.toDraftDoc(build()));
  p.nogs[1].name = 'invoice-clients';           // backup01's group now shares the name
  p.nogs[1].id = p.nogs[0].id;                  // and even the id
  var q = core.fromDraftDoc(core.toDraftDoc(p));
  assert.notEqual(q.nogs[0].id, q.nogs[1].id, 'ids made unique on load');
  var v = core.validate(q, { nogIndex: IDX });
  assert.ok(v.issues.some(function (i) { return /Two proposed NOGs are named "invoice-clients"\. Rules that use the name refer to the first one listed\./.test(i.text); }));
  var before = JSON.stringify(q.rules);
  core.renameNog(q, 'invoice-clients', 'backup-hosts', q.nogs[1].id);    // the second one: rules stay
  assert.deepEqual(q.nogs.map(function (g) { return g.name; }), ['invoice-clients', 'backup-hosts', 'invoice-internet']);
  assert.equal(JSON.stringify(q.rules), before, 'rules unchanged');
  assert.equal(core.validate(q, { nogIndex: IDX }).issues.filter(function (i) { return i.code === 'nogname'; }).length, 0);
  // Renaming the first one moves the references with it.
  var r = core.fromDraftDoc(core.toDraftDoc(build()));
  core.renameNog(r, 'invoice-clients', 'campus-unmapped', r.nogs[0].id);
  assert.ok(r.rules.some(function (x) { return x.sources.indexOf('campus-unmapped') >= 0; }));
  assert.ok(!r.rules.some(function (x) { return x.sources.indexOf('invoice-clients') >= 0; }));
});

test('lookups passed as plain objects ignore Object.prototype members', function () {
  var p = core.newPolicy({ app: 'x' });
  p.rules = [rule('r1', 'allow', ['constructor'], ['toString'], 'TCP 80')];
  var v = core.validate(p, { nogIndex: {} });
  assert.equal(v.issues.filter(function (i) { return i.code === 'ref'; }).length, 2);
  assert.equal(core.roleOf('constructor', {}), '');
  assert.equal(core.appOf('hasOwnProperty', 'nog', {}), 'hasOwnProperty');
  assert.equal(core.renameError(core.newPolicy({ app: 'x' }), {}, 'a', 'constructor'), '');
});

// ---------- prefix scope (Source and Destination prefixes on the map) ----------

test('parseScope reads prefixes, single addresses and exclusions', function () {
  var p = core.parseScope(' 10.20.0.0/16, !10.20.9.0/24 ;2001:DB8:60::/48  10.30.1.7 ');
  assert.deepEqual(p.errors, []);
  assert.deepEqual(p.notes, []);
  assert.equal(p.spl, '10.20.0.0/16 2001:db8:60::/48 10.30.1.7/32 !10.20.9.0/24');
  assert.equal(p.text, '10.20.0.0/16, 2001:db8:60::/48, 10.30.1.7/32 except 10.20.9.0/24');
  assert.equal(core.parseScope('! 10.9.0.0/16').spl, '!10.9.0.0/16');
  assert.equal(core.parseScope('! 10.9.0.0/16').text, 'any except 10.9.0.0/16');
  ['', '   ', '*', 'any', 'ANY', ' , ; '].forEach(function (t) {
    var e = core.parseScope(t);
    assert.deepEqual([e.spl, e.text, e.errors.length, e.notes.length], ['*', 'any', 0, 0], JSON.stringify(t));
  });
});

test('parseScope says how it read an entry and which entries add nothing', function () {
  var p = core.parseScope('10.20.2.21/16 10.20.4.0/24 10.20.0.0/16 10.20.0.0/16');
  assert.equal(p.spl, '10.20.0.0/16');
  assert.deepEqual(p.notes, ['"10.20.2.21/16" is read as 10.20.0.0/16.', '10.20.4.0/24 is inside 10.20.0.0/16, so it adds nothing.']);
  assert.deepEqual(core.parseScope('10.1.0.0/16 !10.30.0.0/16').notes, ['!10.30.0.0/16 is outside the other entries, so it changes nothing.']);
  assert.deepEqual(core.parseScope('!10.1.0.0/16 !10.1.2.0/24').notes, ['!10.1.2.0/24 is inside !10.1.0.0/16, so it adds nothing.']);
});

test('parseScope rejects what is not a prefix', function () {
  function err(t) { return core.parseScope(t).errors; }
  assert.deepEqual(err('10.1.0.0/33'), ['"10.1.0.0/33" has a prefix length that does not fit: use /0 to /32.']);
  assert.deepEqual(err('2001:db8::/129'), ['"2001:db8::/129" has a prefix length that does not fit: use /0 to /128.']);
  assert.deepEqual(err('10.1.0.0/x'), ['"10.1.0.0/x" has a prefix length that does not fit: use /0 to /32.']);
  assert.deepEqual(err('web01'), ['"web01" is not an IPv4 or IPv6 address or prefix.']);
  assert.deepEqual(err('fe80::1%eth0'), ['"fe80::1%eth0" is not an IPv4 or IPv6 address or prefix.']);
  assert.deepEqual(err('10.1.1'), ['"10.1.1" is not an IPv4 or IPv6 address or prefix.']);
  assert.deepEqual(err('!'), ['"!" needs a prefix right after it, such as !10.20.9.0/24.']);
  assert.deepEqual(err('10.1.0.0/16 !10.0.0.0/8'), ['The ! entries leave out every address of the other entries, so nothing would match.']);
  assert.deepEqual(err('"10.1.0.0/16") | delete'), ['""10.1.0.0/16")" is not an IPv4 or IPv6 address or prefix.',
    '"|" is not an IPv4 or IPv6 address or prefix.', '"delete" is not an IPv4 or IPv6 address or prefix.']);
  var many = []; for (var i = 0; i < 101; i++) many.push('10.0.' + i + '.0/24');
  assert.deepEqual(err(many.join(' ')), ['101 entries. Use at most 100 in one field.']);
  assert.equal(core.parseScope(many.slice(0, 100).join(' ')).errors.length, 0);
  // A long entry is shortened in the message.
  assert.match(err('x'.repeat(60))[0], /^"x{37}\.\.\." is not/);
});

test('scopeOf names the field with the problem; the direction counts only with prefixes', function () {
  var s = core.scopeOf('10.20.0.0/16', '', 'both');
  assert.deepEqual([s.active, s.dir, s.error, s.key, s.text], [true, 'both', '', '10.20.0.0/16|*|both',
    'source 10.20.0.0/16, destination any, both directions']);
  var off = core.scopeOf('', ' ', 'both');
  assert.deepEqual([off.active, off.dir, off.key, off.text], [false, 'one', '*|*|one', '']);
  assert.equal(core.scopeOf('', '10.1.0.0/33', 'one').error, 'Destination prefixes: "10.1.0.0/33" has a prefix length that does not fit: use /0 to /32.');
  assert.equal(core.scopeOf('bad', 'worse', 'one').error, 'Source prefixes: "bad" is not an IPv4 or IPv6 address or prefix.');
  assert.deepEqual(core.scopeOf('10.20.2.21/16', '', 'x').notes, ['Source prefixes: "10.20.2.21/16" is read as 10.20.0.0/16.']);
  assert.equal(core.scopeOf('10.20.0.0/16', '', 'sideways').dir, 'one');
  assert.equal(core.scopeText({ from: '*', to: '10.30.0.0/16 !10.30.9.0/24', dir: 'one' }),
    'source any, destination 10.30.0.0/16 except 10.30.9.0/24');
  assert.equal(core.scopeText({ from: '*', to: '*', dir: 'both' }), '');
});

test('scopeMatch keeps the same rows as the hs_adm_scope macro on Splunk 10.6.2.5', function () {
  var px = JSON.parse(fs.readFileSync(path.join(W, 'test/fixtures/scope_parity.json'), 'utf8'));
  var kept = {}, rows = 0, agree = 0;
  px.keptIds.forEach(function (id) { kept[id] = true; });
  px.scopes.forEach(function (sc, si) {
    var s = core.scopeOf(sc[0], sc[1], sc[2]);
    assert.equal(s.error, '', 'scope ' + si);
    px.ips.forEach(function (a, i) {
      px.ips.forEach(function (b, j) {
        if ((i + j + si) % 3 !== 0) return;
        var id = rows++;
        assert.equal(core.scopeMatch(s, a, b), !!kept[id], 'row ' + id + ': ' + a + ' > ' + b + ' in ' + JSON.stringify(sc));
        agree++;
      });
    });
  });
  assert.equal(rows, px.rows);
  assert.equal(agree, 733);
  assert.equal(px.keptIds.length, 313);
});

test('pairsCall writes the macro call and refuses anything that could change the search', function () {
  var s = core.scopeOf('10.20.0.0/16 !10.20.9.0/24', '2001:db8::/32', 'both');
  assert.equal(core.pairsCall('prod', s), '`hs_adm_pairs("prod", "10.20.0.0/16 !10.20.9.0/24", "2001:db8::/32", "both")`');
  assert.equal(core.pairsCall('*', core.scopeOf('', '', 'both')), '`hs_adm_pairs("*", "*", "*", "one")`');
  assert.equal(core.pairsCall('vrf-100_a.b:c/d@e+f', null), '`hs_adm_pairs("vrf-100_a.b:c/d@e+f", "*", "*", "one")`');
  ['x")` | eval hs_probe=1 | `hs_adm_pairs("x', 'a b', 'a"b', 'a`b', 'a$b$', 'a|b', 'a\\b', '', 'prod*', 'x'.repeat(65), 'a\nb']
    .forEach(function (v) {
      assert.equal(core.pairsCall(v, null), null, JSON.stringify(v));
      assert.match(core.vrfError(v), /has characters the map does not search for/);
    });
  assert.equal(core.vrfError('prod'), '');
  assert.equal(core.pairsCall('prod', core.scopeOf('10.1.0.0/33', '', 'one')), null);
});

test('the map, the core and the macros check VRF names and prefix lists the same way', function () {
  var mapSrc = fs.readFileSync(path.join(W, 'hypershield_adm/appserver/static/hs_adm_map.js'), 'utf8');
  var m = /var VRF_RE = (\/.+\/);/.exec(mapSrc);
  assert.ok(m, 'VRF_RE in hs_adm_map.js');
  assert.equal(m[1], String(core.VRF_RE));
  var conf = fs.readFileSync(path.join(W, 'hypershield_adm/default/macros.conf'), 'utf8');
  var vconf = /\[hs_adm_pairs\(4\)\][\s\S]*?validation = match\(v, "([^"]+)"\)/.exec(conf);
  var sconf = /\[hs_adm_scope\(3\)\][\s\S]*?validation = match\(src_prefixes, "([^"]+)"\) AND match\(dst_prefixes, "([^"]+)"\)/.exec(conf);
  assert.ok(vconf && sconf, 'validation settings in macros.conf');
  assert.equal(sconf[1], sconf[2]);
  var vre = new RegExp(vconf[1]), sre = new RegExp(sconf[1]);
  ['prod', '*', 'vrf-1', 'a.b:c/d@e+f_g', 'x'.repeat(64), 'x'.repeat(65), 'a b', 'a"b', 'a`b', '', 'prod*', 'a|b']
    .forEach(function (v) { assert.equal(vre.test(v), core.VRF_RE.test(v), JSON.stringify(v)); });
  ['10.20.0.0/16 !10.20.9.0/24', '*', '2001:db8::/32 ::/0', '10.1.0.0/16") | delete', 'a`b', '$x$']
    .forEach(function (t) { assert.equal(sre.test(t), /^[0-9A-Fa-f.:\/! *]{1,8000}$/.test(t), JSON.stringify(t)); });
  // Every list the core writes passes the macro's check.
  ['10.20.0.0/16, !10.20.9.0/24', '2001:DB8:60::/48 ::ffff:10.1.2.3', '', '0.0.0.0/0 !127.0.0.0/8'].forEach(function (t) {
    assert.ok(sre.test(core.parseScope(t).spl), t);
  });
});

test('a policy built from a scoped map keeps its prefixes, warns, and names them in the YAML header', function () {
  var s = core.scopeOf('10.20.0.0/16', '', 'both');
  var p = build({ scope: s });
  assert.deepEqual(p.source.scope, { from: '10.20.0.0/16', to: '*', dir: 'both', text: 'source 10.20.0.0/16, destination any, both directions' });
  var c = core.validate(p, { nogIndex: IDX });
  var w = c.issues.filter(function (i) { return i.code === 'scope'; });
  assert.equal(w.length, 1);
  assert.equal(w[0].level, 'warning');
  assert.match(w[0].text, /^The map was limited to prefixes \(source 10\.20\.0\.0\/16, destination any, both directions\)/);
  var head = core.headerComments(p, 'policy', IDX);
  assert.ok(head.indexOf('Only flows inside the map prefixes: source 10.20.0.0/16, destination any, both directions.') > 0);
  var yaml = core.toYaml(core.toRestBody(p), head);
  assert.match(yaml, /^# Only flows inside the map prefixes: source 10\.20\.0\.0\/16, destination any, both directions\.$/m);
  yamlParse(yaml);
  // The draft keeps the scope, and a damaged one is dropped.
  var back = core.fromDraftDoc(JSON.stringify(core.toDraftDoc(p)));
  assert.deepEqual(back.source.scope, p.source.scope);
  var doc = core.toDraftDoc(p);
  doc.source.scope = { from: '10.1.0.0/16") | delete', to: '*', dir: 'both', text: 'x' };
  assert.equal(core.fromDraftDoc(doc).source.scope, null);
  doc.source.scope = { from: '*', to: '*', dir: 'one' };
  assert.equal(core.fromDraftDoc(doc).source.scope, null);
  // Without a scope nothing changes.
  var q = build();
  assert.equal(q.source.scope, null);
  assert.equal(core.validate(q, { nogIndex: IDX }).issues.filter(function (i) { return i.code === 'scope'; }).length, 0);
  assert.ok(!/map prefixes/.test(core.headerComments(q, 'policy', IDX).join(' ')));
  assert.match(core.validate(q, { nogIndex: IDX, truncated: true }).issues.filter(function (i) { return i.code === 'truncated'; })[0].text,
    /stopped at its 5,000-row limit, so some dependencies may be missing\. Raise the Row limit on the map, pick a VRF, narrow the prefixes or shorten the time range\.$/);
});

test('the map search gets exactly one "search" in front of the macro', function () {
  // Splunk puts "search" in front of a search that does not start with a pipe. A second "search" in the macro would
  // be read as a word to find, which the policy log events do not hold (seen on Splunk 10.6.2.5: the map lost every
  // policy-log-only dependency). So the macro starts with its first search terms, and the map adds no pipe.
  var conf = fs.readFileSync(path.join(W, 'hypershield_adm/default/macros.conf'), 'utf8');
  var def = /\[hs_adm_pairs\(4\)\][\s\S]*?\ndefinition = (.*)/.exec(conf)[1];
  assert.ok(/^\(`hs_adm_summary_index` vrf_name="\$v\$"\) OR \(`hs_adm_policy_logs` src_vrf="\$v\$"\)/.test(def), def);
  assert.equal(/\[hs_adm_pairs\(1\)\][\s\S]*?\ndefinition = (.*)/.exec(conf)[1], '`hs_adm_pairs("$v$", "*", "*", "one")`');
  var call = core.pairsCall('prod', core.scopeOf('10.20.0.0/16', '', 'one'));
  assert.equal(call.charAt(0), '`');
  var mapSrc = fs.readFileSync(path.join(W, 'hypershield_adm/appserver/static/hs_adm_map.js'), 'utf8');
  assert.ok(/q\.spl = call \+ TABLE \+ q\.rowLimit;/.test(mapSrc) && /q\.spl = '`hs_adm_pairs\("' \+ vrf/.test(mapSrc), 'the map search starts with the macro');
});

test('the Row limit choices are the same in the view, the map and the core, and reach the policy checks', function () {
  var view = fs.readFileSync(path.join(W, 'hypershield_adm/default/data/ui/views/hs_adm_map.xml'), 'utf8');
  var input = /<input type="dropdown" token="row_limit"[^>]*>([\s\S]*?)<\/input>/.exec(view);
  assert.ok(input, 'row_limit input in the view');
  var choices = [], m, re = /<choice value="(\d+)">([\d,]+)<\/choice>/g;
  while ((m = re.exec(input[1]))) {
    choices.push(+m[1]);
    assert.equal(m[2], (+m[1]).toLocaleString('en-US'), 'label of ' + m[1]);
  }
  assert.deepEqual(choices, core.ROW_LIMITS);
  assert.equal(+/<default>(\d+)<\/default>/.exec(input[1])[1], core.ROW_LIMIT);
  assert.ok(/<showClearButton>false<\/showClearButton>/.test(input[1]), 'the list cannot be cleared');
  var mapSrc = fs.readFileSync(path.join(W, 'hypershield_adm/appserver/static/hs_adm_map.js'), 'utf8');
  assert.equal(/var ROW_LIMITS = (\[[\d, ]+\]);/.exec(mapSrc)[1], JSON.stringify(core.ROW_LIMITS).replace(/,/g, ', '));
  assert.equal(+/var ROW_LIMIT = (\d+);/.exec(mapSrc)[1], core.ROW_LIMIT);
  // Splunk's REST API returns at most 50,000 rows ([restapi] maxresultrows), so no choice goes higher.
  assert.equal(Math.max.apply(null, core.ROW_LIMITS), 50000);
  [[10000, 10000], ['25000', 25000], [50000, 50000], [123, 5000], [undefined, 5000], ['5000 | x', 5000], [60000, 5000]]
    .forEach(function (c) { assert.equal(core.rowLimitOf(c[0]), c[1], JSON.stringify(c[0])); });
  function truncText(p) { return core.validate(p, { nogIndex: IDX, truncated: true }).issues.filter(function (i) { return i.code === 'truncated'; })[0].text; }
  var p = build({ rowLimit: 25000, truncated: true });
  assert.equal(p.source.rowLimit, 25000);
  assert.equal(truncText(p), 'The map search stopped at its 25,000-row limit, so some dependencies may be missing. ' +
    'Raise the Row limit on the map, pick a VRF, narrow the prefixes or shorten the time range.');
  assert.equal(truncText(build({ rowLimit: 50000, truncated: true })), 'The map search stopped at its 50,000-row limit, so some dependencies may be ' +
    'missing. Pick a VRF, narrow the prefixes or shorten the time range.');
  // A draft keeps its row limit; a draft saved before it existed, or a damaged value, reads as 5,000.
  assert.equal(core.fromDraftDoc(JSON.stringify(core.toDraftDoc(p))).source.rowLimit, 25000);
  var doc = core.toDraftDoc(p);
  delete doc.source.rowLimit;
  assert.equal(core.fromDraftDoc(doc).source.rowLimit, 5000);
  doc.source.rowLimit = '25000") | delete';
  assert.equal(core.fromDraftDoc(doc).source.rowLimit, 5000);
});

test('the map waits for Submit: the view has the button and the search reads submitted tokens', function () {
  // A search manager reads the default tokens unless told otherwise, and those change before Submit is pressed.
  var view = fs.readFileSync(path.join(W, 'hypershield_adm/default/data/ui/views/hs_adm_map.xml'), 'utf8');
  assert.ok(/<fieldset submitButton="true" autoRun="true">/.test(view), 'Submit button, and one search when the page opens');
  assert.ok(!/searchWhenChanged="true"/.test(view), 'no input searches on its own');
  var mapSrc = fs.readFileSync(path.join(W, 'hypershield_adm/appserver/static/hs_adm_map.js'), 'utf8');
  assert.ok(/\}, \{ tokens: true, tokenNamespace: 'submitted' \}\);/.test(mapSrc), 'the map search reads the submitted tokens');
  assert.ok(/function tokenModel\(\) \{ return mvc\.Components\.getInstance\('submitted'\)/.test(mapSrc), 'the inputs are read after Submit');
});

// ---------- 1.2.0: a policy for the map's VRF and prefixes, and hosts outside NOGs grouped by subnet ----------

function scopedRows(s) {
  return M.rows.filter(function (r) { return core.scopeMatch(s, r.client, r.server); });
}
function buildScope(fromText, toText, dir, extra) {
  var s = core.scopeOf(fromText, toText, dir);
  var o = { kind: 'scope', scope: s, vrf: 'prod', appMap: M.appMap, knownNames: KNOWN, now: '2026-12-04T14:05:00.000Z',
    from: '2026-11-27T14:00:00.000+00:00', to: '2026-12-04T14:00:00.000+00:00' };
  Object.keys(extra || {}).forEach(function (k) { o[k] = extra[k]; });
  return core.buildPolicy(scopedRows(s), o);
}

test('scopeBase names a VRF policy after the VRF and the first prefix', function () {
  function b(vrf, from, to, dir) { return core.scopeBase(vrf, core.scopeOf(from || '', to || '', dir || 'one')); }
  assert.equal(b('prod'), 'prod');
  assert.equal(b('*'), 'all-vrfs');
  assert.equal(b('prod', '10.20.0.0/16'), 'prod-10-20-0-0-16');
  assert.equal(b('prod', '', '10.30.1.0/24'), 'prod-10-30-1-0-24');
  assert.equal(b('prod', '10.20.0.0/16 10.21.0.0/16', '10.30.1.0/24'), 'prod-10-20-0-0-16-and-2-more');
  assert.equal(b('prod', '!10.20.9.0/24'), 'prod-not-10-20-9-0-24');
  assert.equal(b('Prod_East', '2001:DB8::/48'), 'prod-east-2001-db8-48');
  assert.ok(b('v'.repeat(64), '10.20.0.0/16').length <= 50);
  // A saved scope (the macro lists) gives the same name as the inputs.
  assert.equal(core.scopeBase('prod', { from: '10.20.0.0/16', to: '*', dir: 'both' }), 'prod-10-20-0-0-16');
});

test('draft keys of VRF policies differ per VRF and prefix set, and stay the same for the same inputs', function () {
  // FNV-1a test vectors for the first hash (http://www.isthe.com/chongo/tech/comp/fnv/).
  assert.equal(core.hash64('a').slice(0, 8), 'e40c292c');
  assert.equal(core.hash64('foobar').slice(0, 8), 'bf9cf968');
  var k1 = core.scopeDraftKey('prod', core.scopeOf('10.20.0.0/16', '', 'both'));
  assert.match(k1, /^s\.prod\.[0-9a-f]{16}$/);
  assert.equal(core.scopeDraftKey('prod', core.scopeOf('10.20.0.0/16', 'any', 'both')), k1);
  assert.equal(core.scopeDraftKey('prod', { from: '10.20.0.0/16', to: '*', dir: 'both' }), k1);
  assert.notEqual(core.scopeDraftKey('prod', core.scopeOf('10.20.0.0/16', '', 'one')), k1);
  assert.notEqual(core.scopeDraftKey('blue', core.scopeOf('10.20.0.0/16', '', 'both')), k1);
  assert.equal(core.scopeKeyOf(core.scopeOf('', '', 'both')), '*|*|one');
  assert.notEqual(core.scopeDraftKey('prod', null), core.draftKey('prod', 'prod'));
});

test('a policy for a VRF and prefixes covers every dependency inside them, whatever the application', function () {
  var p = buildScope('10.20.0.0/16', '', 'both');
  assert.equal(p.kind, 'scope');
  assert.equal(p.app, '');
  assert.equal(p.base, 'prod-10-20-0-0-16');
  assert.equal(p.name, 'prod-10-20-0-0-16-allow');
  assert.deepEqual(p.labels, [['scope', 'prod-10-20-0-0-16'], ['generated-by', 'hypershield-adm']]);
  assert.equal(core.subjectText(p), 'VRF prod, source 10.20.0.0/16, destination any, both directions');
  // Every allowed dependency of the scoped rows is in a rule, billing's too.
  var names = {};
  p.rules.forEach(function (r) { r.sources.concat(r.destinations).forEach(function (n) { names[n] = 1; }); });
  ['invoice-app', 'invoice-db', 'corp-dns'].forEach(function (n) { assert.ok(names[n], n); });
  var appRules = build({ scope: core.scopeOf('10.20.0.0/16', '', 'both') }).rules.length;
  assert.ok(p.rules.length >= 1 && p.rules.length <= appRules + 10, p.rules.length + ' rules');
  // Proposed NOGs start with the scope's name.
  p.nogs.forEach(function (g) { assert.ok(g.name.indexOf('prod-10-20-0-0-16-') === 0, g.name); });
  // No coverage gap: a fresh build from the same rows leaves nothing uncovered.
  var d = core.deriveRules(scopedRows(core.scopeOf('10.20.0.0/16', '', 'both')), { scope: core.scopeOf('10.20.0.0/16', '', 'both'),
    base: p.base, appMap: M.appMap, knownNames: KNOWN });
  assert.deepEqual(core.uncovered(p, d, { nogIndex: IDX }), []);
  // The checks do not warn that the map was limited to prefixes: the prefixes are what this policy is for.
  var c = core.validate(p, { nogIndex: IDX });
  assert.equal(c.issues.filter(function (i) { return i.code === 'scope'; }).length, 0);
  assert.equal(c.counts.error, 0, JSON.stringify(c.issues.filter(function (i) { return i.level === 'error'; })));
  // YAML header and REST body.
  var head = core.headerComments(p, 'policy', IDX);
  assert.ok(head[1].indexOf('Built by Hypershield ADM ' + core.VERSION + ' for every dependency on the map in VRF prod, from flows seen ') === 0, head[1]);
  assert.ok(head.indexOf('Only flows inside the map prefixes: source 10.20.0.0/16, destination any, both directions.') > 0);
  var body = core.toRestBody(p);
  assert.deepEqual(body.labels, { scope: 'prod-10-20-0-0-16', 'generated-by': 'hypershield-adm' });
  assert.ok(schema('policy', body).ok);
  yamlParse(core.toYaml(body, head));
  // No Setup override lines: there is no application to keep the groups with.
  assert.deepEqual(core.overrideLines(p), []);
  // The draft keeps what the policy is for.
  var back = core.fromDraftDoc(JSON.stringify(core.toDraftDoc(p)));
  assert.equal(back.kind, 'scope');
  assert.equal(back.base, 'prod-10-20-0-0-16');
  assert.equal(back.app, '');
  assert.deepEqual(back.source.scope, p.source.scope);
  // An application policy keeps its kind and labels.
  var a = build();
  assert.equal(a.kind, 'app');
  assert.equal(core.fromDraftDoc(core.toDraftDoc(a)).kind, 'app');
  var old = core.toDraftDoc(a);
  delete old.kind;
  assert.equal(core.fromDraftDoc(old).kind, 'app', 'a draft saved before 1.2.0');
});

test('a policy for a whole VRF has no "own" hosts: groups follow the direction of their traffic', function () {
  var p = buildScope('', '', 'one');
  assert.equal(p.name, 'prod-allow');
  assert.equal(p.source.scope, null);
  p.nogs.forEach(function (g) { assert.notEqual(g.category, 'member', g.name); });
  var byName = {};
  p.nogs.forEach(function (g) { byName[g.name] = g; });
  assert.equal(byName['prod-clients'].hosts.map(function (h) { return h.ip; }).join(','), '10.30.1.77,10.30.1.78');
  assert.equal(byName['prod-clients'].kind, 'same');
  assert.equal(byName['prod-internet'].category, 'internet');
  assert.match(byName['prod-clients'].description, /^Hosts outside any NOG that only open connections in VRF prod: 10\.30\.1\.77, 10\.30\.1\.78\./);
  // Sources that call the same provider on the same ports share one rule.
  var dns = p.rules.filter(function (r) { return r.destinations.join() === 'corp-dns'; });
  assert.equal(dns.length, 1, JSON.stringify(summary(dns)));
  assert.ok(dns[0].sources.length > 1, dns[0].sources.join(','));
});

test('hosts outside NOGs with different dependencies share one proposed NOG per /24 or /64', function () {
  function row(c, s, port, ck, sk) {
    return core.normalizeRow({ vrf_name: 'lab', client: c, client_app: c, client_kind: ck || 'ip', client_name: '', server: s, server_app: s,
      server_kind: sk || 'ip', server_name: '', server_port: String(port), proto: 'TCP', flows: '1', bytes: '10', deny: '0', seen: 'ipfix' }, {});
  }
  var rows = [
    row('10.71.5.1', '10.9.9.1', 443), row('10.71.5.2', '10.9.9.2', 22), row('10.71.5.3', '10.9.9.3', 3306),
    row('10.71.6.1', '10.9.9.1', 8443),
    row('10.72.0.1', '10.9.9.1', 80), row('10.72.0.2', '10.9.9.1', 80),
    row('2001:db8:1:2::10', '2001:db8:9::1', 443), row('2001:db8:1:2::11', '2001:db8:9::2', 443)
  ];
  var d = core.deriveRules(rows, { scope: null, base: 'lab', vrf: 'lab' });
  var kinds = {};
  d.groups.forEach(function (g) { kinds[g.name] = [g.kind, g.cidr || '', g.hosts.map(function (h) { return h.ip; }).join(',')]; });
  assert.deepEqual(kinds['lab-10-71-5-0-24'], ['net', '10.71.5.0/24', '10.71.5.1,10.71.5.2,10.71.5.3']);
  assert.deepEqual(kinds['lab-clients'], ['same', '', '10.72.0.1,10.72.0.2']);
  assert.deepEqual(kinds['lab-2001-db8-1-2-64'], ['net', '2001:db8:1:2::/64', '2001:db8:1:2::10,2001:db8:1:2::11']);
  // A host alone in its /24 keeps its own group, and the servers 10.9.9.1-3 (one /24, each with its own clients) share one.
  var single = d.groups.filter(function (g) { return g.hosts.length === 1 && g.hosts[0].ip === '10.71.6.1'; })[0];
  assert.equal(single.kind, 'one');
  assert.deepEqual(kinds['lab-10-9-9-0-24'], ['net', '10.9.9.0/24', '10.9.9.1,10.9.9.2,10.9.9.3']);
  assert.match(d.groups.filter(function (g) { return g.name === 'lab-10-71-5-0-24'; })[0].description,
    /^Hosts outside any NOG in 10\.71\.5\.0\/24 in VRF lab whose dependencies differ: 10\.71\.5\.1, 10\.71\.5\.2, 10\.71\.5\.3\. Every rule for this group covers all of them\./);
  // The rules use the subnet group: one rule per provider, so each host may now reach what the others reached.
  assert.ok(d.rules.some(function (r) { return r.sources.join() === 'lab-10-71-5-0-24' && r.destinations.join() === 'lab-10-9-9-0-24'; }));
  // The checks say so, and a saved draft keeps the kind and the subnet.
  var p = core.newPolicy({ kind: 'scope', vrf: 'lab', base: 'lab' });
  p.rules = d.rules; p.nogs = d.nogs;
  var c = core.validate(p, { nogIndex: {} });
  var net = c.issues.filter(function (i) { return i.code === 'netgroup'; });
  assert.equal(net.length, 1);
  assert.match(net[0].text, /lab-10-71-5-0-24 \(10\.71\.5\.0\/24, 3 hosts\)/);
  var back = core.fromDraftDoc(core.toDraftDoc(p));
  var g = back.nogs.filter(function (x) { return x.name === 'lab-10-71-5-0-24'; })[0];
  assert.deepEqual([g.kind, g.cidr], ['net', '10.71.5.0/24']);
  var doc = core.toDraftDoc(p);
  doc.nogs.forEach(function (x) { if (x.kind === 'net') x.cidr = '10.71.5.0/24") | delete'; });
  assert.ok(core.fromDraftDoc(doc).nogs.every(function (x) { return x.kind !== 'net' && !x.cidr; }), 'a damaged subnet is dropped');
  // Proposed NOG bodies pass the schema.
  core.toNogBodies(p, {}).forEach(function (b) { assert.ok(schema('nog', b).ok, b.name); });
});

test('the core VERSION, written into exports and the PDF, is the app version in app.conf', function () {
  var conf = fs.readFileSync(path.join(W, 'hypershield_adm/default/app.conf'), 'utf8');
  var versions = conf.split('\n').filter(function (l) { return /^version\s*=/.test(l); }).map(function (l) { return l.split('=')[1].trim(); });
  assert.ok(versions.length >= 2, 'app.conf has [id] and [launcher] versions');
  versions.forEach(function (v) { assert.equal(v, core.VERSION); });
  assert.equal(JSON.parse(fs.readFileSync(path.join(W, 'package.json'), 'utf8')).version, core.VERSION, 'package.json');
});

test('draft versions: keys, numbers, and drafts saved before versions', function () {
  var k = core.draftKey('invoice', 'prod');
  assert.equal(core.versionKey(k, 3), 'p.invoice.prod~3');
  // "~" in an application or VRF name is written as _007e, so a version key never equals a draft key.
  assert.equal(core.draftKey('a~1', 'prod'), 'p.a_007e1.prod');
  assert.notEqual(core.draftKey('invoice~2', 'prod'), core.versionKey(core.draftKey('invoice', 'prod'), 2));
  assert.equal(core.draftVersion({ version: 4 }), 4);
  assert.equal(core.draftVersion({ version: '2' }), 2);
  [null, {}, { version: 0 }, { version: -3 }, { version: 'x' }].forEach(function (r) { assert.equal(core.draftVersion(r), 1); });
  assert.match(core.importKey(Date.UTC(2026, 11, 15), 'a9_Z!x'), /^i\.[0-9a-z]+\.a9Zx$/);
  assert.notEqual(core.importKey(1, 'a'), core.importKey(1, 'b'));
});

test('uniqueName keeps a free name and numbers a taken one', function () {
  assert.equal(core.uniqueName('invoice-allow', []), 'invoice-allow');
  assert.equal(core.uniqueName('invoice-allow', ['invoice-allow']), 'invoice-allow-2');
  assert.equal(core.uniqueName('invoice-allow', ['invoice-allow', 'invoice-allow-2']), 'invoice-allow-3');
  assert.equal(core.uniqueName('', []), 'imported-policy');
  var long = new Array(64).join('a');   // 63 characters
  var n = core.uniqueName(long, [long]);
  assert.equal(n.length, 63);
  assert.match(n, /^a+-2$/);
  assert.equal(core.uniqueName('constructor', ['x']), 'constructor');
});

test('imported drafts keep their kind, file name, rule origins and prefix members', function () {
  var doc = { version: 1, kind: 'import', app: 'ignored', name: 'inv', namespace: 'hypershield', source: { file: 'inv.yaml', earliest: '' },
    nogs: [{ name: 'g1', vrf: 'prod', hosts: [{ ip: '10.1.0.0/16' }, { ip: '10.2.0.5' }, { ip: '10.3.0.0/40' }] },
      { name: 'g2', vrf: '', hosts: [{ ip: '10.9.0.0/24', vrf: 'blue' }, { ip: '10.9.0.0/24', vrf: 'red' }] }],
    rules: [{ id: 'r1', origin: 'import', sources: ['g1'], destinations: ['g2'], ports: [{ protocol: 'TCP', port: 443 }] },
      { id: 'r2', origin: 'replay', sources: ['g1'], destinations: ['g2'], allTraffic: true }, { id: 'r3', origin: 'other' }] };
  var p = core.fromDraftDoc(JSON.stringify(doc));
  assert.equal(p.kind, 'import');
  assert.equal(p.app, '');
  assert.equal(p.source.file, 'inv.yaml');
  assert.deepEqual(p.rules.map(function (r) { return r.origin; }), ['import', 'replay', 'observed']);
  assert.deepEqual(p.nogs[0].hosts.map(function (h) { return h.ip; }), ['10.1.0.0/16', '10.2.0.5'], 'a bad prefix is dropped');
  assert.deepEqual(p.nogs[1].hosts, [{ ip: '10.9.0.0/24', name: '', vrf: 'blue' }, { ip: '10.9.0.0/24', name: '', vrf: 'red' }]);
  // Members resolve with the host's own VRF, and the NOG body lists each prefix once with both VRFs.
  var g2 = core.makeResolver(p.nogs, {}, 'd')('g2');
  assert.deepEqual(g2.members.map(function (m) { return m.vrf + '|' + m.cidr.text; }), ['blue|10.9.0.0/24', 'red|10.9.0.0/24']);
  var bodies = core.toNogBodies(p, {});
  var b2 = bodies.filter(function (b) { return b.name === 'g2'; })[0];
  assert.deepEqual(b2.spec.cidrs, ['10.9.0.0/24']);
  assert.deepEqual(b2.spec.virtualNetwork, { vrfs: ['blue', 'red'] });
  // A draft of an application is unchanged by the import fields: no file name in its source.
  assert.equal('file' in core.fromDraftDoc({ version: 1, app: 'x', rules: [] }).source, false);
});

var jsyaml = require(path.join(W, 'hypershield_adm/appserver/static/js-yaml.js'));

test('a downloaded policy and NOG file import back to the same rules and groups, from YAML and from JSON', function () {
  var p = build();
  p.rules[1].enabled = false;
  p.rules[2].allTraffic = true;
  p.rules[3].action = 'deny';
  var body = core.toRestBody(p), enabled = p.rules.filter(function (r) { return r.enabled; });
  var yamlText = core.toYaml(body, core.headerComments(p, 'policy', IDX));
  [yamlText, core.toJson(body)].forEach(function (text, i) {
    var r = core.readPolicyFile(text, jsyaml);
    assert.deepEqual(r.errors, [], i ? 'JSON' : 'YAML');
    assert.deepEqual(r.notes, []);
    assert.equal(r.name, p.name);
    assert.equal(r.namespace, p.namespace);
    assert.deepEqual(r.labels, p.labels);
    assert.deepEqual(r.rules.map(function (x) { return [x.action, x.sources, x.destinations, x.allTraffic, x.allTraffic ? [] : x.ports, x.description, x.origin]; }),
      enabled.map(function (x) { return [x.action, x.sources, x.destinations, x.allTraffic, x.allTraffic ? [] : core.uniqPorts(x.ports), x.description, 'import']; }));
  });
  var bodies = core.toNogBodies(p, IDX);
  assert.ok(bodies.length >= 2, 'the fixture proposes NOGs');
  [core.toYamlDocs(bodies, core.headerComments(p, 'nogs', IDX)), core.toJson(bodies)].forEach(function (text) {
    var n = core.readNogFile(text, jsyaml);
    assert.deepEqual(n.errors, []);
    assert.deepEqual(n.nogs.map(function (g) { return [g.name, g.vrf, g.hosts.map(function (h) { return h.ip; })]; }),
      bodies.map(function (b) { return [b.name, b.spec.virtualNetwork.vrfs[0], b.spec.cidrs.map(function (c) { return c.replace(/\/(32|128)$/, ''); })]; }));
  });
  var imp = core.importPolicy(core.readPolicyFile(yamlText, jsyaml), core.readNogFile(core.toJson(bodies), jsyaml).nogs, { file: 'invoice.yaml', now: '2026-12-15T10:00:00.000Z' });
  assert.equal(imp.kind, 'import');
  assert.equal(imp.source.file, 'invoice.yaml');
  assert.deepEqual(core.fromDraftDoc(JSON.stringify(core.toDraftDoc(imp))), imp, 'an import is saved and read back unchanged');
  // The import exports the same request body as the policy it came from.
  assert.deepEqual(core.toRestBody(imp), body);
  var checks = core.validate(imp, { nogIndex: IDX });
  assert.equal(checks.counts.error, 0, JSON.stringify(checks.issues.filter(function (x) { return x.level === 'error'; })));
});

test('policy files that cannot be imported say why', function () {
  function errs(text) { return core.readPolicyFile(text, jsyaml).errors.join(' | '); }
  function rule(x) { return JSON.stringify({ name: 'p', spec: { rules: [x] } }); }
  var ok1 = { action: 'allow', source: { networkRefs: [{ name: 'a' }] }, destination: { networkRefs: [{ name: 'b' }], protoPorts: [{ protocol: 'TCP', port: 443 }] } };
  assert.equal(errs(''), 'The file is empty.');
  assert.match(errs('name: p\nspec:\n  rules: [\n'), /^The file is not valid YAML or JSON \(.*line \d+\)\.$/);
  assert.match(core.readPolicyFile('{"name": ', null).errors[0], /^The file is not valid JSON/);
  assert.match(errs('[' + rule(ok1).slice(0, -1) + '}, ' + rule(ok1) + ']'), /The file holds 2 policies \(p, p\)\. Import one policy at a time\./);
  assert.match(errs('name: g\nspec:\n  cidrs: [10.0.0.0/8]\n'), /^This is a NOG file\./);
  assert.match(errs('a: 1\n'), /^No policy found\./);
  assert.equal(errs(JSON.stringify({ name: 'p', spec: { rules: [] } })), 'The policy has no rules.');
  assert.equal(errs(rule({ action: 'permit', source: ok1.source, destination: ok1.destination })), 'Rule 1: action "permit" is not allow or deny.');
  assert.equal(errs(rule({ action: 'allow', source: {}, destination: ok1.destination })), 'Rule 1 source has no networkRefs.');
  assert.equal(errs(rule({ action: 'allow', source: { networkRefs: [{}] }, destination: ok1.destination })), 'Rule 1 source, networkRefs item 1 has no name.');
  assert.equal(errs(rule({ action: 'allow', source: ok1.source, destination: { networkRefs: [{ name: 'b' }], protoPorts: [] } })),
    'Rule 1 has an empty protoPorts list. Leave protoPorts out for all traffic.');
  assert.equal(errs(rule({ action: 'allow', source: ok1.source, destination: { networkRefs: [{ name: 'b' }], protoPorts: [{ protocol: 'TCP', port: 8000, endPort: 8080 }] } })),
    'Rule 1, protoPorts item 1 has endPort, which the replay does not support.');
  assert.equal(errs(rule({ action: 'allow', source: ok1.source, destination: { networkRefs: [{ name: 'b' }], protoPorts: [{ protocol: 'TCP', port: 0 }, { protocol: 'ICMP', port: 8 }, { protocol: 'SCTP', port: 9 }] } })),
    'Rule 1, protoPorts item 1: port 0 is not a whole number from 1 to 65535. | Rule 1, protoPorts item 2: ICMP takes no port. | Rule 1, protoPorts item 3: protocol "SCTP" is not TCP, UDP or ICMP.');
  assert.equal(errs(rule({ action: 'allow', source: { networkRefs: [{ name: 'a' }], protoPorts: [{ protocol: 'TCP', port: 1 }] }, destination: ok1.destination })),
    'Rule 1 source: protoPorts is not supported by the replay.');
  // Accepted forms: a name string as a reference, the port as a string of digits, protocol numbers, upper or lower case, and metadata.
  var r = core.readPolicyFile(JSON.stringify({ metadata: { name: 'm', namespace: 'ns', labels: { app: 'x' } }, spec: { rules: [
    { action: 'Deny', name: 'r', source: { networkRefs: ['a'] }, destination: { networkRefs: [{ name: 'b' }], protoPorts: [{ protocol: 'tcp', port: '22' }, { protocol: 17, port: 53 }, { protocol: 'icmp' }] } }] } }), jsyaml);
  assert.deepEqual(r.errors, []);
  assert.deepEqual([r.name, r.namespace, r.labels], ['m', 'ns', [['app', 'x']]]);
  assert.deepEqual(r.rules[0].ports, [{ protocol: 'TCP', port: 22 }, { protocol: 'UDP', port: 53 }, { protocol: 'ICMP' }]);
  assert.equal(r.rules[0].action, 'deny');
  assert.deepEqual(r.notes, ['Rule 1: name is not used by the replay.']);
});

test('YAML in an imported file is read with the failsafe schema, and names cannot reach Object.prototype', function () {
  var text = 'name: yes\nnamespace: 2026-12-15\nlabels:\n  __proto__: x\n  on: off\nspec:\n  rules:\n  - description: 12:30\n    action: allow\n' +
    '    source: {networkRefs: [{name: constructor}]}\n    destination: {networkRefs: [{name: __proto__}]}\n';
  var r = core.readPolicyFile(text, jsyaml);
  assert.deepEqual(r.errors, []);
  assert.deepEqual([r.name, r.namespace, r.rules[0].description], ['yes', '2026-12-15', '12:30']);
  assert.deepEqual(r.labels, [['__proto__', 'x'], ['on', 'off']]);
  assert.deepEqual([r.rules[0].sources, r.rules[0].destinations, r.rules[0].allTraffic], [['constructor'], ['__proto__'], true]);
  assert.equal(({}).x, undefined);
  assert.throws(function () { jsyaml.safeLoad('a: !!js/function "function () {}"'); }, /unknown tag/);
  // CVE-2026-59869 (merge-key chains, fixed in 3.15.0): the bundled js-yaml stops such a chain.
  var chain = 'a0: &a0 { k0: 0 }\n';
  for (var i = 1; i < 300; i++) chain += 'a' + i + ': &a' + i + ' { <<: *a' + (i - 1) + ', k' + i + ': ' + i + ' }\n';
  assert.throws(function () { jsyaml.safeLoad(chain); }, /maxTotalMergeKeys/);
  assert.match(fs.readFileSync(path.join(W, 'hypershield_adm/appserver/static/js-yaml.js'), 'utf8').slice(0, 60), /^\/\*! js-yaml 3\.15\.1 /);
  var dup = core.readPolicyFile('name: p\nname: q\nspec: {rules: []}\n', jsyaml);
  assert.match(dup.errors[0], /duplicated mapping key/);
});

test('NOG files: VRFs, prefixes and hosts, and what cannot be read', function () {
  var n = core.readNogFile(JSON.stringify([
    { name: 'one', spec: { cidrs: ['10.1.1.5/32', '10.2.0.0/16', '2001:db8::1'], virtualNetwork: { vrfs: ['prod'] } } },
    { name: 'two', spec: { description: 'd', cidrs: ['10.3.0.0/24'], virtualNetwork: { vrfs: ['blue', 'red'] } } },
    { name: 'any', spec: { cidrs: [] } }]), jsyaml);
  assert.deepEqual(n.errors, []);
  assert.deepEqual(n.notes, ['NOG any has no addresses, so it matches no flows.']);
  assert.deepEqual(n.nogs.map(function (g) { return [g.name, g.vrf, g.family, g.hosts]; }), [
    ['one', 'prod', 4, [{ ip: '10.1.1.5', name: '' }, { ip: '10.2.0.0/16', name: '' }, { ip: '2001:db8::1', name: '' }]],
    ['two', '', 4, [{ ip: '10.3.0.0/24', name: '', vrf: 'blue' }, { ip: '10.3.0.0/24', name: '', vrf: 'red' }]],
    ['any', '', 4, []]]);
  var bad = core.readNogFile(JSON.stringify([{ spec: { cidrs: [] } }, { name: 'x', spec: { cidrs: ['10.0.0.1/33', 7] } }, { name: 'x', spec: { cidrs: [] } }]), jsyaml);
  assert.deepEqual(bad.errors, ['NOG 1 has no name.', 'NOG x: "10.0.0.1/33" is not an address or prefix.', 'NOG x: 7 is not an address or prefix.', 'NOG x is in the file twice.']);
  assert.match(core.readNogFile('name: p\nspec:\n  rules: []\n', jsyaml).errors[0], /^This is a policy file\./);
});

test('topVersion: the highest number a draft has used, so deleted numbers are not reused', function () {
  assert.equal(core.topVersion({ version: 2, max_version: 5 }), 5);
  assert.equal(core.topVersion({ version: 3 }), 3);
  assert.equal(core.topVersion({ version: 4, max_version: 2 }), 4);
  assert.equal(core.topVersion({ max_version: 'x' }), 1);
  assert.equal(core.topVersion(null), 1);
});

// ---------- replay ----------

function replayRows() {
  var rows = M.rows.map(function (r) { return { vrf_name: r.vrf_name, client: r.client, server: r.server, server_port: r.server_port, proto: r.proto }; });
  // Every client with every server on a few ports, in the fixture's VRF and in another, plus protocols protoPorts cannot name.
  var hosts = [];
  M.rows.forEach(function (r) { [r.client, r.server].forEach(function (h) { if (hosts.indexOf(h) < 0) hosts.push(h); }); });
  hosts.push('10.20.9.200', '2001:db8:20::5', '2001:db8:99::1', '192.0.2.10');
  var more = [['TCP', '443'], ['TCP', '5432'], ['UDP', '53'], ['UDP', '123'], ['ICMP', ''], ['112', ''], ['TCP', '0'], ['ICMPv6', '']];
  hosts.forEach(function (c) {
    hosts.forEach(function (s) {
      if (c === s) return;
      more.forEach(function (p, i) { rows.push({ vrf_name: i % 3 ? 'prod' : 'lab', client: c, server: s, proto: p[0], server_port: p[1] }); });
    });
  });
  return rows;
}

function parity(p, idx, rows) {
  var decide = core.replayDecider(p, idx), comp = core.compileReplay(p, idx), bad = [];
  rows.forEach(function (row) {
    var a = decide(row), b = core.replayDecideCompiled(comp, row);
    if (a.n !== b.n || a.action !== b.action) bad.push({ row: row, decider: a, compiled: b });
  });
  return { comp: comp, bad: bad };
}

test('replay: the compiled tables decide every flow as the policy does', function () {
  var rows = replayRows();
  assert.ok(rows.length > 5000, rows.length + ' flows');
  var p = build();
  var r = parity(p, IDX, rows);
  assert.deepEqual(r.bad.slice(0, 3), [], r.bad.length + ' differ');
  // The fixture's own flows: what the policy allows today stays allowed, except where the checks say why.
  var decide = core.replayDecider(p, IDX);
  var allowed = M.rows.filter(function (row) { return decide(row).action === 'allow'; }).length;
  assert.ok(allowed >= M.rows.length - 4, allowed + ' of ' + M.rows.length + ' fixture flows allowed');
  assert.deepEqual(r.comp.unknown, []);
  assert.equal(r.comp.rules.length, p.rules.filter(function (x) { return x.enabled; }).length);
});

test('replay: deny rules, rule order, all traffic, disabled rules, draft and unknown NOGs, IPv6 and any-VRF members', function () {
  var p = build();
  var deny = JSON.parse(JSON.stringify(p.rules[0]));
  deny.id = 'rdeny'; deny.action = 'deny';
  p.rules.unshift(deny);                         // the first rule now denies what rule 2 allows
  p.rules[3].enabled = false;                    // a disabled rule decides nothing
  p.rules[4].allTraffic = true;                  // all traffic between two groups
  p.rules.push({ id: 'rv6', enabled: true, action: 'allow', sources: ['v6-clients'], destinations: ['wide'], ports: [{ protocol: 'TCP', port: 443 }],
    allTraffic: false, description: '', autoDescription: false, origin: 'manual', evidence: null });
  p.rules.push({ id: 'runk', enabled: true, action: 'allow', sources: ['no-such-nog'], destinations: ['wide'], ports: [], allTraffic: true,
    description: '', autoDescription: false, origin: 'manual', evidence: null });
  p.nogs.push({ id: 'n90', name: 'v6-clients', vrf: '', family: 6, category: 'hosts', tier: 'app', kind: 'one', description: '',
    hosts: [{ ip: '2001:db8:20::5', name: '' }, { ip: '2001:db8:99::/48', name: '' }] });
  p.nogs.push({ id: 'n91', name: 'wide', vrf: 'prod', family: 4, category: 'hosts', tier: 'app', kind: 'one', description: '',
    hosts: [{ ip: '10.0.0.0/8', name: '' }, { ip: '192.0.2.0/24', name: '', vrf: 'lab' }, { ip: '2001:db8::/32', name: '' }] });
  // A draft NOG named like a lookup NOG replaces it: corp-dns now holds only one address.
  p.nogs.push({ id: 'n92', name: 'corp-dns', vrf: 'prod', family: 4, category: 'hosts', tier: 'app', kind: 'one', description: '',
    hosts: [{ ip: '10.0.0.53', name: '' }] });
  var r = parity(p, IDX, replayRows());
  assert.deepEqual(r.bad.slice(0, 3), [], r.bad.length + ' differ');
  assert.deepEqual(r.comp.unknown, ['no-such-nog']);
  assert.ok(r.comp.v6.length >= 2, 'IPv6 prefixes are matched by cidrmatch');
  assert.ok(r.comp.lens.some(function (l) { return l.len === 8 && l.mask === '255.0.0.0'; }), 'the /8 prefix length is listed');
  assert.ok(r.comp.members.some(function (m) { return m.k === '*|2001:db8:20::5'; }), 'an IPv6 host is an exact key, in any VRF');
  assert.ok(r.comp.members.some(function (m) { return m.k === 'lab|192.0.2.0/24'; }), 'a host with its own VRF');
  var decide = core.replayDecider(p, IDX), first = M.rows[0];
  assert.deepEqual(decide(first), { n: 1, id: 'rdeny', action: 'deny' }, 'the deny rule in front decides');
  assert.equal(decide({ vrf_name: 'prod', client: '2001:db8:99::7', server: '2001:db8:1::1', proto: 'TCP', server_port: '443' }).id, 'rv6');
  assert.equal(decide({ vrf_name: 'prod', client: '2001:db8:99::7', server: '2001:db8:1::1', proto: 'TCP', server_port: '80' }).action, 'deny');
});

test('replay: port keys and the search text', function () {
  assert.equal(core.flowPortKey('TCP', '443'), 'TCP/443');
  assert.equal(core.flowPortKey('6', 22), 'TCP/22');
  assert.equal(core.flowPortKey('udp', '53'), 'UDP/53');
  assert.equal(core.flowPortKey('ICMPv6', ''), 'ICMP');
  [['TCP', '0'], ['TCP', '70000'], ['TCP', ''], ['112', ''], ['GRE', '1']].forEach(function (x) { assert.equal(core.flowPortKey(x[0], x[1]), null, x.join(' ')); });
  var p = build(), comp = core.compileReplay(p, IDX);
  var spl = core.replaySpl(comp, { base: 'search `hs_adm_pairs("prod", "*", "*", "one")`', app: 'in"voice', members: 'hs_rp_m.csv', ports: 'hs_rp_p.csv' });
  assert.match(spl, /^search `hs_adm_pairs\("prod", "\*", "\*", "one"\)` \| eval hs_ca=/);
  assert.match(spl, /\| where hs_ca=="in\\"voice" OR hs_sa=="in\\"voice"/, 'the application is quoted');
  assert.match(spl, /\| lookup hs_rp_m\.csv k AS hs_ck OUTPUT s AS hs_s \| lookup hs_rp_m\.csv k AS hs_sk OUTPUT d AS hs_d \| lookup hs_rp_p\.csv pk AS hs_pk OUTPUT r AS hs_pl/);
  assert.ok(spl.indexOf('mvfind') < 0 && spl.indexOf('like(hs_') < 0, 'no regular expression per rule token');
  assert.match(spl, /category=case\(/);
  assert.ok(spl.indexOf(' fk AS hs_fk') < 0, 'no kept lookup without a kept file');
  var withKept = core.replaySpl(comp, { base: 'search x', members: 'm.csv', ports: 'p.csv', kept: 'k.csv' });
  assert.match(withKept, /hs_fk=vrf_name\."\|"\.client\."\|"\.server\."\|"\.if\(hs_pk=="\*", "P\/"\.hs_pr, hs_pk\)/);
  assert.match(withKept, /\| lookup p\.csv pk AS hs_pk OUTPUT r AS hs_pl \| lookup k\.csv fk AS hs_fk OUTPUT kept AS hs_kept \| eval /);
  // The key the search builds is the key the tab saves: the same parts for a port, ICMP and a protocol without ports.
  assert.equal(core.replayFlowKey({ vrf_name: 'prod', client: '10.0.0.1', server: '10.0.0.2', proto: 'TCP', server_port: '443' }), 'prod|10.0.0.1|10.0.0.2|TCP/443');
  assert.equal(core.replayFlowKey({ vrf_name: 'prod', client: 'a', server: 'b', proto: 'ICMPv6', server_port: '0' }), 'prod|a|b|ICMP');
  assert.equal(core.replayFlowKey({ vrf_name: 'prod', client: 'a', server: 'b', proto: '112', server_port: '0' }), 'prod|a|b|P/112');
  assert.match(spl, / \| fields - hs_pr hs_pn hs_pk /);
  comp.lens.forEach(function (l) { assert.ok(spl.indexOf('ipmask("' + l.mask + '", client)."/' + l.len + '"') > 0, 'mask for /' + l.len); });
});

test('replay: the output stage keeps the sums and the changed flows, most flows first', function () {
  var o = core.replayOutputSpl();
  assert.match(o, /^ \| eval hs_rk=coalesce\(hs_rule, "00000"\), hs_kept=if\(hs_kept=="1", 1, null\(\)\) \| fields vrf_name client /);
  assert.match(o, / first_seen last_seen seen policy hs_fk hs_kept hs_rk hs_decision category \|/);
  assert.equal((o.match(/appendpipe/g) || []).length, 1);
  assert.match(o, /stats count AS pairs sum\(flows\) AS flows sum\(bytes\) AS bytes sum\(hs_kept\) AS kept BY category hs_rk/);
  assert.match(o, /where hs_row="sum" OR category="would_deny" OR category="would_allow"/);
  assert.match(o, /sort 0 hs_ord -flows$/);
  assert.equal(core.compileReplay(build(), IDX).rules[0].token, '00001', 'rule tokens start after the default deny');
});

test('replay: compiled tables go to Splunk inside one SPL string per 20,000 rows', function () {
  var rows = [{ k: 'pr"od|10.0.0.1', s: '00001,00002', d: '' }, { k: '*|10.0.0.0/8', s: '', d: '00003' }, { k: 'a\\b|::1', s: '00004', d: null }];
  var u = core.replayUploads(rows, ['k', 's', 'd'], 'hs_adm_rp_x_m.csv');
  assert.equal(u.searches.length, 1);
  // The separators are a real line break and a real tab: SPL strings have no \n or \t escapes.
  var m = /^\| makeresults \| eval hs_r=split\("((?:[^"\\]|\\.)*)", "\n"\) \| mvexpand hs_r \| eval hs_f=split\(hs_r, "\t"\), k=mvindex\(hs_f, 0\), k=if\(len\(k\)>0, k, null\(\)\), s=mvindex\(hs_f, 1\), .* \| fields k s d \| outputlookup create_context=user hs_adm_rp_x_m\.csv$/.exec(u.searches[0]);
  assert.ok(m, u.searches[0]);
  assert.equal(m[1].replace(/\\(.)/g, '$1'), 'pr"od|10.0.0.1\t00001,00002\t\n*|10.0.0.0/8\t\t00003\na\\b|::1\t00004\t', 'SPL unescaping gives back the rows');
  var many = [];
  for (var i = 0; i < 45; i++) many.push({ k: 'v|10.0.0.' + i, s: '00001', d: '' });
  var c = core.replayUploads(many, ['k', 's', 'd'], 'f.csv', 20).searches;
  assert.equal(c.length, 3);
  assert.ok(!/append=true/.test(c[0]) && /outputlookup create_context=user append=true f\.csv$/.test(c[1]) && /append=true/.test(c[2]));
  assert.equal(core.replayUploads([], ['k'], 'f.csv').searches.length, 1, 'an empty table still replaces the file');
  assert.match(core.replayUploads([{ k: 'a\tb' }], ['k'], 'f.csv').error, /has a tab or a line break/);
});
