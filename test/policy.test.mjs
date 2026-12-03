import assert from 'node:assert/strict';
import test from 'node:test';
import { contains, linkLocal, mac, network, notation, overlaps, parseAddress, stationAddress } from '../lib/ipv6/address.mjs';
import { authorize, decodeBatch } from '../lib/ipv6/observation.mjs';
import { checkAdvertisement, checkNeighbor } from '../lib/topology/classify.mjs';
import { buildPolicy, compareScopes, getBinding } from '../lib/topology/policy.mjs';
import { annex, at, gatewayMAC, heartbeat, main, neighbor, packet, policy, prefix, primary, router,
  secondary, stamp, terminal, unknownMAC } from '../examples/lab.mjs';

test('normalization preserves longest and first tie for zero groups', () => {
  const addresses = new Map([
    ['0:0:0:0:0:0:0:0', '::'],
    ['FE80:0:0:0:0100:0:0:1', 'fe80::100:0:0:1'],
    ['2001:0DB8:0:0:AC00:0:0:0001', '2001:db8::ac00:0:0:1'],
    ['2001:db8:0:1:2:3:4:5', '2001:db8:0:1:2:3:4:5'],
    ['FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
    ['::1', '::1'],
  ]);
  for (const [raw, expected] of addresses) {
    assert.equal(notation(parseAddress(raw)), expected);
    assert.equal(parseAddress(expected), parseAddress(raw));
  }
});

test('invalid addresses, link-local boundaries and noncanonical prefixes', () => {
  for (const value of ['fe80::1%test', ':fe80::1', 'fe80::1:', '2001::1::5',
    '2001:db8:1:2:3:4:5::6', '1:2:3:4:5:6:7', 'fe80::192.0.2.1', 'fffff::1', '']) {
    assert.throws(() => parseAddress(value), { code: 'invalid_ipv6' }, value);
  }
  for (const value of ['fe80::1', 'fea0::2', 'febf:ffff::1']) {
    assert.equal(linkLocal(value), value);
  }
  assert.throws(() => linkLocal('fec0::1'), { code: 'not_link_local' });
  assert.throws(() => stationAddress('fe80::1'), { code: 'not_routable' });
  assert.equal(stationAddress('FD23::1'), 'fd23::1');
  assert.equal(stationAddress('2001:DB8::1'), '2001:db8::1');
  assert.throws(() => network('2001:db8::1/64'), { code: 'non_network_prefix' });
  assert.throws(() => network('2001:db8::/129'), { code: 'range' });
  assert.throws(() => network('2001:db8::/064'), { code: 'invalid_prefix' });
  assert.equal(mac('02:00:00:aa:FF:01'), '02:00:00:aa:ff:01');
  assert.throws(() => mac('ff:ff:ff:ff:ff:ff'), { code: 'invalid_mac' });
});

test('membership and overlapping check keep adjacent networks separate', () => {
  const across = network('2001:db8::/32');
  const own = network(primary);
  const other = network(secondary);
  assert.equal(contains(own, parseAddress(terminal)), true);
  assert.equal(contains(own, parseAddress('2001:db8:11::')), false);
  assert.equal(overlaps(own, other), false);
  assert.equal(overlaps(across, own), true);
  assert.equal(overlaps(other, across), true);
  assert.equal(overlaps(network('::/0'), own), true);
  assert.equal(network(terminal + '/128').key, terminal + '/128');
});

test('policies reject unreachable obligations and ambiguous bindings', () => {
  const outside = policy();
  outside.sites[0].segments[0].neighbors[0].address = '2001:db8:11::9';
  assert.throws(() => buildPolicy(outside), { code: 'neighbor_outside' });
  const overlap = policy();
  overlap.sites[0].segments[0].prefixes.push({ cidr: '2001:db8:10::/63', required: false, autonomous: false });
  assert.throws(() => buildPolicy(overlap), { code: 'overlapping_prefix' });
  const missing = policy();
  missing.sites[0].segments[0].routers[0].prefixes = [];
  assert.throws(() => buildPolicy(missing), { code: 'missing_prefix_owner' });
  const absentDefault = policy();
  absentDefault.sites[0].segments[0].routers[0].default = false;
  assert.throws(() => buildPolicy(absentDefault), { code: 'no_default_router' });
  const noAccess = policy();
  for (const collector of noAccess.sites[0].segments[0].collectors) collector.ports = ['uplink'];
  assert.throws(() => buildPolicy(noAccess), { code: 'unobserved_neighbor' });
});

test('scope comparison reflects only the affected topology and distinguishes removals', () => {
  const original = buildPolicy(policy());
  const changed = policy('next', 25);
  changed.sites[0].segments[0].heartbeatSeconds = 60;
  const result = compareScopes(original, buildPolicy(changed));
  assert.deepEqual(result, [{ scope: main, kind: 'changed' }, { scope: annex, kind: 'unchanged' }]);
  changed.sites.pop();
  assert.deepEqual(compareScopes(original, buildPolicy(changed)).at(-1), { scope: annex, kind: 'removed' });
  changed.sites[0].segments[0].id = 'transit';
  assert.deepEqual(compareScopes(original, buildPolicy(changed)).map(({ kind }) => kind),
    ['removed', 'added', 'removed']);
  assert.throws(() => getBinding(original, { site: 'town-east', segment: 'other' }), { code: 'unknown_scope' });
});

test('decoder normalizes observation addresses and rejects invalid lifetimes and duplicate rows', () => {
  const raw = packet('capture', [router('adv', 5, { source: 'FE80:0::1' }), neighbor('host', 3)]);
  const result = decodeBatch(raw, at(6));
  assert.equal(result.entries[0].body.source, 'fe80::1');
  assert.equal(result.entries[1].body.address, terminal);
  assert.equal(result.entries[0].captured, at(5));
  assert.throws(() => decodeBatch(raw, at(4)), { code: 'future_capture' });
  assert.throws(() => decodeBatch(raw, at(15 * 86400)), { code: 'capture_too_old' });
  const bad = packet('bad-set', [router('bad', 1, { prefixes: [prefix({ validSeconds: 1, preferredSeconds: 2 })] })]);
  assert.throws(() => decodeBatch(bad, at(3)), { code: 'range' });
  bad.entries = [neighbor('dup', 1), heartbeat('dup', 1)];
  assert.throws(() => decodeBatch(bad, at(3)), { code: 'duplicate' });
  bad.entries = [{ ...hazard('bad-time'), capturedAt: stamp(1).replace('.000', '') }];
  assert.throws(() => decodeBatch(bad, at(3)), { code: 'invalid_time' });
});

function hazard(id) {
  return router(id, 5, { mac: unknownMAC, hopLimit: 64, prefixes: [prefix({ prefix: secondary })] });
}

test('collector authorization and a router violation are separate decisions', () => {
  const loaded = buildPolicy(policy());
  const observed = decodeBatch(packet('inspect', [hazard('router-risk')]), at(6)).entries[0];
  const east = getBinding(loaded, main);
  assert.equal(authorize(east, observed).id, 'mirror');
  const outcome = checkAdvertisement(east, observed);
  assert.equal(outcome.router, 'gateway');
  assert.deepEqual(outcome.violations, ['router_identity', 'router_hop_limit', 'prefix_not_permitted:' + secondary]);
  assert.throws(() => authorize(east, { ...observed, collector: 'unregistered' }), { code: 'collector_unauthorized' });
  assert.throws(() => authorize(east, { ...observed, port: 'unknown' }), { code: 'collector_unauthorized' });
  const original = decodeBatch(packet('legitimate', [router('correct', 5)]), at(6)).entries[0];
  assert.deepEqual(checkAdvertisement(east, original), { router: 'gateway', violations: [] });
  const west = getBinding(loaded, annex);
  const alternative = { ...original, body: { ...original.body, mac: gatewayMAC, prefixes: [prefix({ prefix: secondary })] } };
  assert.deepEqual(checkAdvertisement(west, alternative).violations, []);
  assert.ok(checkAdvertisement(west, original).violations.includes('prefix_not_permitted:' + primary));
});

test('neighbor identity is scoped to policy and unregistered devices need an in-range subnet', () => {
  const east = getBinding(buildPolicy(policy()), main);
  const raw = packet('neighbors', [
    neighbor('wrong-mac', 1, { mac: unknownMAC }),
    neighbor('normal', 2),
    neighbor('extra', 3, { address: '2001:db8:10::44', mac: unknownMAC }),
    neighbor('external', 4, { address: '2001:db8:19::9' }),
  ]);
  const [wrong, normal, extra, unrelated] = decodeBatch(raw, at(5)).entries;
  assert.deepEqual(checkNeighbor(east, wrong).violations, ['neighbor_identity']);
  assert.deepEqual(checkNeighbor(east, normal), { violations: [], neighbor: 'console', prefix: primary });
  assert.deepEqual(checkNeighbor(east, extra), { violations: [], neighbor: null, prefix: primary });
  assert.deepEqual(checkNeighbor(east, unrelated).violations, ['neighbor_outside_scope']);
});
