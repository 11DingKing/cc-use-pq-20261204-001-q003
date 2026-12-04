import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { annex, heartbeat, main, neighbor, packet, policy, prefix, ready, router, stamp, terminal, unknownMAC }
  from './lab.mjs';

const directory = mkdtempSync(join(tmpdir(), 'townlink-demo-'));
const file = join(directory, 'verified.sqlite');
function invoke(command, input, reference) {
  const outcome = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', 'bin/townlink.mjs',
    '--db', file, '--at', stamp(reference), command], { input: JSON.stringify(input), encoding: 'utf8', timeout: 5000 });
  if (outcome.status !== 0) throw new Error(command + ' ' + (outcome.stderr || outcome.error));
  return JSON.parse(outcome.stdout);
}

try {
  invoke('initial', policy(), 0);
  invoke('capture', ready('first', 2), 3);
  const initial = invoke('status', { scope: main }, 4);
  assert.equal(initial.state, 'ready');
  invoke('capture', packet('incorrect', [neighbor('unexpected', 5, { mac: unknownMAC })]), 6);
  const alert = invoke('status', { scope: main }, 6);
  assert.equal(alert.state, 'blocked');
  invoke('incident', { id: 'desk-check', owner: 'desk', operator: 'ops', scope: main, code: 'neighbor_blocked',
    key: terminal }, 7);
  invoke('capture', packet('confirmed', [neighbor('renewed', 10)]), 10);
  const resolution = invoke('incident-resolve', { id: 'desk-check', operator: 'desk',
    decision: 'recovered', note: '现场重新核对到登记端口和设备' }, 11);
  assert.deepEqual(resolution.evidence, ['renewed']);
  assert.equal(invoke('status', { scope: annex }, 11).state, 'unobserved');
  const history = invoke('timeline', { scope: main, start: stamp(1), end: stamp(12) }, 12);
  assert.deepEqual(history.periods.map(({ decision }) => decision.state), ['unobserved', 'ready', 'blocked', 'ready']);
  const verified = invoke('verify', {}, 12);
  assert.equal(verified.sequence, 6);

  // 县里先给东镇一个父范围，两辆服务车各拿一半；随后收回，再改发新范围。
  invoke('delegation', { id: 'county-parent', operator: 'clerk', site: main.site,
    cidr: '2001:db8:10::/64', activeFrom: stamp(12), activeThrough: stamp(40) }, 12);
  invoke('allocation', { id: 'van-north', operator: 'clerk', site: main.site, segment: main.segment,
    vehicle: 'van-north', delegation: 'county-parent', cidr: '2001:db8:10::/65', activeFrom: stamp(13) }, 13);
  const south = invoke('allocation', { id: 'van-south', operator: 'clerk', site: main.site, segment: main.segment,
    vehicle: 'van-south', delegation: 'county-parent', cidr: '2001:db8:10:0:8000::/65',
    activeFrom: stamp(13) }, 14);
  assert.equal(south.window.until, stamp(40));
  const overlapping = { id: 'van-intruder', operator: 'clerk', site: main.site, segment: main.segment,
    vehicle: 'van-intruder', delegation: 'county-parent', cidr: '2001:db8:10::/66',
    activeFrom: stamp(13) };
  let refused = null;
  try { invoke('allocation', overlapping, 15); } catch (error) { refused = JSON.parse(error.message.split(' ').at(-1)); }
  assert.equal(refused?.error, 'allocation_overlap');
  const halves = packet('halves', [
    router('north-router', 14, { prefixes: [prefix({ prefix: '2001:db8:10::/65' })] }),
    router('south-router', 14, { prefixes: [prefix({ prefix: '2001:db8:10:0:8000::/65' })] }),
    neighbor('north-neighbor', 14), heartbeat('north-beat', 14),
  ]);
  invoke('capture', halves, 15);
  const permitted = invoke('permits', main, 15);
  assert.equal(permitted.ranges[0].permit, 'active');
  assert.deepEqual(permitted.ranges[0].bases[0].allocations, ['van-north', 'van-south']);

  const closed = invoke('delegation-close', { id: 'county-parent', operator: 'clerk',
    effectiveAt: stamp(20), note: '县里缩短委派' }, 20);
  assert.deepEqual(closed.affected.map(({ safeThrough }) => safeThrough), [stamp(20), stamp(20)]);
  invoke('capture', packet('late-vans', [router('late-north', 21,
    { prefixes: [prefix({ prefix: '2001:db8:10::/65' })] }), heartbeat('late-beat', 21)]), 22);
  const stale = invoke('status', { scope: main }, 22);
  assert.equal(stale.advertised[0].permit, 'lapsed');
  assert.equal(stale.advertised[0].kind, 'unbacked');
  assert.ok(stale.unbacked.every(({ reason }) => reason === 'allocation'));

  invoke('delegation', { id: 'county-renewed', operator: 'clerk', site: main.site,
    cidr: '2001:db8:10::/64', activeFrom: stamp(22) }, 23);
  const awaiting = invoke('permits', main, 23);
  assert.equal(awaiting.ranges[0].permit, 'lapsed');
  assert.deepEqual(awaiting.ranges[0].candidates.map(({ allocation, sources }) => ({
    allocation, candidates: sources.map(({ id, chosen }) => ({ id, chosen })) })), [{
    allocation: 'van-north', candidates: [{ id: 'county-renewed', chosen: false }] }, {
    allocation: 'van-south', candidates: [{ id: 'county-renewed', chosen: false }] }]);
  assert.deepEqual(awaiting.ranges[0].candidates.at(-1).sources.map(({ id }) => id), ['county-renewed']);
  // 只有另一网点不受影响。
  invoke('delegation', { id: 'county-west', operator: 'clerk', site: annex.site,
    cidr: '2001:db8:20::/64', activeFrom: stamp(12) }, 24);
  invoke('allocation', { id: 'van-west', operator: 'clerk', site: annex.site, segment: annex.segment,
    vehicle: 'van-west', delegation: 'county-west', cidr: '2001:db8:20::/64', activeFrom: stamp(13) }, 25);
  invoke('capture', ready('west-ready', 24), 26);
  assert.equal(invoke('permits', annex, 26).ranges[0].permit, 'active');
  const final = invoke('verify', {}, 27);
  assert.equal(final.delegations, 3);
  assert.equal(final.allocations, 3);
  console.log(JSON.stringify({ initial: initial.state, detected: alert.state, recovered: resolution.decision,
    historicalStates: history.periods.length, verifiedOperations: verified.sequence,
    vanPermits: permitted.ranges[0].permit, revokedPermit: stale.advertised[0].kind,
    renewedCandidates: awaiting.ranges[0].candidates.length, westUnaffected: invoke('status',
      { scope: annex }, 26).state, finalVolume: final.allocations }));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
