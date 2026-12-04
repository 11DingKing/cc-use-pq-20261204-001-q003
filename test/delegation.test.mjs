import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execute } from '../lib/service.mjs';
import { at, heartbeat, main, neighbor, packet, policy, prefix, ready, router, stamp } from
  '../examples/lab.mjs';

function setup(t) {
  const folder = mkdtempSync(join(tmpdir(), 'townlink-delegation-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const path = join(folder, 'work.sqlite');
  const run = (command, body, seconds) => execute(path, command, body, at(seconds));
  run('initial', policy(), 0);
  return { run, path };
}

const PARK = '2001:db8:10::/64';
const HALF = '2001:db8:10::/65';
const OTHER = '2001:db8:10:0:8000::/65';

function delegation(id, seconds, extra = {}) {
  return { id, operator: 'clerk', site: 'town-east', cidr: PARK, activeFrom: stamp(seconds), ...extra };
}

function allocation(id, seconds, extra = {}) {
  return { id, operator: 'clerk', site: 'town-east', segment: 'counter', vehicle: id,
    delegation: 'county', cidr: HALF, activeFrom: stamp(seconds), ...extra };
}

function halves() {
  return packet('halves', [
    router('north-router', 2, { prefixes: [prefix({ prefix: HALF })] }),
    router('south-router', 2, { prefixes: [prefix({ prefix: OTHER })] }),
    heartbeat('beat', 2),
  ]);
}

test('a county delegation carries up to two active van sub-ranges without overlap', (t) => {
  const { run } = setup(t);
  run('delegation', { id: 'county', operator: 'clerk', site: 'town-east', cidr: PARK,
    activeFrom: stamp(0), activeThrough: stamp(120) }, 1);
  const first = run('allocation', allocation('van-a', 1), 2);
  assert.deepEqual(first.basis, { delegation: 'county', cidr: PARK, safeThrough: stamp(120) });
  assert.deepEqual(first.candidates.map(({ id, chosen }) => ({ id, chosen })), [{ id: 'county', chosen: true }]);
  assert.equal(first.allocation.safeThrough, stamp(120));
  const second = run('allocation', allocation('van-b', 1, { cidr: OTHER }), 3);
  assert.equal(second.allocation.safeThrough, stamp(120));
  // 与在用子范围重叠的发放必须被拒绝，即便车辆不同。
  assert.throws(() => run('allocation', allocation('van-c', 1, { cidr: '2001:db8:10::/66' }), 4),
    { code: 'allocation_overlap' });
  // 同一辆车不能同时拿两份。
  assert.throws(() => run('allocation', allocation('van-a-again', 4, { cidr: OTHER, vehicle: 'van-a' }), 4),
    { code: 'vehicle_conflict' });
  // 超出父委派的发放被拒绝。
  assert.throws(() => run('allocation', { ...allocation('too-wide', 4), cidr: '2001:db8:11::/64' }, 5),
    { code: 'allocation_outside_delegation' });
  // 网段政策没允许的子范围被拒绝（这里前缀仍在政策内，但父委派不覆盖）。
  assert.equal(run('permits', main, 6).ranges[0].permit, 'active');
});

test('sub-range lifetime cannot outlive the parent delegation', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0, { activeThrough: stamp(40) }), 1);
  const allocationResult = run('allocation', allocation('van-a', 1, { activeThrough: stamp(200) }), 2);
  assert.equal(allocationResult.window.until, stamp(40));
  assert.equal(allocationResult.allocation.activeThrough, stamp(200));
  assert.equal(allocationResult.allocation.safeThrough, stamp(40));
});

test('a shorter sub-range keeps its own deadline when the parent runs longer', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0, { activeThrough: stamp(80) }), 1);
  run('allocation', allocation('van-b', 1, { cidr: OTHER, activeThrough: stamp(60) }), 2);
  assert.equal(run('allocation-status', { id: 'van-b' }, 3).allocation.safeThrough, stamp(60));
});

test('late local advertisements cannot revive a withdrawn allocation', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0, { activeThrough: stamp(12) }), 1);
  run('allocation', allocation('van-a', 1), 2);
  run('allocation', allocation('van-b', 1, { cidr: OTHER }), 2);
  run('capture', halves(), 3);
  const current = run('status', { scope: main }, 3);
  assert.equal(current.state, 'incomplete');
  assert.equal(current.advertised[0].permit, 'active');
  assert.deepEqual(current.advertised[0].candidates.map(({ prefix }) => prefix), [HALF, OTHER]);
  const closed = run('delegation-close', { id: 'county', operator: 'clerk', effectiveAt: stamp(5) }, 5);
  assert.deepEqual(closed.affected.map(({ id, safeThrough }) => ({ id, safeThrough })),
    [{ id: 'van-a', safeThrough: stamp(5) }, { id: 'van-b', safeThrough: stamp(5) }]);
  run('capture', packet('late', [
    router('late-router', 8, { prefixes: [prefix({ prefix: HALF })] }),
    heartbeat('late-beat', 8),
  ]), 9);
  const after = run('status', { scope: main }, 9);
  assert.equal(after.advertised[0].permit, 'lapsed');
  assert.equal(after.advertised[0].kind, 'unbacked');
  assert.ok(after.unbacked.every(({ reason }) => reason === 'allocation'),
    JSON.stringify(after.unbacked));
  assert.ok(after.gaps.some(({ code }) => code === 'required_prefix:unbacked'));
  assert.equal(run('permits', main, 10).ranges[0].permitted, false);
});

test('re-issuing a new parent delegation still demands fresh van evidence', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0, { activeThrough: stamp(6) }), 1);
  run('allocation', allocation('van-a', 1), 2);
  run('capture', halves(), 3);
  run('delegation-close', { id: 'county', operator: 'clerk', effectiveAt: stamp(6) }, 6);
  run('delegation', { id: 'county-next', operator: 'clerk', site: 'town-east', cidr: PARK,
    activeFrom: stamp(6) }, 7);
  const permits = run('permits', main, 7).ranges[0];
  assert.equal(permits.permit, 'lapsed');
  assert.equal(permits.permitted, false);
  assert.deepEqual(permits.candidates.map(({ allocation, sources }) => ({ allocation,
    sources: sources.map(({ id, chosen }) => ({ id, chosen })) })),
  [{ allocation: 'van-a', sources: [{ id: 'county-next', chosen: false }] }]);
  // 旧发放没有自动续到新委派；必须重发。
  run('allocation', allocation('van-a2', 7, { delegation: 'county-next' }), 8);
  const replaced = run('permits', main, 8).ranges[0];
  assert.equal(replaced.permit, 'active');
  assert.deepEqual(replaced.bases[0].allocations, ['van-a2']);
  // 只有新旧发放都被覆盖时状态才恢复；旧发放的安全期已结束。
  assert.equal(run('allocation-status', { id: 'van-a' }, 8).allocation.active, false);
  assert.equal(run('allocation-status', { id: 'van-a2' }, 8).basis.delegation, 'county-next');
});

test('after a renewal the manager can tell which vans hold new authority and which only keep old notices', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0, { activeThrough: stamp(5) }), 1);
  run('allocation', allocation('van-a', 1), 2);
  run('capture', halves(), 3);
  run('delegation-close', { id: 'county', operator: 'clerk', effectiveAt: stamp(5) }, 5);
  run('delegation', { id: 'county-renewed', operator: 'clerk', site: 'town-east', cidr: PARK,
    activeFrom: stamp(9) }, 9);
  const view = run('permits', { scope: main }, 9).ranges[0];
  assert.equal(view.permit, 'lapsed');
  assert.equal(view.reason, 'allocation');
  assert.deepEqual(view.candidates.map(({ allocation, sources }) => ({
    allocation, sources: sources.map(({ id, chosen }) => ({ id, chosen })) })), [
    { allocation: 'van-a', sources: [{ id: 'county-renewed', chosen: false }] },
  ]);

  // 车上刚补交的本地通告仍然只是旧代次证据，不能算作新资格。
  assert.equal(view.allocations[0].active, false);
  assert.equal(view.allocations[0].safeThrough, stamp(5));
  assert.equal(run('allocation-status', { id: 'van-a' }, 9).basis, null);
});

test('adjacent sites keep their own delegation and allocations', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0), 1);
  run('allocation', allocation('van-a', 1), 2);
  run('delegation', { id: 'west-delegation', operator: 'clerk', site: 'town-west',
    cidr: '2001:db8:20::/64', activeFrom: stamp(0) }, 3);
  run('allocation', { id: 'west-van', operator: 'clerk', site: 'town-west', segment: 'counter',
    vehicle: 'west-van', delegation: 'west-delegation', cidr: '2001:db8:20::/64', activeFrom: stamp(1) }, 4);
  run('capture', ready('west', 3), 5);
  run('capture', halves(), 5);
  const west = run('status', { scope: { site: 'town-west', segment: 'counter' } }, 6);
  assert.equal(run('permits', { site: 'town-west', segment: 'counter' }, 6).ranges[0].permit, 'active');
  run('delegation-close', { id: 'county', operator: 'clerk', effectiveAt: stamp(4) }, 7);
  assert.equal(run('status', { scope: { site: 'town-west', segment: 'counter' } }, 8).state, 'unobserved');
  assert.equal(run('permits', { site: 'town-west', segment: 'counter' }, 8).ranges[0].permit, 'active');
  // 东镇被收回，西镇不受影响。
  assert.equal(run('permits', main, 8).ranges[0].permit, 'lapsed');
  assert.equal(run('delegation-status', { id: 'west-delegation' }, 8).allocations[0].active, true);
});

test('replay reconstructs delegation and allocation projections exactly', (t) => {
  const { run } = setup(t);
  run('delegation', delegation('county', 0, { activeThrough: stamp(30) }), 1);
  run('allocation', allocation('van-a', 1), 2);
  run('allocation', allocation('van-b', 1, { cidr: OTHER }), 3);
  run('delegation-close', { id: 'county', operator: 'clerk', effectiveAt: stamp(10) }, 10);
  run('allocation-close', { id: 'van-b', operator: 'clerk', effectiveAt: stamp(9) }, 11);
  const verified = run('verify', {}, 12);
  assert.equal(verified.sequence, 6);
  assert.equal(verified.delegations, 1);
  assert.equal(verified.allocations, 2);
  assert.equal(verified.delegationCloses, 1);
  assert.equal(verified.allocationCloses, 1);
  const audit = run('audit', { kind: 'allocation' }, 12);
  assert.deepEqual(audit.results.map(({ outcome }) => outcome.vehicle), ['van-a', 'van-b']);
});

test('duplicates, bad references and out-of-window registration are refused', (t) => {
  const { run } = setup(t);
  assert.throws(() => run('delegation', delegation('county', 4), 3), { code: 'delegation_future' });
  run('delegation', delegation('county', 0), 1);
  assert.throws(() => run('delegation', { ...delegation('county-near', 2), cidr: '2001:db8:10:0:8000::/65' }, 2),
    { code: 'delegation_overlap' });
  assert.throws(() => run('delegation', { ...delegation('county-elsewhere', 0), site: 'town-nowhere' }, 2),
    { code: 'unknown_site' });
  assert.throws(() => run('allocation', { ...allocation('orphan', 2), delegation: 'county-gone' }, 2),
    { code: 'unknown_delegation' });
  assert.throws(() => run('allocation', { ...allocation('out', 2), segment: 'lane' }, 3),
    { code: 'unknown_scope' });
  assert.throws(() => run('delegation-close', { id: 'county', operator: 'clerk',
    effectiveAt: stamp(-1) }, 3), { code: 'close_time' });
  assert.throws(() => run('allocation-close', { id: 'ghost', operator: 'clerk',
    effectiveAt: stamp(1) }, 3), { code: 'missing_allocation' });
  run('delegation-close', { id: 'county', operator: 'clerk', effectiveAt: stamp(3) }, 3);
  assert.throws(() => run('delegation-close', { id: 'county', operator: 'clerk',
    effectiveAt: stamp(4) }, 4), { code: 'already_closed' });
});

