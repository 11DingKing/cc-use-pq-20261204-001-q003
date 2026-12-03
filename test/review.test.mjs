import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execute } from '../lib/service.mjs';
import { annex, at, heartbeat, main, neighbor, packet, policy, prefix, ready, router,
  stamp, terminal, unknownMAC } from '../examples/lab.mjs';

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'townlink-review-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'work.sqlite');
  const run = (action, body, seconds) => execute(path, action, body, at(seconds));
  run('initial', policy(), 0);
  return run;
}

function proposal(id, next) {
  return { id, operator: 'planner', expectedPolicy: 'base', candidate: next };
}

test('approver rechecks both affected scope and pinned candidate', (t) => {
  const run = setup(t);
  run('capture', ready('current', 4), 5);
  const candidate = policy('rev', 29);
  candidate.sites[0].segments[0].collectors[0].ports = ['terminal'];
  const original = run('proposal', proposal('drop-mirror', candidate), 8);
  const changed = original.impact.rows.find(({ scope }) => scope.site === main.site);
  assert.equal(changed.original.state, 'ready');
  assert.equal(changed.candidate.state, 'unobserved');
  assert.deepEqual(changed.excluded.sort(), ['current-heartbeat', 'current-router']);
  const parked = original.impact.rows.find(({ scope }) => scope.site === annex.site);
  assert.equal(parked.kind, 'unchanged');
  const approval = { id: 'drop-mirror', operator: 'auditor', decision: 'approve', digest: original.digest };
  assert.throws(() => run('review', { ...approval, operator: 'planner' }, 10), { code: 'separation' });
  assert.throws(() => run('review', { ...approval, digest: '6'.repeat(64) }, 10), { code: 'digest_changed' });
  const fresher = router('reviewed-uplink', 12, {}, { collector: 'reviewer' });
  run('capture', packet('fresher', [fresher]), 13);
  assert.throws(() => run('review', approval, 15), { code: 'impact_changed' });
  assert.equal(run('proposal-status', { id: 'drop-mirror' }, 15).resolution, null);
  const updated = run('proposal', proposal('new-preview', candidate), 18);
  assert.notEqual(updated.digest, original.digest);
  run('review', { ...approval, id: 'new-preview', digest: updated.digest }, 19);
  assert.equal(run('status', { scope: main }, 28).policy, 'base');
  assert.equal(run('status', { scope: main }, 29).policy, 'rev');
  assert.equal(run('status', { scope: main }, 29).state, 'unobserved');
  const inventory = run('inventory', { includeScheduled: true, reference: stamp(21) }, 32);
  assert.deepEqual(inventory.next, { id: 'rev', effective: stamp(29) });
  assert.equal(run('verify', {}, 32).policy, 2);
});

test('one capture may contain facts on both sides of policy activation', (t) => {
  const run = setup(t);
  const candidate = policy('rev', 20);
  candidate.sites[0].segments[0].collectors[0].ports = ['terminal'];
  const reviewed = run('proposal', proposal('auth-update', candidate), 1);
  run('review', { id: 'auth-update', operator: 'auditor', decision: 'approve', digest: reviewed.digest }, 2);
  const before = router('old-uplink', 19);
  const after = router('new-uplink', 21);
  const original = packet('mixed', [before, after]);
  assert.throws(() => run('capture', original, 25), { code: 'collector_unauthorized' });
  assert.equal(run('verify', {}, 25).facts, 0);
  after.collector = 'reviewer';
  const accepted = run('capture', original, 26);
  assert.deepEqual(accepted.entries.map(({ policy }) => policy), ['base', 'rev']);
  assert.equal(run('observation', { id: 'old-uplink' }, 26).policy, 'base');
  assert.equal(run('status', { scope: main }, 26).defaultRoutes[0].evidence[0], 'new-uplink');
  assert.equal(run('status', { scope: main, reference: stamp(19), knownAt: stamp(27) }, 27).defaultRoutes[0].evidence[0], 'old-uplink');
  const timeline = run('timeline', { scope: main, start: stamp(18), end: stamp(27) }, 27);
  assert.equal(timeline.periods[0].decision.policy, 'base');
  assert.equal(timeline.periods[1].start, stamp(20));
  assert.equal(timeline.periods.at(-1).start, stamp(26));
});

test('incident recovery requires a ready segment and fresh relevant observations', (t) => {
  const run = setup(t);
  run('capture', ready('ready', 3), 3);
  run('capture', packet('drift', [neighbor('wrong-node', 5, { mac: unknownMAC })]), 5);
  const info = { id: 'fix', scope: main, code: 'neighbor_blocked', key: terminal, owner: 'desk', operator: 'ops' };
  const found = run('incident', info, 7);
  assert.deepEqual(found.issue.evidence, ['wrong-node']);
  assert.throws(() => run('incident', { ...info, id: 'second-fix' }, 8), { code: 'incident_open' });
  const resolution = { id: 'fix', operator: 'desk', decision: 'recovered', note: '重新核验终端口' };
  assert.throws(() => run('incident-resolve', { ...resolution, operator: 'ops' }, 9), { code: 'wrong_owner' });
  run('capture', packet('late', [neighbor('late-before-incident', 6)]), 9);
  assert.equal(run('status', { scope: main }, 10).state, 'ready');
  assert.throws(() => run('incident-resolve', resolution, 10), { code: 'recovery_missing' });
  run('capture', packet('resolved', [neighbor('new-port-evidence', 11)]), 11);
  const fixed = run('incident-resolve', resolution, 12);
  assert.deepEqual(fixed.evidence, ['new-port-evidence']);
  const historical = run('incident-status', { id: 'fix' }, 12);
  assert.equal(historical.status, 'recovered');
  assert.deepEqual(historical.opening.issue.evidence, ['wrong-node']);
  assert.equal(run('verify', {}, 12).sequence, 7);
});

test('history captures collection, advertisement and neighbor deadline changes', (t) => {
  const run = setup(t);
  run('capture', packet('first', [router('ad', 3, { routerSeconds: 70, prefixes: [prefix({ preferredSeconds: 15, validSeconds: 22 })] }),
    neighbor('host', 3), heartbeat('beat', 3)]), 5);
  const history = run('timeline', { scope: main, start: stamp(-4), end: stamp(70) }, 70);
  assert.deepEqual(history.periods.map(({ start }) => start), [-4, 0, 5, 18, 25, 48].map(stamp));
  assert.deepEqual(history.periods.map(({ decision }) => decision.state),
    ['not_registered', 'unobserved', 'ready', 'incomplete', 'incomplete', 'unobserved']);
  assert.equal(history.periods[3].decision.prefixes[0].kind, 'deprecated');
  assert.equal(history.periods[4].decision.neighbors[0].kind, 'prefix_unavailable');
  assert.equal(history.periods[5].decision.collection, 'gap');
  assert.throws(() => run('timeline', { scope: main, start: stamp(9), end: stamp(17) }, 16),
    { code: 'history_bounds' });
});

test('forecast gives the earliest changed obligation without borrowing observations after the reference', (t) => {
  const run = setup(t);
  run('capture', ready('timeline', 2), 4);
  run('capture', packet('near-deadline', [router('short', 8, { routerSeconds: 12 })]), 8);
  const result = run('horizon', { scope: main, end: stamp(75) }, 8);
  assert.equal(result.firstUnconfirmed, stamp(20));
  assert.equal(result.spans[0].state, 'ready');
  assert.equal(result.spans[1].state, 'incomplete');
  assert.equal(result.spans[1].until, stamp(47));
  assert.equal(result.spans[2].state, 'unobserved');
  const bySite = run('district-horizon', { end: stamp(75) }, 8);
  assert.equal(bySite.earliestGap, stamp(8));
  assert.deepEqual(bySite.results.map(({ scope }) => scope), [annex, main]);
  const chosen = run('district-horizon', { end: stamp(75), site: main.site }, 8);
  assert.equal(chosen.earliestGap, stamp(20));
});

test('scheduled revision truncates otherwise usable future evidence', (t) => {
  const run = setup(t);
  run('capture', ready('healthy', 2), 2);
  const proposed = run('proposal', proposal('scheduled', policy('next', 22)), 4);
  run('review', { id: proposed.id, operator: 'reviewer', decision: 'approve', digest: proposed.digest }, 5);
  const estimate = run('horizon', { scope: main, end: stamp(40) }, 6);
  assert.deepEqual(estimate.scheduledPolicy, { id: 'next', effective: stamp(22) });
  assert.equal(estimate.firstUnconfirmed, stamp(22));
  assert.equal(estimate.spans[0].until, stamp(22));
  assert.equal(estimate.spans[1].state, 'new_policy_requires_evidence');
  assert.equal(estimate.spans[1].policy, 'next');
  assert.equal(estimate.spans[1].until, stamp(40));
});

test('audit evidence and port inventory explain who contributed to an observed problem', (t) => {
  const run = setup(t);
  run('capture', ready('on-time', 3), 4);
  const bad = router('bad-router', 6, { mac: unknownMAC });
  run('capture', packet('bad', [bad]), 6);
  const report = run('ports', { scope: main, port: 'uplink' }, 8);
  assert.equal(report.ports.length, 1);
  assert.deepEqual(report.ports[0].sources.map(({ id }) => id), ['mirror', 'reviewer']);
  assert.equal(report.ports[0].heartbeat.find(({ id }) => id === 'mirror').state, 'healthy');
  assert.equal(report.ports[0].heartbeat.find(({ id }) => id === 'reviewer').state, 'not_seen');
  assert.equal(report.ports[0].findings[0].code, 'router_identity');
  const proof = run('reasoning', { scope: main }, 8);
  assert.deepEqual(proof.entries.find(({ id }) => id === 'bad-router').roles, ['finding:router_identity']);
  assert.ok(proof.entries.find(({ id }) => id === 'on-time-router').roles.includes('prefix:preferred'));
  const filters = { scope: main, from: stamp(1), to: stamp(8), kind: 'advertisement', limit: 1 };
  const first = run('evidence', filters, 9);
  const second = run('evidence', { ...filters, after: first.next, reference: first.reference }, 10);
  assert.deepEqual(first.page.map(({ id }) => id), ['bad-router']);
  assert.deepEqual(second.page.map(({ id }) => id), ['on-time-router']);
  assert.equal(second.next, null);
  assert.equal(run('audit', { kind: 'capture', limit: 1 }, 8).next, 2);
});

test('authorized observation on an isolated scope cannot clear another scope finding', (t) => {
  const run = setup(t);
  run('capture', ready('station', 4), 4);
  run('capture', packet('bad-station', [neighbor('mismatch', 6, { mac: unknownMAC })]), 6);
  run('incident', { id: 'local-only', scope: main, code: 'neighbor_blocked',
    key: terminal, owner: 'desk', operator: 'field' }, 7);
  run('capture', packet('west-beat', [heartbeat('elsewhere', 8)], annex), 8);
  const close = { id: 'local-only', operator: 'desk', decision: 'recovered', note: '核对本地线路' };
  assert.throws(() => run('incident-resolve', close, 9), { code: 'recovery_missing' });
  const before = run('incident-status', { id: 'local-only' }, 9);
  assert.equal(before.status, 'open');
  assert.deepEqual(before.opening.issue.evidence, ['mismatch']);
  const completed = run('incident-resolve', { ...close, decision: 'closed' }, 10);
  assert.equal(completed.decision, 'closed');
  assert.deepEqual(completed.evidence, []);
  assert.equal(run('status', { scope: main }, 11).state, 'blocked');
  assert.equal(run('verify', {}, 11).sequence, 6);
});

test('overlapping maintenance of policy approval cannot change recorded evidence or add another activation', (t) => {
  const run = setup(t);
  const defined = run('proposal', proposal('baseline-next', policy('next', 18)), 2);
  run('review', { id: defined.id, decision: 'approve', operator: 'reviewer', digest: defined.digest }, 3);
  assert.throws(() => run('proposal', proposal('other', policy('another', 21)), 5), { code: 'policy_moved' });
  assert.deepEqual(run('inventory', { includeScheduled: true }, 7).next, { id: 'next', effective: stamp(18) });
  const history = run('timeline', { scope: main, start: stamp(7), end: stamp(20) }, 20);
  assert.deepEqual(history.periods.map(({ decision }) => decision.policy), ['base', 'next']);
  assert.equal(history.periods[0].end, stamp(18));
  assert.equal(run('verify', {}, 20).policy, 2);
});

test('a collector going down cannot erase a router finding or undo already recorded evidence', (t) => {
  const run = setup(t);
  run('capture', ready('start', 2), 2);
  run('capture', packet('after', [router('problem', 4, { mac: unknownMAC }), heartbeat('down', 5, { healthy: false })]), 6);
  const current = run('status', { scope: main }, 7);
  assert.equal(current.state, 'blocked');
  assert.deepEqual(current.findings.map(({ code }) => code), ['router_identity']);
  assert.equal(current.collection.kind, 'gap');
  assert.equal(current.collection.heartbeat[0].kind, 'down');
  assert.equal(run('observation', { id: 'problem' }, 7).capturedAt, stamp(4));
  assert.equal(run('verify', {}, 7).facts, 5);
});
