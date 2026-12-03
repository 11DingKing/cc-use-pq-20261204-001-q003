import assert from 'node:assert/strict';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { execute } from '../lib/service.mjs';
import { annex, at, heartbeat, main, neighbor, packet, policy, prefix, primary, ready, router,
  secondary, stamp, terminal, unknownMAC } from '../examples/lab.mjs';

export function workspace(t) {
  const folder = mkdtempSync(join(tmpdir(), 'townlink-history-'));
  t.after(() => rmSync(folder, { force: true, recursive: true }));
  const path = join(folder, 'cases.sqlite');
  return { path, run(command, body, second) { return execute(path, command, body, at(second)); } };
}

test('atomic capture: unauthorized row cannot preserve earlier valid rows', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  const mixed = packet('mixed', [router('accepted-if-alone', 2), neighbor('forbidden', 2, {}, { collector: 'unknown' })]);
  assert.throws(() => run('capture', mixed, 5), { code: 'collector_unauthorized' });
  assert.throws(() => run('observation', { id: 'accepted-if-alone' }, 5), { code: 'missing_fact' });
  assert.equal(run('verify', {}, 5).sequence, 1);
  assert.equal(run('status', { scope: main }, 5).state, 'unobserved');
  mixed.entries[1].collector = 'mirror';
  assert.equal(run('capture', mixed, 5).sequence, 2);
  assert.equal(run('verify', {}, 5).facts, 2);
  assert.deepEqual(run('observation', { id: 'accepted-if-alone' }, 6).assessment, { router: 'gateway', violations: [] });
});

test('exact retransmission and conflicting batch or fact IDs', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  const raw = ready('original', 3);
  const first = run('capture', raw, 5);
  const second = run('capture', structuredClone(raw), 10);
  assert.equal(first.duplicate, false);
  assert.equal(second.duplicate, true);
  assert.equal(second.sequence, first.sequence);
  assert.equal(run('observation', { id: 'original-router' }, 10).recordedAt, stamp(5));
  raw.entries[0].body.routerSeconds = 0;
  assert.throws(() => run('capture', raw, 10), { code: 'capture_reused' });
  assert.throws(() => run('capture', { ...raw, id: 'new' }, 10), { code: 'fact_reused' });
  assert.equal(run('verify', {}, 10).sequence, 2);
});

test('arrivals do not replace newer observations or cross town boundaries', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  run('capture', ready('east', 9), 10);
  run('capture', packet('older', [router('older-router', 3, { routerSeconds: 0 }),
    neighbor('older-neighbor', 3, { state: 'gone' })]), 11);
  const west = packet('west', [
    router('west-router', 6, { prefixes: [prefix({ prefix: secondary })] }),
    neighbor('west-neighbor', 6, { address: '2001:db8:20::20' }),
    heartbeat('west-heartbeat', 6),
  ], annex);
  run('capture', west, 12);
  const eastern = run('status', { scope: main }, 15);
  const western = run('status', { scope: annex }, 15);
  assert.equal(eastern.state, 'ready');
  assert.equal(western.state, 'ready');
  assert.deepEqual(eastern.defaultRoutes[0].evidence, ['east-router']);
  assert.deepEqual(western.defaultRoutes[0].evidence, ['west-router']);
  assert.equal(eastern.advertised[0].prefix, primary);
  assert.equal(western.advertised[0].prefix, secondary);
  assert.equal(run('observation', { id: 'older-router' }, 15).capturedAt, stamp(3));
});

test('different views of history may allow or exclude late-known evidence', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  run('capture', ready('arrival', 3), 9);
  const actual = run('status', { scope: main, reference: stamp(6) }, 11);
  const reconsidered = run('status', { scope: main, reference: stamp(6), knownAt: stamp(11) }, 11);
  assert.equal(actual.state, 'unobserved');
  assert.equal(actual.knownAt, stamp(6));
  assert.equal(reconsidered.state, 'ready');
  assert.equal(reconsidered.reference, stamp(6));
  assert.equal(reconsidered.knownAt, stamp(11));
  assert.equal(run('status', { scope: main, reference: stamp(9) }, 11).state, 'ready');
  assert.throws(() => run('status', { scope: main, reference: stamp(12) }, 11), { code: 'future_query' });
});

test('equal-time conflicts stay visible until new coherent facts arrive', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  run('capture', ready('original', 10), 10);
  run('capture', packet('replica', [router('replica-router', 10, {}, { collector: 'reviewer' })]), 12);
  const current = run('status', { scope: main }, 12);
  assert.equal(current.state, 'ready');
  assert.deepEqual(current.defaultRoutes[0].evidence, ['original-router', 'replica-router']);
  run('capture', packet('opposing', [router('competing', 10, { routerSeconds: 0 })]), 13);
  const conflict = run('status', { scope: main }, 13);
  assert.equal(conflict.state, 'blocked');
  assert.ok(conflict.findings.some(({ code }) => code === 'route_conflict'));
  assert.deepEqual(conflict.defaultRoutes[0].evidence, ['competing', 'original-router', 'replica-router']);
  assert.equal(run('status', { scope: main, reference: stamp(12) }, 13).state, 'ready');
  run('capture', packet('refresh', [router('refresh-router', 15)]), 15);
  assert.equal(run('status', { scope: main }, 16).state, 'ready');
});

test('covering heartbeat is distinct from usable prefixes and default-route withdrawal', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  run('capture', ready('good', 2), 2);
  run('capture', packet('withdrawal', [router('withdrawn-route', 12, { routerSeconds: 0, prefixes: [] })]), 12);
  const view = run('status', { scope: main }, 13);
  assert.equal(view.collection.kind, 'observed');
  assert.equal(view.state, 'incomplete');
  assert.equal(view.defaultRoutes[0].kind, 'withdrawn');
  assert.equal(view.advertised[0].kind, 'preferred');
  assert.equal(view.neighbors[0].kind, 'valid');
  assert.deepEqual(view.gaps, [{ code: 'no_default_route', key: 'counter' }]);
  const gap = run('status', { scope: main }, 47);
  assert.equal(gap.state, 'unobserved');
  assert.equal(gap.collection.heartbeat[0].kind, 'stale');
  assert.equal(gap.defaultRoutes[0].kind, 'withdrawn');
});

test('preferred and valid lifetimes diverge and affect required neighbors independently', (t) => {
  const { run } = workspace(t);
  run('initial', policy(), 0);
  run('capture', ready('good', 1), 3);
  const changes = [
    router('short-prefix', 7, { routerSeconds: 70, prefixes: [prefix({ preferredSeconds: 5, validSeconds: 18 })] }),
    heartbeat('new-beat', 8),
  ];
  run('capture', packet('changes', changes), 9);
  assert.equal(run('status', { scope: main }, 11).state, 'ready');
  const deprecated = run('status', { scope: main }, 12);
  assert.equal(deprecated.advertised[0].kind, 'deprecated');
  assert.equal(deprecated.neighbors[0].kind, 'valid');
  assert.equal(deprecated.state, 'incomplete');
  const expired = run('status', { scope: main }, 25);
  assert.equal(expired.advertised[0].kind, 'expired');
  assert.equal(expired.neighbors[0].kind, 'prefix_unavailable');
  assert.deepEqual(expired.gaps.map(({ code }) => code), ['required_prefix:expired', 'required_neighbor:prefix_unavailable']);
});

test('anchored replay notices changed projection even if operations are intact', (t) => {
  const { run, path } = workspace(t);
  run('initial', policy(), 0);
  run('capture', ready('recorded', 1), 2);
  const ok = run('verify', {}, 3);
  const anchor = { sequence: ok.sequence, digest: ok.digest };
  assert.equal(ok.facts, 3);
  assert.deepEqual(run('audit', { anchor }, 3).head, anchor);
  assert.throws(() => run('verify', { anchor: { ...anchor, digest: '2'.repeat(64) } }, 3), { code: 'anchor_mismatch' });
  const exchange = new DatabaseSync(path);
  try {
    exchange.prepare("UPDATE facts SET expires=expires-1 WHERE id='recorded-router'").run();
    assert.throws(() => run('verify', { anchor }, 4), { code: 'different_projection' });
    exchange.prepare("UPDATE operations SET body=json_set(body,'$.digest','bad') WHERE seq=2").run();
    assert.throws(() => run('verify', {}, 4), { code: 'corrupt_journal' });
  } finally {
    exchange.close();
  }
});

function cli(db, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'bin/townlink.mjs',
      '--db', db, '--at', stamp(2), 'capture']);
    let output = '';
    let error = '';
    child.stdout.on('data', (part) => { output += part; });
    child.stderr.on('data', (part) => { error += part; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, output, error }));
    child.stdin.end(JSON.stringify(input));
  });
}

test('two concurrent CLI writers share a single idempotent capture outcome', async (t) => {
  const { run, path } = workspace(t);
  run('initial', policy(), 0);
  const input = ready('same', 1);
  const results = await Promise.all([cli(path, input), cli(path, input)]);
  assert.deepEqual(results.map(({ status }) => status), [0, 0], JSON.stringify(results));
  const events = results.map(({ output }) => JSON.parse(output));
  assert.deepEqual(events.map(({ duplicate }) => duplicate).sort(), [false, true]);
  assert.deepEqual(events.map(({ sequence }) => sequence), [2, 2]);
  assert.equal(run('verify', {}, 3).facts, 3);
  assert.equal(run('status', { scope: main }, 3).neighbors[0].address, terminal);
});
