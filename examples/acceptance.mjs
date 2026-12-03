import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { annex, main, neighbor, packet, policy, ready, stamp, terminal, unknownMAC } from './lab.mjs';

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
  console.log(JSON.stringify({ initial: initial.state, detected: alert.state, recovered: resolution.decision,
    historicalStates: history.periods.length, verifiedOperations: verified.sequence }));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
