import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execute } from '../lib/service.mjs';
import { at, heartbeat, main, packet, policy, prefix, ready, router, stamp } from '../examples/lab.mjs';

const folder = mkdtempSync(join(tmpdir(), 'townlink-permits-'));
const path = join(folder, 'permits.sqlite');
const run = (command, body, second) => execute(path, command, body, at(second));
const show = (label, value) => console.log(label, JSON.stringify(value));

try {
  run('initial', policy(), 0);
  // 县里给东镇两级范围：父 2001:db8:10::/64，车 A、车 B 各拿一半。
  run('delegation', { id: 'county-east', operator: 'clerk', site: 'town-east',
    cidr: '2001:db8:10::/64', activeFrom: stamp(0) }, 1);
  const first = run('allocation', { id: 'van-a', operator: 'clerk', site: 'town-east', segment: 'counter',
    vehicle: 'van-a', delegation: 'county-east', cidr: '2001:db8:10::/65', activeFrom: stamp(1) }, 2);
  show('van-a', first);
  const second = run('allocation', { id: 'van-b', operator: 'clerk', site: 'town-east', segment: 'counter',
    vehicle: 'van-b', delegation: 'county-east', cidr: '2001:db8:10:0:8000::/65', activeFrom: stamp(1) }, 3);
  show('van-b', second);
  const overlap = { id: 'van-c', operator: 'clerk', site: 'town-east', segment: 'counter', vehicle: 'van-c',
    delegation: 'county-east', cidr: '2001:db8:10::/66', activeFrom: stamp(1) };
  try { run('allocation', overlap, 4); } catch (error) { show('overlap', error.code); }

  show('permits', run('permits', main, 5));
  run('capture', packet('east-ready', [router('east-router', 2, { prefixes: [prefix({ prefix: '2001:db8:10::/65' })] }), heartbeat('east-beat', 2)], main), 6);
  const configured = run('status', { scope: main }, 6);
  show('status-configured', { state: configured.state,
    prefix: configured.advertised.map(({ kind, permit }) => ({ kind, permit })) });

  // 县里缩短父委派，随后车上才补交更晚采集的通告。
  show('close', run('delegation-close', { id: 'county-east', operator: 'clerk',
    effectiveAt: stamp(8), note: '县里收回' }, 8));
  show('permits-after-close', run('permits', main, 9));
  run('capture', packet('late', [router('late-router', 10, { prefixes: [prefix({ prefix: '2001:db8:10::/65' })] })], main), 10);
  const late = run('status', { scope: main }, 10);
  show('late-status', { state: late.state, prefix: late.advertised.map(({ kind, permit }) => ({ kind, permit })),
    unbacked: late.unbacked });
  try { run('capture', ready('west', 11), 11); } catch (error) { show('west', error.code); }
  run('delegation', { id: 'county-west', operator: 'clerk', site: 'town-west',
    cidr: '2001:db8:20::/64', activeFrom: stamp(0) }, 12);
  run('allocation', { id: 'van-w', operator: 'clerk', site: 'town-west', segment: 'counter', vehicle: 'van-w',
    delegation: 'county-west', cidr: '2001:db8:20::/64', activeFrom: stamp(1) }, 13);
  show('west-status', run('status', { scope: { site: 'town-west', segment: 'counter' } }, 14).state);
  show('verify', run('verify', {}, 15));
} finally {
  rmSync(folder, { recursive: true, force: true });
}
export default 0;
