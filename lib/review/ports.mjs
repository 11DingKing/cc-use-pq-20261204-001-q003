import { check, code, compare, instant, iso, shape } from '../input.mjs';
import { policyAt } from '../registry/captures.mjs';
import { getBinding, parseScope } from '../topology/policy.mjs';
import { compose } from './views.mjs';

function latestSeen(heartbeats, name) {
  const part = heartbeats.find(({ key }) => key === name);
  return part ? { state: part.kind, evidence: part.evidence, until: part.until ?? null } :
    { state: 'not_seen', evidence: [], until: null };
}

function onPort(binding, port, report) {
  const authorizedCollectors = binding.collectors.filter(({ ports }) => ports.includes(port));
  const heartbeat = authorizedCollectors
    .filter(({ kinds }) => kinds.includes('heartbeat'))
    .map(({ id }) => ({ id, ...latestSeen(report.collection.heartbeat, id + '/' + port) }));
  const expectedRouters = binding.routers.filter((router) => router.port === port);
  const expectedNeighbors = binding.neighbors.filter((neighbor) => neighbor.port === port);
  const routerInventory = expectedRouters.map(({ id, address, mac, prefixes, default: permitted }) => {
    const observed = report.defaultRoutes.find(({ router }) => router === id);
    return { id, address, mac, prefixes, default: permitted, state: observed?.kind ?? 'missing',
      evidence: observed?.evidence ?? [] };
  });
  const expectedNeighborsById = new Set(expectedNeighbors.map(({ id }) => id));
  return {
    port,
    sources: authorizedCollectors.map(({ id, kinds }) => ({ id, kinds })),
    heartbeat,
    routers: routerInventory,
    neighbors: report.neighbors.filter(({ neighbor }) => expectedNeighborsById.has(neighbor)),
    findings: report.findings.filter(({ key }) => key.startsWith(port + '/') ||
      expectedNeighbors.some(({ address }) => key === address) || expectedRouters.some(({ id }) => key === id)),
  };
}

export function ports(db, raw, now) {
  shape(raw, 'ports', ['scope'], ['port', 'reference']);
  const scope = parseScope(raw.scope);
  const selected = Object.hasOwn(raw, 'port') ? code(raw.port, 'port') : null;
  const at = Object.hasOwn(raw, 'reference') ? instant(raw.reference) : now;
  check(at <= now, 'future_query', '不能查看未来设备状态');
  const policy = policyAt(db, at, at);
  const binding = getBinding(policy, scope);
  const report = compose(db, policy, scope, at);
  const registered = new Set(binding.collectors.flatMap(({ ports }) => ports));
  if (selected) check(registered.has(selected), 'unknown_port', '该网段没有登记这个采集端口');
  const chosen = selected ? [selected] : [...registered].sort(compare);
  return { scope, policy: policy.id, reference: iso(at), ports: chosen.map((port) => onPort(binding, port, report)) };
}
