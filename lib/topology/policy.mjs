import { boolean, check, code, compare, hash, idKey, instant, integer, items, shape } from '../input.mjs';
import { linkLocal, mac, network, overlaps, stationAddress } from '../ipv6/address.mjs';

export const scopeKey = ({ site, segment }) => site + '/' + segment;

function loadPrefix(raw, field) {
  shape(raw, field, ['cidr', 'autonomous', 'required']);
  const subnet = network(raw.cidr, field + '.cidr');
  stationAddress(raw.cidr.split('/')[0], field);
  const autonomous = boolean(raw.autonomous, field + '.autonomous');
  check(subnet.length >= 16 && (!autonomous || subnet.length === 64), 'invalid_segment_prefix',
    field + ' 自动配置前缀必须为 /64，其他前缀不可宽于 /16');
  const required = boolean(raw.required, field + '.required');
  return { cidr: subnet.key, autonomous, required, subnet };
}

function router(raw, field) {
  shape(raw, field, ['id', 'port', 'address', 'mac', 'default', 'prefixes']);
  return {
    id: code(raw.id, field + '.id'),
    port: code(raw.port, field + '.port'),
    address: linkLocal(raw.address, field + '.address'),
    mac: mac(raw.mac, field + '.mac'),
    default: boolean(raw.default, field + '.default'),
    prefixes: items(raw.prefixes, field + '.prefixes', (value, name) => network(value, name).key, { min: 0 }),
  };
}

function collector(raw, field) {
  shape(raw, field, ['id', 'ports', 'kinds', 'maxAgeSeconds']);
  return {
    id: code(raw.id, field + '.id'),
    ports: items(raw.ports, field + '.ports', code),
    kinds: items(raw.kinds, field + '.kinds', (kind) => {
      check(['advertisement', 'neighbor', 'heartbeat'].includes(kind), 'invalid_kind', '采集类型无效');
      return kind;
    }),
    maxAgeSeconds: integer(raw.maxAgeSeconds, 5, 86400, field + '.maxAgeSeconds'),
  };
}

function neighbor(raw, field) {
  shape(raw, field, ['id', 'port', 'address', 'mac', 'required']);
  return {
    id: code(raw.id, field + '.id'), port: code(raw.port, field + '.port'),
    address: stationAddress(raw.address, field + '.address'), mac: mac(raw.mac, field + '.mac'),
    required: boolean(raw.required, field + '.required'),
  };
}

function segment(raw, field) {
  shape(raw, field, ['id', 'prefixes', 'routers', 'collectors', 'neighbors', 'heartbeatSeconds', 'requireDefault']);
  const prefixes = items(raw.prefixes, field + '.prefixes', loadPrefix, { key: (item) => item.cidr, max: 24 });
  const routers = items(raw.routers, field + '.routers', router, { key: idKey, max: 16 });
  const collectors = items(raw.collectors, field + '.collectors', collector, { key: idKey, max: 24 });
  const neighbors = items(raw.neighbors, field + '.neighbors', neighbor, { key: idKey, max: 48, min: 0 });
  const preset = new Map(prefixes.map((item) => [item.cidr, item]));
  for (const first of prefixes) {
    check(!prefixes.some((second) => first !== second && overlaps(first.subnet, second.subnet)), 'overlapping_prefix',
      field + ' 登记了重叠前缀');
    check(!first.required || routers.some((entry) => entry.prefixes.includes(first.cidr)),
      'missing_prefix_owner', first.cidr + ' 无可证明的发布路由器');
  }
  check(new Set(routers.map((item) => item.port + '/' + item.address)).size === routers.length, 'duplicate_router',
    '同一个端口和路径地址不能登记多个路由器');
  check(new Set(neighbors.map((item) => item.address)).size === neighbors.length, 'duplicate_neighbor',
    '同一网段不能重复登记邻居地址');
  for (const peer of routers) {
    check(peer.prefixes.every((key) => preset.has(key)), 'unknown_prefix', '路由器引用未登记的本段前缀');
    check(collectors.some((item) => item.ports.includes(peer.port) && item.kinds.includes('advertisement')),
      'unobserved_router', '路由器端口没有登记通告采集权限');
  }
  for (const device of neighbors) {
    check(prefixes.some(({ subnet }) => (networkMembership(subnet, device.address))), 'neighbor_outside',
      '邻居地址不属于本站登记前缀');
    check(collectors.some((item) => item.ports.includes(device.port) && item.kinds.includes('neighbor')),
      'unobserved_neighbor', '邻居端口没有登记对应采集权限');
  }
  const requireDefault = boolean(raw.requireDefault, field + '.requireDefault');
  check(!requireDefault || routers.some((entry) => entry.default), 'no_default_router', '需要登记可提供默认路由的设备');
  check(collectors.some((entry) => entry.kinds.includes('heartbeat')), 'no_heartbeat', '网段至少登记一个状态采集口');
  return {
    id: code(raw.id, field + '.id'), prefixes, routers, collectors, neighbors, requireDefault,
    heartbeatSeconds: integer(raw.heartbeatSeconds, 5, 86400, field + '.heartbeatSeconds'),
  };
}

function networkMembership(subnet, host) {
  return overlaps(subnet, network(host + '/128'));
}

function site(raw, field) {
  shape(raw, field, ['id', 'segments']);
  return {
    id: code(raw.id, field + '.id'),
    segments: items(raw.segments, field + '.segments', segment, { key: idKey, max: 48 }),
  };
}

export function buildPolicy(raw) {
  shape(raw, 'policy', ['id', 'activeFrom', 'sites']);
  const id = code(raw.id, 'policy.id');
  const starts = instant(raw.activeFrom, 'activeFrom');
  const sites = items(raw.sites, 'policy.sites', site, { key: idKey, max: 48 });
  const bindings = new Map();
  for (const town of sites) {
    for (const current of town.segments) {
      const scope = { site: town.id, segment: current.id };
      const key = scopeKey(scope);
      bindings.set(key, { ...current, scope });
    }
  }
  return { id, starts, raw, digest: hash(raw), bindings };
}

export function parseScope(raw) {
  shape(raw, 'scope', ['site', 'segment']);
  code(raw.site, 'scope.site');
  code(raw.segment, 'scope.segment');
  return raw;
}

export function getBinding(policy, scope) {
  const binding = policy.bindings.get(scopeKey(scope));
  check(binding, 'unknown_scope', '未登记此服务点和网段');
  return binding;
}

export function compareScopes(left, right) {
  const keys = new Set([...left.bindings.keys(), ...right.bindings.keys()]);
  return [...keys].sort(compare).map((key) => {
    const before = left.bindings.get(key);
    const after = right.bindings.get(key);
    if (!before) return { scope: after.scope, kind: 'added' };
    if (!after) return { scope: before.scope, kind: 'removed' };
    const stableBinding = (record) => ({
      ...record,
      prefixes: record.prefixes.map(({ subnet, ...prefix }) => prefix),
    });
    return {
      scope: before.scope,
      kind: hash(stableBinding(before)) === hash(stableBinding(after)) ? 'unchanged' : 'changed',
    };
  });
}
