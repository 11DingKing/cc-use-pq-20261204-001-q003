import { compare, hash } from '../input.mjs';
import { network } from '../ipv6/address.mjs';
import { permitsPrefix, generationCovers, covers } from '../topology/delegations.mjs';

export function collect(index, key, event, value) {
  const known = index.get(key);
  const entry = { event, value };
  if (!known || known[0].event.item.captured < event.item.captured) {
    index.set(key, [entry]);
  } else if (known[0].event.item.captured === event.item.captured) {
    known.push(entry);
  }
}

export function describe(records, when) {
  const evidence = records.map(({ event }) => event.item.id).sort(compare);
  const variants = new Set(records.map(({ value }) => hash(value)));
  if (variants.size > 1) return { kind: 'conflict', evidence };
  const expiration = Math.min(...records.map(({ event }) => event.evidenceUntil));
  if (expiration <= when) return { kind: 'stale', evidence };
  return {
    kind: 'current', evidence, expiration,
    captured: records[0].event.item.captured,
    value: records[0].value,
  };
}

export function issue(code, key, entry) {
  return { code, key, evidence: entry.evidence };
}

// 已被拆成子范围发放的前缀，其通告只有在（采集时刻覆盖该前缀的）发放代次
// 当前仍有效时才计入。旧代次的晚到通告，以及发放结束或父委派收回后补交的
// 通告，都改用 unbacked 记录，保留为待补资料而不是当前依据。
export function eventIndex(events, binding, permits = null, at = null) {
  const routes = new Map();
  const prefixes = new Map();
  const neighbors = new Map();
  const heartbeats = new Map();
  const unsafe = new Map();
  const unbacked = new Map();
  const approvedRouters = new Set(binding.routers.map(({ id }) => id));
  for (const event of events) {
    const { item, assessment } = event;
    const { kind, body } = item;
    if (kind === 'heartbeat') {
      collect(heartbeats, item.collector + '/' + item.port, event, body);
      continue;
    }
    if (kind === 'neighbor') {
      collect(neighbors, body.address, event, { body, port: item.port, assessment });
      continue;
    }
    const sender = item.port + '/' + body.source + '/' + body.mac;
    collect(unsafe, sender, event, { assessment });
    if (assessment.violations.length || !approvedRouters.has(assessment.router)) continue;
    collect(routes, assessment.router, event, { seconds: body.routerSeconds, preference: body.preference });
    for (const prefix of body.prefixes) {
      // 通告范围也要落在政策允许的前缀之内；受发放管理的子范围单独判断。
      const rule = binding.prefixes.find(({ subnet }) => covers(subnet, network(prefix.prefix)));
      if (!rule) continue;
      const ruleManaged = permits ? permitsPrefix(permits, rule.cidr, at) : null;
      if (ruleManaged?.state === 'lapsed') {
        collect(unbacked, prefix.prefix + '/' + item.id, event, { prefix: prefix.prefix, reason: ruleManaged.reason });
        continue;
      }
      const gate = permits ? permitsPrefix(permits, prefix.prefix, at) : null;
      if (gate?.state === 'lapsed') {
        collect(unbacked, prefix.prefix + '/' + item.id, event, { prefix: prefix.prefix, reason: gate.reason });
        continue;
      }
      if (gate?.state === 'active' && (!generationCovers(permits, rule.cidr, item.captured) ||
        !generationCovers(permits, prefix.prefix, item.captured))) {
        collect(unbacked, prefix.prefix + '/' + item.id, event, { prefix: prefix.prefix, reason: 'superseded' });
        continue;
      }
      collect(prefixes, assessment.router + '/' + prefix.prefix, event, prefix);
    }
  }
  return { routes, prefixes, neighbors, heartbeats, unsafe, unbacked };
}
