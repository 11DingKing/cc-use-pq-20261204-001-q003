import { check, code, compare, instant, iso, shape } from '../input.mjs';
import { policyAt } from '../registry/captures.mjs';
import { scopeKey } from './policy.mjs';

export function inventory(db, raw, now) {
  shape(raw, 'inventory', [], ['site', 'reference', 'includeScheduled']);
  const site = Object.hasOwn(raw, 'site') ? code(raw.site, 'site') : null;
  const at = Object.hasOwn(raw, 'reference') ? instant(raw.reference) : now;
  check(at <= now, 'future_query', '只能查询已经登记的资料');
  const policy = policyAt(db, at, at);
  const groups = [...policy.bindings.values()].filter(({ scope }) => !site || scope.site === site)
    .sort((a, b) => compare(scopeKey(a.scope), scopeKey(b.scope)))
    .map(({ scope, prefixes, routers, neighbors, collectors, requireDefault }) => ({
      scope, requireDefault, prefixes: prefixes.map(({ subnet, ...prefix }) => prefix),
      routers, neighbors, collectors,
    }));
  check(groups.length > 0, 'unknown_site', '未登记该服务点');
  let next = null;
  if (Object.hasOwn(raw, 'includeScheduled')) {
    check(typeof raw.includeScheduled === 'boolean', 'invalid_boolean', 'includeScheduled 必须为布尔值');
    if (raw.includeScheduled) {
      const event = db.nextPolicy(at, at);
      if (event) next = { id: event.id, effective: iso(event.starts) };
    }
  }
  return { policy: policy.id, digest: policy.digest, activeFrom: iso(policy.starts), reference: iso(at), next, groups };
}
