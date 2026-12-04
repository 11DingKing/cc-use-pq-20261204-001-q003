import { check, code, compare, day, instant, iso, shape } from '../input.mjs';
import { evaluateSegment, stableDecision } from '../reducer/readiness.mjs';
import { getBinding, parseScope, scopeKey } from '../topology/policy.mjs';
import { loadLedger, scopeView } from '../topology/delegations.mjs';
import { policyAt } from '../registry/captures.mjs';

export function compose(db, policy, scope, reference, known = reference) {
  const binding = getBinding(policy, scope);
  const facts = db.facts(scopeKey(scope), policy.id, reference, known);
  const permits = scopeView(loadLedger(db, known), scope, known);
  return {
    ...evaluateSegment(binding, facts, reference, permits),
    policy: policy.id, reference: iso(reference), knownAt: iso(known),
  };
}

function timeQuery(raw, now) {
  const reference = Object.hasOwn(raw, 'reference') ? instant(raw.reference) : now;
  const known = Object.hasOwn(raw, 'knownAt') ? instant(raw.knownAt) : reference;
  check(reference <= now && known <= now, 'future_query', '不能引用未来状态或材料');
  return { reference, known };
}

export function readiness(db, raw, now) {
  shape(raw, 'readiness', ['scope'], ['reference', 'knownAt']);
  const scope = parseScope(raw.scope);
  const { reference, known } = timeQuery(raw, now);
  return compose(db, policyAt(db, reference, known), scope, reference, known);
}

export function regional(db, raw, now) {
  shape(raw, 'regional', [], ['site', 'reference', 'knownAt']);
  const site = Object.hasOwn(raw, 'site') ? code(raw.site, 'site') : null;
  const { reference, known } = timeQuery(raw, now);
  const policy = policyAt(db, reference, known);
  const scopes = [...policy.bindings.entries()].sort(([a], [b]) => compare(a, b))
    .map(([, { scope }]) => scope).filter((scope) => !site || scope.site === site);
  check(scopes.length, 'unknown_site', '无匹配场站');
  const reports = scopes.map((scope) => compose(db, policy, scope, reference, known));
  const counts = { ready: 0, blocked: 0, incomplete: 0, unobserved: 0 };
  for (const report of reports) counts[report.state]++;
  return { policy: policy.id, reference: iso(reference), knownAt: iso(known), counts, reports };
}

function checkpoint(db, scope, time) {
  const raw = db.policyAt(time, time);
  if (!raw) return { policy: null, state: 'not_registered' };
  const policy = policyAt(db, time, time);
  if (!policy.bindings.has(scopeKey(scope))) return { policy: policy.id, state: 'not_registered' };
  const report = compose(db, policy, scope, time);
  return { policy: policy.id, ...stableDecision(report) };
}

function coverageBoundaries(db, scope, first, last, facts) {
  const periods = [first, ...db.policyChanges(first, last), last];
  const values = [];
  for (let index = 0; index < periods.length - 1; index++) {
    const from = periods[index];
    const to = periods[index + 1];
    if (!db.policyAt(from, from)) continue;
    const binding = policyAt(db, from, from).bindings.get(scope);
    if (!binding) continue;
    for (const event of facts) {
      if (event.body.item.kind !== 'heartbeat') continue;
      const expires = event.captured + binding.heartbeatSeconds * 1000;
      if (expires > from && expires < to) values.push(expires);
    }
  }
  return values;
}

export function timeline(db, raw, now) {
  shape(raw, 'timeline', ['scope', 'start', 'end']);
  const scope = parseScope(raw.scope);
  const first = instant(raw.start);
  const last = instant(raw.end);
  check(last > first && last - first <= 7 * day && last <= now, 'history_bounds',
    '区间应为已发生的七日以内范围');
  const points = new Set([first, last, ...db.policyChanges(first, last)]);
  const key = scopeKey(scope);
  const facts = db.factTimes(key, first, last);
  check(facts.length <= 3000, 'history_limit', '观察量过多，请缩短复查时间');
  for (const event of facts) {
    const { item } = event.body;
    const values = [event.recorded, event.expires];
    if (item.kind === 'advertisement') {
      values.push(item.captured + item.body.routerSeconds * 1000);
      for (const prefix of item.body.prefixes) {
        values.push(item.captured + prefix.validSeconds * 1000, item.captured + prefix.preferredSeconds * 1000);
      }
    }
    for (const value of values) {
      if (first < value && value < last) points.add(value);
    }
  }
  for (const value of coverageBoundaries(db, key, first, last, facts)) points.add(value);
  check(points.size <= 1500, 'history_limit', '状态变化过密，请缩短复查时间');
  const sorted = [...points].sort((a, b) => a - b);
  const periods = [];
  for (let index = 0; index < sorted.length - 1; index++) {
    const decision = checkpoint(db, scope, sorted[index]);
    const end = iso(sorted[index + 1]);
    const previous = periods.at(-1);
    if (previous && JSON.stringify(previous.decision) === JSON.stringify(decision)) previous.end = end;
    else periods.push({ start: iso(sorted[index]), end, decision });
  }
  return { scope, periods };
}
