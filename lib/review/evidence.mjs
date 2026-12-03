import { check, choose, code, hour, instant, integer, iso, shape } from '../input.mjs';
import { parseScope, scopeKey } from '../topology/policy.mjs';
import { policyAt } from '../registry/captures.mjs';
import { compose } from './views.mjs';

export function evidencePage(db, raw, at) {
  shape(raw, 'evidence', ['scope', 'from', 'to'], ['reference', 'policy', 'kind', 'collector', 'after', 'limit']);
  const scope = parseScope(raw.scope);
  const from = instant(raw.from, 'from');
  const to = instant(raw.to, 'to');
  const pinned = Object.hasOwn(raw, 'reference') ? instant(raw.reference, 'reference') : at;
  check(from < to && to - from <= 48 * hour && to <= at && pinned <= at,
    'evidence_bounds', '只支持已发生的四十八小时内查询区间');
  const filters = {
    scope: scopeKey(scope), from, to, known: pinned,
    after: Object.hasOwn(raw, 'after') ? code(raw.after, 'evidence.after') : '',
    limit: integer(raw.limit ?? 50, 1, 200, 'evidence.limit'),
    collector: Object.hasOwn(raw, 'collector') ? code(raw.collector, 'collector') : null,
    kind: Object.hasOwn(raw, 'kind') ? choose(raw.kind, ['advertisement', 'neighbor', 'heartbeat'], 'kind') : null,
    policy: Object.hasOwn(raw, 'policy') ? code(raw.policy, 'policy') : null,
  };
  if (filters.policy) check(db.policyExists(filters.policy), 'unknown_policy', '未登记指定政策');
  const known = policyAt(db, pinned, pinned);
  check(known.bindings.has(filters.scope) || db.scopeExists(filters.scope, pinned), 'unknown_scope', '查询范围没有此网段');
  const records = db.factsPage(filters);
  const page = records.slice(0, filters.limit).map((row) => ({
    id: row.id, capturedAt: iso(row.captured), recordedAt: iso(row.recorded),
    evidenceUntil: iso(row.expires), policy: row.policy, kind: row.body.item.kind,
    collector: row.body.item.collector, port: row.body.item.port, assessment: row.body.assessment,
  }));
  return { scope, reference: iso(pinned), next: records.length > filters.limit ? page.at(-1).id : null, page };
}

function collectRefs(report) {
  const roles = {};
  const track = (role, evidence) => {
    for (const id of evidence) {
      if (!Object.hasOwn(roles, id)) roles[id] = [];
      if (!roles[id].includes(role)) roles[id].push(role);
    }
  };
  for (const heartbeat of report.collection.heartbeat) track('coverage:' + heartbeat.kind, heartbeat.evidence);
  for (const route of report.defaultRoutes) track('router:' + route.kind, route.evidence);
  for (const prefix of report.advertised) {
    for (const contributor of prefix.candidates) track('prefix:' + contributor.kind, contributor.evidence);
  }
  for (const neighbor of report.neighbors) track('neighbor:' + neighbor.kind, neighbor.evidence);
  for (const finding of report.findings) track('finding:' + finding.code, finding.evidence);
  return roles;
}

export function reasoning(db, raw, at) {
  shape(raw, 'reasoning', ['scope'], ['reference', 'knownAt']);
  const scope = parseScope(raw.scope);
  const reference = raw.reference === undefined ? at : instant(raw.reference);
  const known = raw.knownAt === undefined ? reference : instant(raw.knownAt);
  check(reference <= at && known <= at, 'future_query', '不能引用未来状态或材料');
  const policy = policyAt(db, reference, known);
  const report = compose(db, policy, scope, reference, known);
  const roles = collectRefs(report);
  const entries = Object.keys(roles).sort().map((id) => {
    const saved = db.factById(id);
    return {
      id, roles: roles[id].sort(), capture: iso(saved.captured), recorded: iso(saved.recorded),
      collector: saved.body.item.collector, port: saved.body.item.port, policy: saved.policy,
    };
  });
  return { state: report.state, scope, reference: iso(reference), knownAt: iso(known), gaps: report.gaps, entries };
}
