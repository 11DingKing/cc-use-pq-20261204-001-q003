import { check, choose, code, iso, shape, words } from '../input.mjs';
import { policyAt } from '../registry/captures.mjs';
import { parseScope, scopeKey } from '../topology/policy.mjs';
import { compose } from './views.mjs';

function latestReport(db, scope, at) {
  return compose(db, policyAt(db, at, at), scope, at);
}

export function openIncident(db, raw, at) {
  shape(raw, 'incident', ['id', 'scope', 'code', 'key', 'owner', 'operator']);
  code(raw.id, 'incident.id');
  code(raw.owner, 'incident.owner');
  code(raw.operator, 'incident.operator');
  const scope = parseScope(raw.scope);
  words(raw.code, 'incident.code');
  words(raw.key, 'incident.key');
  check(!db.operation('incident', raw.id), 'incident_exists', '事件编号已存在');
  const report = latestReport(db, scope, at);
  const issue = report.findings.find((item) => item.code === raw.code && item.key === raw.key);
  check(issue, 'no_active_finding', '当前没有对应的明确发现');
  for (let cursor = 0, events; (events = db.list('incident', cursor, 200)).length;) {
    cursor = events.at(-1).seq;
    const previous = events.find((event) => {
      const draft = event.body.raw;
      return draft.code === raw.code && draft.key === raw.key && scopeKey(draft.scope) === scopeKey(scope) &&
        !db.operation('incident-resolve', draft.id);
    });
    check(!previous, 'incident_open', '同一问题已有未结事件');
  }
  const row = db.append('incident', raw.id, at, { raw, policy: report.policy, issue });
  return { sequence: row.seq, id: raw.id, issue };
}

function sources(report) {
  const ids = new Set();
  for (const route of report.defaultRoutes) if (route.kind === 'active') route.evidence.forEach((id) => ids.add(id));
  for (const prefix of report.advertised) {
    prefix.candidates.filter(({ kind }) => kind === 'preferred' || kind === 'deprecated')
      .forEach(({ evidence }) => evidence.forEach((id) => ids.add(id)));
  }
  for (const neighbor of report.neighbors) if (neighbor.kind === 'valid') neighbor.evidence.forEach((id) => ids.add(id));
  return [...ids].sort();
}

export function resolveIncident(db, raw, at) {
  shape(raw, 'resolution', ['id', 'operator', 'decision', 'note']);
  code(raw.id, 'resolution.id');
  code(raw.operator, 'resolution.operator');
  choose(raw.decision, ['recovered', 'closed'], 'resolution.decision');
  words(raw.note, 'resolution.note');
  const original = db.operation('incident', raw.id);
  check(original && !db.operation('incident-resolve', raw.id), 'incident_unavailable', '没有待处理事件');
  check(original.body.raw.owner === raw.operator, 'wrong_owner', '仅指定责任人可办理结论');
  let evidence = [];
  let policy = original.body.policy;
  if (raw.decision === 'recovered') {
    const report = latestReport(db, original.body.raw.scope, at);
    evidence = sources(report).filter((id) => db.factById(id).captured > original.at);
    check(report.state === 'ready' && evidence.length, 'recovery_missing', '现行网段未恢复或缺少事件后采集的可用证据');
    policy = report.policy;
  }
  const outcome = { raw, evidence, policy, original: original.seq };
  const row = db.append('incident-resolve', raw.id, at, outcome);
  return { sequence: row.seq, id: raw.id, decision: raw.decision, evidence, policy };
}

export function incidentStatus(db, id) {
  code(id, 'incident.id');
  const original = db.operation('incident', id);
  check(original, 'missing_incident', '未找到事件');
  const closed = db.operation('incident-resolve', id);
  return {
    id, openedAt: iso(original.at), opening: original.body,
    status: closed?.body.raw.decision ?? 'open',
    resolution: closed ? { at: iso(closed.at), ...closed.body } : null,
  };
}
