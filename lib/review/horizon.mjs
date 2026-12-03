import { check, compare, hour, instant, iso, shape } from '../input.mjs';
import { policyAt } from '../registry/captures.mjs';
import { evaluateSegment } from '../reducer/readiness.mjs';
import { getBinding, parseScope, scopeKey } from '../topology/policy.mjs';

function breakpoints(facts, binding, start, end, nextPolicy) {
  const boundaries = new Set([start, end]);
  const accept = (point) => {
    if (start < point && point < end) boundaries.add(point);
  };
  if (nextPolicy) accept(nextPolicy);
  for (const record of facts) {
    const { item, evidenceUntil } = record;
    accept(evidenceUntil);
    if (item.kind === 'heartbeat') accept(item.captured + binding.heartbeatSeconds * 1000);
    if (item.kind === 'advertisement') {
      accept(item.captured + item.body.routerSeconds * 1000);
      for (const prefix of item.body.prefixes) {
        accept(item.captured + prefix.validSeconds * 1000);
        accept(item.captured + prefix.preferredSeconds * 1000);
      }
    }
  }
  check(boundaries.size <= 600, 'forecast_limit', '时间窗口内的变化过多，请缩短预测区间');
  return [...boundaries].sort((a, b) => a - b);
}

function summarize(report) {
  return {
    state: report.state,
    coverage: report.collection.kind,
    routes: report.defaultRoutes.filter(({ kind }) => kind === 'active').map(({ router }) => router),
    findings: report.findings.map(({ code, key }) => ({ code, key })),
    gaps: report.gaps,
  };
}

export function horizon(db, raw, at) {
  shape(raw, 'horizon', ['scope', 'end'], ['start']);
  const scope = parseScope(raw.scope);
  const start = Object.hasOwn(raw, 'start') ? instant(raw.start) : at;
  const end = instant(raw.end);
  check(at <= start && start < end && end - at <= 24 * hour, 'forecast_bounds', '预测限于当前起二十四小时');
  const policy = policyAt(db, at, at);
  const binding = getBinding(policy, scope);
  const scheduled = db.nextPolicy(at, at);
  const cutoff = scheduled?.starts;
  const available = db.facts(scopeKey(scope), policy.id, at, at);
  const points = breakpoints(available, binding, start, end, cutoff);
  const spans = [];
  let prior = null;
  for (let index = 0; index < points.length - 1; index++) {
    const from = points[index];
    const afterActivation = cutoff !== undefined && from >= cutoff;
    const state = afterActivation
      ? { state: 'new_policy_requires_evidence', policy: scheduled.id }
      : { ...summarize(evaluateSegment(binding, available, from)), policy: policy.id };
    const signature = JSON.stringify(state);
    const until = iso(points[index + 1]);
    if (prior === signature) spans.at(-1).until = until;
    else {
      spans.push({ from: iso(from), until, ...state });
      prior = signature;
    }
  }
  const transition = spans.find((part) => part.state !== 'ready');
  return {
    scope, evidenceAsOf: iso(at), firstUnconfirmed: transition?.from ?? null,
    scheduledPolicy: scheduled ? { id: scheduled.id, effective: iso(scheduled.starts) } : null,
    spans,
  };
}

function bySite(left, right) {
  return compare(scopeKey(left.scope), scopeKey(right.scope));
}

export function readinessHorizon(db, raw, at) {
  shape(raw, 'district-horizon', ['end'], ['start', 'site']);
  const policy = policyAt(db, at, at);
  const results = [];
  if (Object.hasOwn(raw, 'site')) {
    check(typeof raw.site === 'string' && [...policy.bindings.values()].some(({ scope }) => scope.site === raw.site),
      'unknown_site', '没有符合的服务点');
  }
  for (const { scope } of policy.bindings.values()) {
    if (raw.site && scope.site !== raw.site) continue;
    const result = horizon(db, { scope, end: raw.end, ...(raw.start === undefined ? {} : { start: raw.start }) }, at);
    results.push({
      scope, confirmedThrough: result.firstUnconfirmed ?? raw.end, firstUnconfirmed: result.firstUnconfirmed,
      reason: result.spans.find(({ state }) => state !== 'ready')?.state ?? null,
    });
  }
  results.sort((left, right) => compare(left.confirmedThrough, right.confirmedThrough) || bySite(left, right));
  return { evidenceAsOf: iso(at), earliestGap: results[0]?.firstUnconfirmed ?? null, results };
}
