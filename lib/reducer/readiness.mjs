import { compare, iso } from '../input.mjs';
import { describe, eventIndex, issue } from './latest.mjs';

function observations(index, when) {
  return [...index].sort(([a], [b]) => compare(a, b))
    .map(([key, records]) => ({ key, detail: describe(records, when) }));
}

function currentFindings(index, instant) {
  const out = [];
  for (const { key, detail } of observations(index.unsafe, instant)) {
    if (detail.kind === 'conflict') {
      out.push(issue('router_assessment_conflict', key, detail));
      continue;
    }
    if (detail.kind === 'current') {
      for (const reason of detail.value.assessment.violations) out.push(issue(reason, key, detail));
    }
  }
  return out;
}

function coverage(index, binding, when) {
  const heartbeat = observations(index.heartbeats, when)
    .map(({ key, detail }) => {
      if (detail.kind !== 'current') return { key, kind: detail.kind, evidence: detail.evidence };
      const validThrough = Math.min(detail.expiration, detail.captured + 1000 * binding.heartbeatSeconds);
      const kind = !detail.value.healthy ? 'down' : validThrough <= when ? 'stale' : 'healthy';
      return { key, kind, evidence: detail.evidence, until: iso(validThrough) };
    });
  return { kind: heartbeat.some((item) => item.kind === 'healthy') ? 'observed' : 'gap', heartbeat };
}

const rank = { high: 0, medium: 1, low: 2 };

function routes(index, now) {
  const result = [];
  for (const { key, detail } of observations(index.routes, now)) {
    const base = { router: key, evidence: detail.evidence };
    if (detail.kind !== 'current') {
      result.push({ ...base, kind: detail.kind });
      continue;
    }
    const { seconds, preference } = detail.value;
    const expires = Math.min(detail.expiration, detail.captured + seconds * 1000);
    const kind = seconds === 0 ? 'withdrawn' : expires <= now ? 'expired' : 'active';
    result.push({ ...base, kind, preference, until: iso(expires) });
  }
  return result.sort((a, b) => ((rank[a.preference] ?? 3) - (rank[b.preference] ?? 3)) || compare(a.router, b.router));
}

function prefixState(records, instant) {
  const info = describe(records, instant);
  const base = { evidence: info.evidence };
  if (info.kind !== 'current') return { ...base, kind: info.kind };
  const { validSeconds, preferredSeconds } = info.value;
  const validUntil = Math.min(info.expiration, info.captured + validSeconds * 1000);
  const preferredUntil = Math.min(validUntil, info.captured + preferredSeconds * 1000);
  const kind = validSeconds === 0 ? 'withdrawn' : validUntil <= instant ? 'expired' :
    preferredUntil <= instant ? 'deprecated' : 'preferred';
  return { ...base, kind, validUntil: iso(validUntil), preferredUntil: iso(preferredUntil) };
}

function prefixes(index, binding, at) {
  const rows = [];
  for (const prefix of binding.prefixes) {
    const candidates = [];
    for (const router of binding.routers) {
      const records = index.prefixes.get(router.id + '/' + prefix.cidr);
      if (records) candidates.push({ router: router.id, ...prefixState(records, at) });
    }
    const order = ['conflict', 'preferred', 'deprecated', 'withdrawn', 'expired', 'stale'];
    const kind = order.find((kind) => candidates.some((entry) => entry.kind === kind)) ?? 'missing';
    rows.push({ prefix: prefix.cidr, required: prefix.required, kind, candidates });
  }
  return rows;
}

function neighborChecks(index, binding, at, prefixResults) {
  const out = [];
  const addresses = new Set([...binding.neighbors.map(({ address }) => address), ...index.neighbors.keys()]);
  for (const address of [...addresses].sort(compare)) {
    const registration = binding.neighbors.find((entry) => entry.address === address);
    const base = { address, neighbor: registration?.id ?? null, required: registration?.required ?? false };
    const records = index.neighbors.get(address);
    if (!records) {
      out.push({ ...base, kind: 'missing', evidence: [] });
      continue;
    }
    const chosen = describe(records, at);
    const evidence = chosen.evidence;
    if (chosen.kind !== 'current') {
      out.push({ ...base, kind: chosen.kind, evidence });
      continue;
    }
    const { body, assessment } = chosen.value;
    const current = prefixResults.find(({ prefix }) => prefix === assessment.prefix);
    let kind = 'valid';
    if (assessment.violations.length) kind = 'blocked';
    else if (body.state === 'gone') kind = 'gone';
    else if (!['preferred', 'deprecated'].includes(current?.kind)) kind = 'prefix_unavailable';
    out.push({ ...base, kind, evidence, reasons: assessment.violations,
      until: iso(chosen.expiration), prefix: assessment.prefix });
  }
  return out;
}

export function evaluateSegment(binding, events, reference) {
  const index = eventIndex(events, binding);
  const collection = coverage(index, binding, reference);
  const defaultRoutes = routes(index, reference);
  const advertised = prefixes(index, binding, reference);
  const knownNeighbors = neighborChecks(index, binding, reference, advertised);
  const findings = currentFindings(index, reference);
  const gaps = [];
  for (const route of defaultRoutes) {
    if (route.kind === 'conflict') findings.push(issue('route_conflict', route.router, route));
  }
  for (const prefix of advertised) {
    if (prefix.kind === 'conflict') findings.push({
      code: 'prefix_conflict', key: prefix.prefix,
      evidence: prefix.candidates.filter((item) => item.kind === 'conflict').flatMap(({ evidence }) => evidence),
    });
    if (prefix.required && prefix.kind !== 'preferred') gaps.push({ code: 'required_prefix:' + prefix.kind, key: prefix.prefix });
  }
  for (const entry of knownNeighbors) {
    if (entry.kind === 'blocked' || entry.kind === 'conflict') findings.push(issue('neighbor_' + entry.kind, entry.address, entry));
    if (entry.required && entry.kind !== 'valid') gaps.push({ code: 'required_neighbor:' + entry.kind, key: entry.address });
  }
  if (binding.requireDefault && !defaultRoutes.some((item) => item.kind === 'active')) {
    gaps.push({ code: 'no_default_route', key: binding.scope.segment });
  }
  const state = findings.length ? 'blocked' : collection.kind === 'gap' ? 'unobserved' :
    gaps.length ? 'incomplete' : 'ready';
  return { scope: binding.scope, state, collection, defaultRoutes, advertised, neighbors: knownNeighbors, findings, gaps };
}

export function stableDecision(report) {
  const { state, collection, defaultRoutes, advertised, neighbors, findings, gaps } = report;
  return {
    state, collection: collection.kind, defaultRoutes: defaultRoutes.map(({ router, kind }) => ({ router, kind })),
    prefixes: advertised.map(({ prefix, kind }) => ({ prefix, kind })),
    neighbors: neighbors.map(({ address, kind }) => ({ address, kind })),
    findings: findings.map(({ code, key }) => ({ code, key })), gaps,
  };
}
