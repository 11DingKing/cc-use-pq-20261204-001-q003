import { check, choose, code, hash, hexDigest, iso, shape } from '../input.mjs';
import { evaluateSegment, stableDecision } from '../reducer/readiness.mjs';
import { buildPolicy, compareScopes, scopeKey } from '../topology/policy.mjs';
import { inspectFact } from '../topology/classify.mjs';
import { policyAt } from '../registry/captures.mjs';

function activeExpected(db, expected, at) {
  const current = policyAt(db, at, at);
  const latest = policyAt(db, Number.MAX_SAFE_INTEGER, at);
  check(expected === current.id && latest.id === current.id, 'policy_moved', '现行政策已变化或已有待生效版本');
  return current;
}

function nextPolicy(db, candidate, current, at) {
  check(candidate.starts >= at && candidate.starts > current.starts, 'policy_time', '新政策不能追溯或覆盖现版本');
  check(!db.policyExists(candidate.id), 'policy_exists', '政策编号已经使用');
}

function remap(events, target) {
  const out = [];
  const excluded = [];
  for (const event of events) {
    const { item } = event;
    const source = target.collectors.find((collector) => collector.id === item.collector);
    if (!source?.ports.includes(item.port) || !source.kinds.includes(item.kind)) {
      excluded.push(item.id);
      continue;
    }
    out.push({
      ...event,
      assessment: inspectFact(target, item),
      evidenceUntil: item.captured + source.maxAgeSeconds * 1000,
    });
  }
  return { out, excluded };
}

function evidenceFingerprint(events, time) {
  return events.filter((event) => event.evidenceUntil > time)
    .map(({ item, evidenceUntil }) => ({ id: item.id, evidenceUntil }));
}

export function estimate(db, old, candidate, capture, known) {
  const rows = compareScopes(old, candidate).map((delta) => {
    const key = scopeKey(delta.scope);
    const before = old.bindings.get(key);
    const after = candidate.bindings.get(key);
    if (!before) return { ...delta, candidate: { state: 'new_scope' } };
    const events = db.facts(key, old.id, capture, known);
    const original = stableDecision(evaluateSegment(before, events, candidate.starts));
    if (!after) return { ...delta, original, evidence: evidenceFingerprint(events, candidate.starts) };
    const { out, excluded } = remap(events, after);
    return {
      ...delta,
      original, candidate: stableDecision(evaluateSegment(after, out, candidate.starts)),
      excluded, evidence: evidenceFingerprint(events, candidate.starts),
      candidateEvidence: evidenceFingerprint(out, candidate.starts),
    };
  });
  return { old: old.id, candidate: candidate.id, effective: iso(candidate.starts), digest: candidate.digest, rows };
}

export function propose(db, raw, at) {
  shape(raw, 'proposal', ['id', 'operator', 'expectedPolicy', 'candidate']);
  code(raw.id, 'proposal.id');
  code(raw.operator, 'proposal.operator');
  code(raw.expectedPolicy, 'proposal.expectedPolicy');
  check(!db.operation('proposal', raw.id), 'proposal_exists', '提案编号已使用');
  const old = activeExpected(db, raw.expectedPolicy, at);
  const candidate = buildPolicy(raw.candidate);
  nextPolicy(db, candidate, old, at);
  const impact = estimate(db, old, candidate, at, at);
  const digest = hash(impact);
  const row = db.append('proposal', raw.id, at, { raw, impact, digest });
  return { sequence: row.seq, id: raw.id, impact, digest };
}

export function review(db, raw, at) {
  shape(raw, 'review', ['id', 'operator', 'decision', 'digest']);
  code(raw.id, 'review.id');
  code(raw.operator, 'review.operator');
  hexDigest(raw.digest, 'review.digest');
  choose(raw.decision, ['approve', 'reject'], 'review.decision');
  const original = db.operation('proposal', raw.id);
  check(original && !db.operation('review', raw.id), 'not_pending', '没有待复核的提案');
  const { raw: draft, digest } = original.body;
  check(draft.operator !== raw.operator, 'separation', '复核人与提案人必须不同');
  check(digest === raw.digest, 'digest_changed', '复核摘要与原影响说明不符');
  let candidate = null;
  if (raw.decision === 'approve') {
    const old = activeExpected(db, draft.expectedPolicy, at);
    candidate = buildPolicy(draft.candidate);
    nextPolicy(db, candidate, old, at);
    const impact = estimate(db, old, candidate, at, at);
    check(hash(impact) === digest, 'impact_changed', '现场证据已改变审批影响，请重做预览');
  }
  const row = db.append('review', raw.id, at, { raw, proposal: original.seq, version: candidate?.id ?? null });
  if (candidate) db.addPolicy(candidate, row);
  return { sequence: row.seq, id: raw.id, decision: raw.decision, version: candidate?.id ?? null };
}

export function proposalStatus(db, id) {
  code(id, 'proposal.id');
  const original = db.operation('proposal', id);
  check(original, 'unknown_proposal', '没有此提案');
  const resolution = db.operation('review', id);
  return {
    id, sequence: original.seq, ...original.body,
    resolution: resolution ? { decision: resolution.body.raw.decision, sequence: resolution.seq, at: iso(resolution.at) } : null,
  };
}
