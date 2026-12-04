import { check, choose, hash, hexDigest, integer, iso, shape } from '../input.mjs';

const kinds = ['initial', 'capture', 'delegation', 'allocation', 'delegation-close', 'allocation-close',
  'proposal', 'review', 'incident', 'incident-resolve'];

function checkAnchor(db, raw) {
  shape(raw, 'anchor', ['sequence', 'digest']);
  const sequence = integer(raw.sequence, 0, Number.MAX_SAFE_INTEGER, 'anchor.sequence');
  hexDigest(raw.digest, 'anchor.digest');
  check(db.anchor(sequence)?.digest === raw.digest, 'anchor_mismatch', '日志与外部锚点不符');
}

function summarize(row) {
  const { body } = row;
  let outcome;
  switch (row.kind) {
    case 'initial':
      outcome = { policy: body.raw.id };
      break;
    case 'capture':
      outcome = { count: body.entries.length, scope: body.raw.scope };
      break;
    case 'delegation':
      outcome = { site: body.raw.site, cidr: body.raw.cidr, from: body.raw.activeFrom,
        through: body.raw.activeThrough ?? null };
      break;
    case 'allocation':
      outcome = { site: body.raw.site, segment: body.raw.segment, vehicle: body.raw.vehicle,
        delegation: body.raw.delegation, cidr: body.raw.cidr, from: body.raw.activeFrom,
        through: body.raw.activeThrough ?? null };
      break;
    case 'delegation-close':
    case 'allocation-close':
      outcome = { effectiveAt: body.raw.effectiveAt };
      break;
    case 'proposal':
      outcome = { digest: body.digest, candidate: body.impact.candidate };
      break;
    case 'review':
      outcome = { decision: body.raw.decision, policy: body.version };
      break;
    case 'incident':
      outcome = { code: body.issue.code, key: body.issue.key, evidence: body.issue.evidence };
      break;
    case 'incident-resolve':
      outcome = { decision: body.raw.decision, evidence: body.evidence };
      break;
    default:
      throw new Error('unknown operation');
  }
  return {
    sequence: row.seq, at: iso(row.at), kind: row.kind, subject: row.subject,
    digest: row.digest, previous: row.prev, outcome,
  };
}

export function audit(db, raw) {
  shape(raw, 'audit', [], ['after', 'limit', 'kind', 'anchor']);
  const after = integer(raw.after ?? 0, 0, Number.MAX_SAFE_INTEGER, 'audit.after');
  const limit = integer(raw.limit ?? 50, 1, 250, 'audit.limit');
  const kind = raw.kind === undefined ? null : choose(raw.kind, kinds, 'audit.kind');
  if (Object.hasOwn(raw, 'anchor')) checkAnchor(db, raw.anchor);
  const rows = db.list(kind, after, limit + 1);
  const results = rows.slice(0, limit).map(summarize);
  return { results, next: rows.length > limit ? results.at(-1).sequence : null, head: db.anchor() };
}

export function verify(db, raw, replay) {
  shape(raw, 'verify', [], ['anchor']);
  if (Object.hasOwn(raw, 'anchor')) checkAnchor(db, raw.anchor);
  let previous = db.anchor(0).digest;
  let sequence = 0;
  let last = 0;
  for (let rows; (rows = db.list(null, sequence, 250)).length;) {
    for (const row of rows) {
      const { digest, ...data } = row;
      check(row.seq === sequence + 1 && row.prev === previous && row.at >= last && hash(data) === digest,
        'corrupt_journal', '日志顺序或内容损坏，位置 ' + row.seq);
      check(kinds.includes(row.kind), 'unknown_operation', '日志包含未登记的操作类型');
      let result;
      try {
        result = replay.apply(row.kind, row.body.raw, row.at);
      } catch (error) {
        check(false, 'different_replay', '无法重放第 ' + row.seq + ' 项办理：' + (error.code ?? '数据无效'));
      }
      check(result.sequence === row.seq &&
        replay.anchor().digest === digest, 'different_replay', '重放的业务结果改变，位置 ' + row.seq);
      sequence = row.seq;
      previous = digest;
      last = row.at;
    }
  }
  const counts = db.projectionCounts();
  check(hash(counts) === hash(replay.counts()), 'different_projection', '物化记录数量和原日志不匹配');
  for (const table of ['policy', 'facts', 'delegations', 'allocations', 'delegation_closes',
    'allocation_closes']) {
    let after = '';
    for (let rows; (rows = db.projectionPage(table, after)).length;) {
      check(hash(rows) === hash(replay.projectionPage(table, after)), 'different_projection', '物化登记和原日志不匹配');
      after = rows.at(-1).id;
    }
  }
  return { sequence, digest: previous, ...counts };
}
