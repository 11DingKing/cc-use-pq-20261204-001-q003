import { check, code, iso, shape } from '../input.mjs';
import { network } from '../ipv6/address.mjs';
import { activeAt, allocationSummary, basisSummary, covers, decodeAllocation, decodeClose, decodeDelegation,
  delegationSummary, loadLedger, permitsPrefix, prefixAllocations, scopeView, validateAllocation,
  validateClose, validateDelegation } from '../topology/delegations.mjs';
import { getBinding, parseScope } from '../topology/policy.mjs';
import { policyAt } from './captures.mjs';

function siteBinding(db, site, at) {
  const policy = policyAt(db, at, at);
  const binding = [...policy.bindings.values()].find(({ scope }) => scope.site === site);
  return { policy, binding: binding ?? null };
}

function siteView(db, site, at) {
  const view = loadLedger(db, at);
  return {
    view,
    delegations: view.delegations.filter((row) => row.site === site),
    allocations: view.allocations.filter((row) => row.site === site),
  };
}

function basisCandidates(view, record, time) {
  const subnet = network(record.cidr);
  return view.delegations.filter((row) => activeAt(row, time) && covers(row.subnet, subnet)).map((row) => ({
    id: row.id, cidr: row.cidr, activeFrom: iso(row.starts),
    safeThrough: row.end === null ? null : iso(row.end), chosen: row.id === record.delegation,
  }));
}

export { basisCandidates };

export function registerDelegation(db, raw, at) {
  const record = decodeDelegation(raw);
  check(!db.delegationById(record.id) && !db.operation('delegation', record.id), 'delegation_exists',
    '委派编号已使用');
  const { policy, binding } = siteBinding(db, record.site, at);
  check(binding, 'unknown_site', '未登记该服务点');
  check(record.starts <= at, 'delegation_future', '委派生效时间不能晚于本次登记');
  const current = loadLedger(db, at);
  validateDelegation(current.delegations, record);
  const operation = db.append('delegation', record.id, at, { raw });
  db.addDelegation(record, operation);
  const saved = loadLedger(db, at).delegationById.get(record.id);
  return { sequence: operation.seq, policy: policy.id, delegation: delegationSummary(saved, at) };
}

export function registerAllocation(db, raw, at) {
  const record = decodeAllocation(raw);
  check(!db.allocationById(record.id) && !db.operation('allocation', record.id), 'allocation_exists',
    '发放编号已使用');
  check(record.starts <= at, 'allocation_future', '发放生效时间不能晚于本次登记');
  const binding = policyAt(db, record.starts, at).bindings.get(record.site + '/' + record.segment) ?? null;
  check(binding, 'unknown_scope', '未登记该服务点网段');
  const view = loadLedger(db, at);
  const { delegation, window } = validateAllocation({
    allocations: view.allocations.filter((row) => row.site === record.site),
    delegations: view.delegations.filter((row) => row.site === record.site),
  }, record, binding);
  const operation = db.append('allocation', record.id, at, { raw });
  db.addAllocation(record, operation);
  const after = siteView(db, record.site, at);
  const saved = after.view.allocations.find((row) => row.id === record.id);
  return {
    sequence: operation.seq, policy: policyAt(db, at, at).id,
    allocation: allocationSummary(saved, at),
    window: { starts: iso(window.starts), until: window.end === null ? null : iso(window.end) },
    basis: { delegation: delegation.id, cidr: delegation.cidr,
      safeThrough: delegation.end === null ? null : iso(delegation.end) },
    candidates: basisCandidates(after, saved, record.starts),
  };
}

export function closeDelegation(db, raw, at) {
  return closeRecord(db, 'delegation-close', raw, at);
}

export function closeAllocation(db, raw, at) {
  return closeRecord(db, 'allocation-close', raw, at);
}

function closeRecord(db, kind, raw, at) {
  const record = decodeClose(raw, kind);
  const target = kind === 'delegation-close' ? db.delegationById(record.id) : db.allocationById(record.id);
  check(target, kind === 'delegation-close' ? 'missing_delegation' : 'missing_allocation',
    kind === 'delegation-close' ? '未找到该委派' : '未找到该发放');
  const view = loadLedger(db, at);
  const row = kind === 'delegation-close' ? view.delegationById.get(record.id) :
    view.allocations.find((entry) => entry.id === record.id);
  check(row, 'missing_record', '登记记录不完整');
  validateClose(record, row, at, kind === 'delegation-close' ? '委派结束' : '发放结束');
  const outcome = { raw, [kind === 'delegation-close' ? 'delegation' : 'allocation']: record.id };
  const operation = db.append(kind, record.id, at, outcome);
  db.addClose(kind, record, record.id, operation);
  const after = loadLedger(db, at);
  const saved = kind === 'delegation-close' ? after.delegationById.get(record.id) :
    after.allocations.find((entry) => entry.id === record.id);
  const result = { sequence: operation.seq, id: record.id, effectiveAt: iso(record.effective) };
  if (kind === 'delegation-close') {
    result.delegation = delegationSummary(saved, at);
    result.affected = after.allocations.filter((entry) => entry.delegation === record.id).map((entry) => ({
      id: entry.id, vehicle: entry.vehicle, segment: entry.segment, cidr: entry.cidr,
      safeThrough: entry.end === null ? null : iso(entry.end),
    }));
  } else {
    result.allocation = allocationSummary(saved, at);
    result.basis = basisSummary({
      delegations: after.delegations,
    }, saved, at);
  }
  return result;
}

export function delegationStatus(db, id, at) {
  code(id, 'delegation.id');
  check(db.delegationById(id), 'missing_delegation', '未找到该委派');
  const view = loadLedger(db, at);
  const saved = view.delegationById.get(id);
  return {
    delegation: delegationSummary(saved, at),
    allocations: view.allocations.filter((entry) => entry.delegation === id).map((entry) => ({
      id: entry.id, vehicle: entry.vehicle, segment: entry.segment, cidr: entry.cidr,
      activeFrom: iso(entry.starts), safeThrough: entry.end === null ? null : iso(entry.end),
      active: activeAt(entry, at),
    })),
  };
}

export function allocationStatus(db, id, at) {
  code(id, 'allocation.id');
  check(db.allocationById(id), 'missing_allocation', '未找到该发放');
  const view = loadLedger(db, at);
  const saved = view.allocations.find((entry) => entry.id === id);
  const permits = { delegations: view.delegations, allocations: view.allocations };
  return {
    allocation: allocationSummary(saved, at),
    basis: basisSummary(permits, saved, at),
    candidates: basisCandidates({ delegations: view.delegations }, saved, saved.starts),
  };
}

// 某网段各获准前缀当前是否仍被有效发放支撑：发放过期、被收回，
// 或父委派收回/改发后，都只给出“无依据”，晚到的通告不能续活旧发放。
export function segmentPermits(db, raw, at) {
  shape(raw, 'permits', [], ['scope', 'site', 'segment']);
  const scope = Object.hasOwn(raw, 'scope') ? parseScope(raw.scope) :
    parseScope({ site: raw.site, segment: raw.segment });
  const policy = policyAt(db, at, at);
  const binding = getBinding(policy, scope);
  const permits = scopeView(loadLedger(db, at), scope, at);
  const ranges = binding.prefixes.map(({ cidr }) => {
    const gate = permitsPrefix(permits, cidr, at);
    const rows = prefixAllocations(permits, cidr);
    const bases = gate.state === 'active' ? [{
      delegation: gate.basis.id, delegationCidr: gate.basis.cidr,
      allocations: gate.active.map((entry) => entry.id),
      safeThrough: gate.active.reduce((value, entry) => earliest(value, entry.end), null),
    }] : [];
    // 无依据时列出仍然在期内、覆盖该子范围的所有上行委派，供管理员判断
    // 哪些车只持旧通告、哪些在等下一份有效依据。
    const candidates = gate.state === 'lapsed'
      ? gate.rows.map((entry) => ({ allocation: entry.id, sources: basisCandidates(permits, entry, at) }))
      : [];
    return {
      cidr, permit: gate.rows.length ? gate.state : 'unmanaged',
      permitted: gate.state === 'active' || gate.state === 'unmanaged',
      reason: gate.reason, allocations: rows.map((entry) => allocationSummary(entry, at)), bases, candidates,
    };
  });
  return { scope, policy: policy.id, reference: iso(at), ranges };
}

function earliest(left, right) {
  if (left === null || left === undefined) return right ?? null;
  if (right === null || right === undefined) return left;
  return Math.min(left, right);
}