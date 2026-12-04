import { check, code, instant, iso, shape, words } from '../input.mjs';
import { contains, network, overlaps, stationAddress } from '../ipv6/address.mjs';
import { scopeKey } from './policy.mjs';
// 上游委派（县 -> 网点）与子范围发放（网点 -> 服务车）是独立于固定网段政策的
// 时限登记。它们不改变政策允许哪些前缀，只决定某个子范围在某一时刻是否仍有
// 有效上游依据，以及它的安全使用期到哪一刻为止。

const spanEnd = (record) => record.end ?? Number.MAX_SAFE_INTEGER;

// 父范围覆盖子范围（允许等长）；只检查网络地址落入不足以说明覆盖，
// 还必须子范围不比父范围更宽。
export function covers(parent, child) {
  return parent.length <= child.length && contains(parent, child.value);
}

export function activeAt(record, time) {
  return record.starts <= time && (record.end === null || record.end > time);
}

export function spanOverlap(left, right) {
  return left.starts < spanEnd(right) && right.starts < spanEnd(left);
}

export function earliest(...values) {
  const finite = values.filter((value) => value !== null && value !== undefined);
  return finite.length ? Math.min(...finite) : null;
}

function scopedPrefix(raw, field) {
  const subnet = network(raw, field);
  check(subnet.length >= 16 && subnet.length < 128, 'invalid_delegation_prefix',
    field + ' 应为宽于单个地址的 IPv6 范围');
  stationAddress(raw.split('/')[0], field);
  return subnet;
}

function optionalTime(raw, field) {
  return Object.hasOwn(raw, field) ? instant(raw[field], field) : null;
}

export function decodeDelegation(raw) {
  shape(raw, 'delegation', ['id', 'operator', 'site', 'cidr', 'activeFrom'], ['activeThrough', 'note']);
  code(raw.id, 'delegation.id');
  code(raw.operator, 'delegation.operator');
  code(raw.site, 'delegation.site');
  if (Object.hasOwn(raw, 'note')) words(raw.note, 'delegation.note');
  const subnet = scopedPrefix(raw.cidr, 'delegation.cidr');
  const starts = instant(raw.activeFrom, 'delegation.activeFrom');
  const until = optionalTime(raw, 'activeThrough');
  check(until === null || until > starts, 'delegation_window', '委派结束时间必须晚于生效时间');
  return {
    id: raw.id, operator: raw.operator, site: raw.site, cidr: subnet.key, subnet,
    starts, declaredUntil: until, raw,
  };
}

export function decodeAllocation(raw) {
  shape(raw, 'allocation',
    ['id', 'operator', 'site', 'segment', 'vehicle', 'delegation', 'cidr', 'activeFrom'],
    ['activeThrough', 'note']);
  code(raw.id, 'allocation.id');
  code(raw.operator, 'allocation.operator');
  code(raw.site, 'allocation.site');
  code(raw.segment, 'allocation.segment');
  code(raw.vehicle, 'allocation.vehicle');
  code(raw.delegation, 'allocation.delegation');
  if (Object.hasOwn(raw, 'note')) words(raw.note, 'allocation.note');
  const subnet = scopedPrefix(raw.cidr, 'allocation.cidr');
  const starts = instant(raw.activeFrom, 'allocation.activeFrom');
  const until = optionalTime(raw, 'activeThrough');
  check(until === null || until > starts, 'allocation_window', '发放结束时间必须晚于生效时间');
  return {
    id: raw.id, operator: raw.operator, site: raw.site, segment: raw.segment, vehicle: raw.vehicle,
    delegation: raw.delegation, cidr: subnet.key, subnet, starts, declaredUntil: until, raw,
  };
}

export function decodeClose(raw, label) {
  shape(raw, label, ['id', 'operator', 'effectiveAt'], ['note']);
  code(raw.id, label + '.id');
  code(raw.operator, label + '.operator');
  if (Object.hasOwn(raw, 'note')) words(raw.note, label + '.note');
  return { id: raw.id, operator: raw.operator, effective: instant(raw.effectiveAt, label + '.effectiveAt'), raw };
}

export function validateDelegation(existing, record) {
  for (const row of existing) {
    check(row.id !== record.id, 'delegation_exists', '委派编号已使用');
    if (row.site !== record.site) continue;
    check(!(overlaps(row.subnet, record.subnet) && spanOverlap(row, record)), 'delegation_overlap',
      '同一网点同一时段不能登记重叠的委派范围');
  }
}

// 子范围必须落在唯一一份有效父委派之内；同一网点同一时段在用子范围不得重叠，
// 同一辆车同一时段也不得持有两份发放。相邻网点的独立发放互不影响。
export function validateAllocation({ allocations, delegations }, record, binding) {
  check(binding, 'unknown_scope', '发放必须指向已登记的网段');
  const source = delegations.find((row) => row.id === record.delegation);
  check(source, 'unknown_delegation', '发放引用的上游委派不存在');
  check(source.site === record.site, 'delegation_site', '委派不属于该网点');
  check(source.starts <= record.starts, 'delegation_window', '发放生效时上游委派尚未生效');
  check(activeAt(source, record.starts), 'delegation_inactive', '发放生效时上游委派并不有效');
  check(covers(source.subnet, record.subnet), 'allocation_outside_delegation', '发放范围超出上游委派');
  const prefix = binding.prefixes.find(({ subnet }) => contains(subnet, record.subnet.value));
  check(prefix, 'allocation_outside_policy', '发放范围不在该网段已登记的获准前缀之内');
  check(scopeKey({ site: record.site, segment: record.segment }) === scopeKey(binding.scope), 'allocation_scope',
    '发放网段与站点不符');
  const covering = delegations.filter((row) => row.site === record.site && activeAt(row, record.starts) &&
    covers(row.subnet, record.subnet));
  check(covering.length === 1 && covering[0].id === record.delegation, 'delegation_basis',
    '生效时该子范围必须只有一份有效上游委派可作为依据');
  const window = {
    starts: record.starts,
    end: earliest(record.declaredUntil, source.end),
  };
  check(window.end === null || window.end > window.starts, 'allocation_window', '发放的有效使用期为空');
  for (const row of allocations) {
    check(row.id !== record.id, 'allocation_exists', '发放编号已使用');
    if (row.site !== record.site) continue;
    if (overlaps(row.subnet, record.subnet) && spanOverlap(row, window)) {
      check(false, 'allocation_overlap', '同一网点在用子范围不能重叠');
    }
    if (row.vehicle === record.vehicle && spanOverlap(row, window)) {
      check(false, 'vehicle_conflict', '同一服务车不能同时持有两份发放');
    }
  }
  return { delegation: source, window };
}

export function validateClose(record, row, at, label) {
  check(row.close === null, 'already_closed', label + ' 已有结束记录');
  check(record.effective >= row.starts, 'close_time', label + ' 不能早于原生效时间');
  check(record.effective <= at, 'close_time', label + ' 不能晚于本次登记时刻');
  check(row.end === null || record.effective <= row.end, 'close_time', label + ' 只能缩短不能延长');
}

// 从办理日志物化出当前已知的委派与发放。发放的有效结束时间同时受自身约定期限
// 和父委派期限（含后来登记的缩短）制约。
export function loadLedger(db, known) {
  const delegationCloses = new Map(db.delegationCloses(known).map((row) => [row.delegation, row]));
  const delegations = db.delegations(known).map((row) => {
    const close = delegationCloses.get(row.id) ?? null;
    return { ...row, subnet: network(row.cidr), close, end: earliest(row.until, close?.effective) };
  });
  const delegationById = new Map(delegations.map((row) => [row.id, row]));
  const allocationCloses = new Map(db.allocationCloses(known).map((row) => [row.allocation, row]));
  const allocations = db.allocations(known).map((row) => {
    const close = allocationCloses.get(row.id) ?? null;
    const parent = delegationById.get(row.delegation) ?? null;
    const ownEnd = earliest(row.until, close?.effective);
    return {
      ...row, subnet: network(row.cidr), close, ownEnd,
      parentEnd: parent?.end ?? null, end: earliest(ownEnd, parent?.end),
    };
  });
  return { delegations, allocations, delegationById };
}

export function scopeView(view, scope, known) {
  return {
    known,
    scope,
    delegations: view.delegations.filter((row) => row.site === scope.site),
    allocations: view.allocations.filter((row) => row.site === scope.site && row.segment === scope.segment),
  };
}

export function covering(permits, cidr, time) {
  const subnet = cidr.value !== undefined ? cidr : network(cidr);
  return permits.delegations.filter((row) => activeAt(row, time) && covers(row.subnet, subnet));
}

// 一份政策前缀若被拆成子范围，管理它的是落在其内部的那些发放。
export function prefixAllocations(permits, cidr) {
  const subnet = cidr.value !== undefined ? cidr : network(cidr);
  return permits.allocations.filter((row) => covers(subnet, row.subnet));
}

function allocationPermit(permits, allocation, time) {
  const sources = permits.delegations.filter((row) => row.site === allocation.site && activeAt(row, time) &&
    covers(row.subnet, allocation.subnet));
  if (sources.length !== 1) {
    return { ok: false, reason: sources.length ? 'ambiguous' : 'delegation', basis: null };
  }
  if (sources[0].id !== allocation.delegation) {
    return { ok: false, reason: 'delegation_changed', basis: null };
  }
  return { ok: true, reason: null, basis: sources[0] };
}

export function permitsPrefix(permits, cidr, time) {
  if (!permits) return { state: 'unmanaged', reason: null, rows: [], active: [], basis: null };
  const rows = prefixAllocations(permits, cidr);
  if (!rows.length) return { state: 'unmanaged', reason: null, rows, active: [], basis: null };
  const active = rows.filter((row) => activeAt(row, time));
  if (!active.length) return { state: 'lapsed', reason: 'allocation', rows, active, basis: null };
  const permitsOf = active.map((row) => ({ row, ...allocationPermit(permits, row, time) }));
  const bad = permitsOf.find((item) => !item.ok);
  if (bad) return { state: 'lapsed', reason: bad.reason, rows, active, basis: null };
  return { state: 'active', reason: null, rows, active, basis: permitsOf[0].basis };
}

// 通告范围必须本身上下（或整段）落在一次发放之内，且该发放的代次覆盖
// 采集时刻。新发放之前的旧通告与发放收回后晚到的通告都不算当前依据。
export function generationCovers(permits, cidr, captured) {
  if (!permits) return true;
  const subnet = cidr.value !== undefined ? cidr : network(cidr);
  return permits.allocations.some((row) => (covers(row.subnet, subnet) ||
      (subnet.length <= row.subnet.length && covers(subnet, row.subnet))) &&
    row.starts <= captured && (row.end === null || row.end > captured));
}

export function delegationSummary(row, at) {
  return {
    id: row.id, site: row.site, cidr: row.cidr, operator: row.operator,
    activeFrom: iso(row.starts), activeThrough: row.until === null ? null : iso(row.until),
    closedAt: row.close ? iso(row.close.effective) : null,
    safeThrough: row.end === null ? null : iso(row.end), active: activeAt(row, at),
    note: row.raw.note ?? null,
  };
}

export function allocationSummary(row, at) {
  return {
    id: row.id, site: row.site, segment: row.segment, vehicle: row.vehicle, cidr: row.cidr,
    delegation: row.delegation, operator: row.operator,
    activeFrom: iso(row.starts), activeThrough: row.until === null ? null : iso(row.until),
    closedAt: row.close ? iso(row.close.effective) : null,
    safeThrough: row.end === null ? null : iso(row.end), active: activeAt(row, at),
    note: row.raw.note ?? null,
  };
}

export function basisSummary(permits, allocation, time) {
  const list = covering(permits, allocation.cidr, time);
  if (!allocation || list.length !== 1 || list[0].id !== allocation.delegation) return null;
  const row = list[0];
  return {
    allocation: allocation.id, delegation: row.id, cidr: row.cidr,
    activeFrom: iso(row.starts), safeThrough: row.end === null ? null : iso(row.end),
  };
}
