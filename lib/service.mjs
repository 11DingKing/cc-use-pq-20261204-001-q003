import { check, shape } from './input.mjs';
import { Registry } from './registry/database.mjs';
import { audit, verify } from './registry/audit.mjs';
import { fact, ingest, installInitial } from './registry/captures.mjs';
import { closeAllocation, closeDelegation, allocationStatus, delegationStatus, registerAllocation,
  registerDelegation, segmentPermits } from './registry/permits.mjs';
import { evidencePage, reasoning } from './review/evidence.mjs';
import { inventory } from './topology/inventory.mjs';
import { ports } from './review/ports.mjs';
import { horizon, readinessHorizon } from './review/horizon.mjs';
import { readiness, regional, timeline } from './review/views.mjs';
import { proposalStatus, propose, review } from './review/changes.mjs';
import { incidentStatus, openIncident, resolveIncident } from './review/incidents.mjs';

const identity = (read) => (db, request, at) => {
  shape(request, 'lookup', ['id']);
  return read(db, request.id, at);
};

const actions = {
  initial: installInitial,
  capture: ingest,
  delegation: registerDelegation,
  allocation: registerAllocation,
  'delegation-close': closeDelegation,
  'allocation-close': closeAllocation,
  proposal: propose,
  review,
  incident: openIncident,
  'incident-resolve': resolveIncident,
};

const views = {
  status: readiness,
  region: regional,
  timeline,
  horizon,
  'district-horizon': readinessHorizon,
  evidence: evidencePage,
  reasoning,
  ports,
  inventory,
  permits: segmentPermits,
  observation: identity(fact),
  'delegation-status': identity(delegationStatus),
  'allocation-status': identity(allocationStatus),
  'proposal-status': identity(proposalStatus),
  'incident-status': identity(incidentStatus),
  audit,
};

export const usage = {
  initial: '登记初始网段政策',
  capture: '收录同一网段的观察批次',
  delegation: '登记县里给网点委派的上游 IPv6 范围',
  allocation: '给服务车发放网点的子范围',
  'delegation-close': '登记上游委派的结束时刻',
  'allocation-close': '登记子范围发放的结束时刻',
  status: '核验一个网段的当前状态',
  region: '汇总已登记服务点多网段的状态',
  timeline: '复查当时收到的材料能够证明的状态',
  horizon: '在没有新观察的假设下估计网段证据可支持到何时',
  'district-horizon': '按最先失去依据的时间排序场站网段',
  evidence: '按范围、类别与采集者分页核对观察',
  reasoning: '查现行结论依赖的来件及各自用途',
  ports: '核对交换口登记范围、采集状态与运行证据',
  inventory: '检查各网段登记清单和待生效政策',
  permits: '查子网当前的获准范围与依据',
  observation: '查单条观察采集及收录时所用政策',
  'delegation-status': '查一份上游委派及其下的发放',
  'allocation-status': '查一份子范围发放和安全使用期',
  proposal: '预览候选政策对已有观察的影响',
  review: '批准或驳回影响说明',
  'proposal-status': '查提案及其处置',
  incident: '登记一个仍存在的现场异常',
  'incident-resolve': '确认异常恢复或办结',
  'incident-status': '查异常及最终依据',
  audit: '分页查询办理日志摘要',
  verify: '验证日志及物化记录能够按原办理重放',
};

function replayRegistry() {
  const registry = new Registry(':memory:');
  return {
    apply: (kind, request, at) => registry.transact(true, () => actions[kind](registry, request, at)),
    anchor: () => registry.anchor(),
    counts: () => registry.projectionCounts(),
    projectionPage: (table, cursor) => registry.projectionPage(table, cursor),
    close: () => registry.close(),
  };
}

export function execute(directory, command, request, at) {
  check(Object.hasOwn(usage, command), 'unknown_command', '未知运行命令');
  const registry = new Registry(directory);
  try {
    if (Object.hasOwn(actions, command)) {
      return registry.transact(true, () => actions[command](registry, request, at));
    }
    if (command === 'verify') {
      const replay = replayRegistry();
      try {
        return registry.transact(false, () => verify(registry, request, replay));
      } finally {
        replay.close();
      }
    }
    return registry.transact(false, () => views[command](registry, request, at));
  } finally {
    registry.close();
  }
}
