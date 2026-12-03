import { compare, boolean, check, choose, code, day, hash, instant, integer, items, shape } from '../input.mjs';
import { linkLocal, mac, network, stationAddress } from './address.mjs';
import { parseScope } from '../topology/policy.mjs';

function announcedPrefix(raw, label) {
  shape(raw, label, ['prefix', 'validSeconds', 'preferredSeconds', 'autonomous', 'onLink']);
  const subnet = network(raw.prefix, label + '.prefix');
  const validSeconds = integer(raw.validSeconds, 0, 604800, label + '.validSeconds');
  const preferredSeconds = integer(raw.preferredSeconds, 0, validSeconds, label + '.preferredSeconds');
  return {
    prefix: subnet.key, validSeconds, preferredSeconds,
    autonomous: boolean(raw.autonomous, label + '.autonomous'),
    onLink: boolean(raw.onLink, label + '.onLink'),
  };
}

function advertisement(raw, field) {
  shape(raw, field, ['source', 'mac', 'hopLimit', 'routerSeconds', 'prefixes', 'preference']);
  return {
    source: linkLocal(raw.source, field + '.source'), mac: mac(raw.mac, field + '.mac'),
    hopLimit: integer(raw.hopLimit, 0, 255, field + '.hopLimit'),
    routerSeconds: integer(raw.routerSeconds, 0, 9000, field + '.routerSeconds'),
    preference: choose(raw.preference, ['high', 'medium', 'low'], field + '.preference'),
    prefixes: items(raw.prefixes, field + '.prefixes', announcedPrefix, { min: 0, max: 24, key: (item) => item.prefix })
      .sort((a, b) => compare(a.prefix, b.prefix)),
  };
}

function neighbor(raw, field) {
  shape(raw, field, ['address', 'mac', 'state']);
  return {
    address: stationAddress(raw.address, field + '.address'), mac: mac(raw.mac, field + '.mac'),
    state: choose(raw.state, ['present', 'gone'], field + '.state'),
  };
}

function heartbeat(raw, field) {
  shape(raw, field, ['healthy', 'sequence']);
  return {
    healthy: boolean(raw.healthy, field + '.healthy'),
    sequence: integer(raw.sequence, 1, Number.MAX_SAFE_INTEGER, field + '.sequence'),
  };
}

const parsers = { advertisement, neighbor, heartbeat };

function entry(raw, label) {
  shape(raw, label, ['id', 'collector', 'port', 'kind', 'capturedAt', 'body']);
  const kind = choose(raw.kind, Object.keys(parsers), label + '.kind');
  return {
    id: code(raw.id, label + '.id'), collector: code(raw.collector, label + '.collector'),
    port: code(raw.port, label + '.port'), kind, captured: instant(raw.capturedAt, label + '.capturedAt'),
    body: parsers[kind](raw.body, label + '.body'),
  };
}

export function decodeBatch(raw, recorded) {
  shape(raw, 'capture', ['id', 'scope', 'entries']);
  code(raw.id, 'capture.id');
  const scope = parseScope(raw.scope);
  const entries = items(raw.entries, 'capture.entries', entry, { max: 120, key: (item) => item.id });
  for (const fact of entries) {
    check(fact.captured <= recorded, 'future_capture', '观察发生在收录时刻以后');
    check(recorded - fact.captured <= 14 * day, 'capture_too_old', '材料超过十四日补交范围');
  }
  return { id: raw.id, scope, entries, digest: hash(raw) };
}

export function authorize(binding, item) {
  const collector = binding.collectors.find((entry) => entry.id === item.collector);
  check(collector && collector.ports.includes(item.port) && collector.kinds.includes(item.kind),
    'collector_unauthorized', '采集端无该网段、交换口或记录类型的提交权限');
  return collector;
}
