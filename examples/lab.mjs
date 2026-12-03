const origin = Date.parse('2026-12-01T10:00:00.000Z');
export const at = (seconds) => origin + seconds * 1000;
export const stamp = (seconds) => new Date(at(seconds)).toISOString();
export const main = { site: 'town-east', segment: 'counter' };
export const annex = { site: 'town-west', segment: 'counter' };
export const primary = '2001:db8:10::/64';
export const secondary = '2001:db8:20::/64';
export const terminal = '2001:db8:10::20';
export const gatewayMAC = '02:00:00:00:00:01';
export const terminalMAC = '02:00:00:00:00:20';
export const unknownMAC = '02:00:00:00:00:77';

function lane(
  router, gateway, link, prefix, device, deviceAddress, access,
) {
  return {
    id: 'counter', requireDefault: true, heartbeatSeconds: 45,
    prefixes: [{ cidr: prefix, autonomous: true, required: true }],
    routers: [{ id: router, port: 'uplink', address: link, mac: gateway, default: true, prefixes: [prefix] }],
    collectors: [
      { id: 'mirror', ports: ['uplink', 'terminal'], kinds: ['advertisement', 'neighbor', 'heartbeat'], maxAgeSeconds: 120 },
      { id: 'reviewer', ports: ['uplink', 'terminal'], kinds: ['advertisement', 'neighbor', 'heartbeat'], maxAgeSeconds: 120 },
    ],
    neighbors: [{ id: device, address: deviceAddress, mac: access, port: 'terminal', required: true }],
  };
}

export function policy(revision = 'base', from = 0) {
  return {
    id: revision, activeFrom: stamp(from),
    sites: [
      { id: 'town-east', segments: [lane('gateway', gatewayMAC, 'fe80::1', primary, 'console', terminal, terminalMAC)] },
      { id: 'town-west', segments: [lane('gateway', gatewayMAC, 'fe80::1', secondary, 'console', '2001:db8:20::20', terminalMAC)] },
    ],
  };
}

export function prefix(properties = {}) {
  return { prefix: primary, validSeconds: 100, preferredSeconds: 60, autonomous: true, onLink: true, ...properties };
}

function assembly(id, second, port, kind, body, meta) {
  return { id, collector: 'mirror', port, kind, capturedAt: stamp(second), body, ...meta };
}

export function router(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'uplink', 'advertisement', {
    source: 'fe80::1', mac: gatewayMAC, hopLimit: 255, routerSeconds: 60, preference: 'medium',
    prefixes: [prefix()], ...body,
  }, meta);
}

export function neighbor(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'terminal', 'neighbor', {
    address: terminal, mac: terminalMAC, state: 'present', ...body,
  }, meta);
}

export function heartbeat(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'uplink', 'heartbeat', {
    healthy: true, sequence: second+1, ...body,
  }, meta);
}

export function packet(id, entries, scope = main) {
  return { id, scope, entries };
}

export function ready(id, timestamp) {
  return packet(id, [router(id+'-router', timestamp), neighbor(id+'-neighbor', timestamp),
    heartbeat(id+'-heartbeat', timestamp)]);
}
