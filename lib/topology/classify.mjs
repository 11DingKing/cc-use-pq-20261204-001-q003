import { contains, parseAddress, network } from '../ipv6/address.mjs';

export function checkAdvertisement(binding, item) {
  const body = item.body;
  const peer = binding.routers.find((router) => router.port === item.port && router.address === body.source);
  const violations = [];
  if (!peer || peer.mac !== body.mac) violations.push('router_identity');
  if (body.hopLimit !== 255) violations.push('router_hop_limit');
  if (peer && !peer.default && body.routerSeconds > 0) violations.push('default_not_permitted');
  for (const prefix of body.prefixes) {
    const rule = binding.prefixes.find(({ subnet }) => contains(subnet, network(prefix.prefix).value));
    if (!rule || !peer?.prefixes.includes(rule.cidr)) {
      violations.push('prefix_not_permitted:' + prefix.prefix);
      continue;
    }
    if (rule.autonomous !== prefix.autonomous || !prefix.onLink) {
      violations.push('prefix_flags:' + rule.cidr);
    }
  }
  return { violations, router: peer?.id ?? null };
}

export function checkNeighbor(binding, item) {
  const body = item.body;
  const scope = binding.prefixes.find(({ subnet }) => contains(subnet, parseAddress(body.address)));
  const registered = binding.neighbors.find(({ address }) => address === body.address);
  const violations = [];
  if (!scope) violations.push('neighbor_outside_scope');
  if (registered && (item.port !== registered.port || body.mac !== registered.mac)) {
    violations.push('neighbor_identity');
  }
  return { violations, neighbor: registered?.id ?? null, prefix: scope?.cidr ?? null };
}

export function inspectFact(binding, item) {
  switch (item.kind) {
    case 'advertisement':
      return checkAdvertisement(binding, item);
    case 'neighbor':
      return checkNeighbor(binding, item);
    case 'heartbeat':
      return { violations: [] };
    default:
      throw new TypeError('未知观察类型');
  }
}
