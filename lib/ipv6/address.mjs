import { check, integer } from '../input.mjs';

const max = (1n << 128n) - 1n;
const mask = (length) => length === 0 ? 0n : max ^ ((1n << BigInt(128 - length)) - 1n);

export function parseAddress(raw, label = 'address') {
  check(typeof raw === 'string' && /^[0-9a-fA-F:]{2,39}$/.test(raw), 'invalid_ipv6', label + ' 地址格式无效');
  const slices = raw.split('::');
  check(slices.length <= 2, 'invalid_ipv6', label + ' 只能压缩一次连续零位');
  const [left, right] = slices.map((side) => side ? side.split(':') : []);
  const explicit = [...left, ...(right ?? [])];
  check(explicit.every((part) => /^[a-fA-F0-9]{1,4}$/.test(part)), 'invalid_ipv6', label + ' 地址字组无效');
  check(right ? explicit.length < 8 : explicit.length === 8, 'invalid_ipv6', label + ' 地址位数无效');
  const groups = right ? [...left, ...Array(8 - explicit.length).fill('0'), ...right] : left;
  return groups.reduce((value, group) => (value << 16n) | BigInt('0x' + group), 0n);
}

export function notation(value) {
  const groups = Array.from({ length: 8 }, (_, index) =>
    ((value >> BigInt(112 - 16 * index)) & 0xffffn).toString(16));
  let bestStart = 0;
  let bestLength = 0;
  for (let cursor = 0; cursor < groups.length;) {
    if (groups[cursor] !== '0') {
      cursor++;
      continue;
    }
    let end = cursor + 1;
    while (groups[end] === '0') end++;
    if (end - cursor > bestLength) {
      bestStart = cursor;
      bestLength = end - cursor;
    }
    cursor = end;
  }
  if (bestLength < 2) return groups.join(':');
  return groups.slice(0, bestStart).join(':') + '::' + groups.slice(bestStart + bestLength).join(':');
}

export function address(raw, field) {
  return notation(parseAddress(raw, field));
}

export function network(raw, field = 'prefix') {
  check(typeof raw === 'string' && /^[^/]+\/(0|[1-9][0-9]{0,2})$/.test(raw), 'invalid_prefix', field + ' 前缀格式无效');
  const [host, bits] = raw.split('/');
  const length = integer(Number(bits), 0, 128, field);
  const value = parseAddress(host, field);
  const high = mask(length);
  check((value & high) === value, 'non_network_prefix', field + ' 前缀包含主机位');
  return { value, length, mask: high, key: notation(value) + '/' + length };
}

export function contains(prefix, host) {
  return (host & prefix.mask) === prefix.value;
}

export function overlaps(left, right) {
  return left.length <= right.length ? contains(left, right.value) : contains(right, left.value);
}

export function linkLocal(raw, label) {
  const value = parseAddress(raw, label);
  check((value >> 118n) === 0x3fan, 'not_link_local', label + ' 必须为链路本地地址');
  return notation(value);
}

export function stationAddress(raw, label = 'address') {
  const value = parseAddress(raw, label);
  const publicUnicast = value >> 125n === 1n;
  const localUnicast = value >> 121n === 0x7en;
  check(publicUnicast || localUnicast, 'not_routable', label + ' 应为全局或唯一本地单播');
  return notation(value);
}

export function mac(value, field = 'mac') {
  check(typeof value === 'string' && /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value), 'invalid_mac', field + ' 无效');
  const normalized = value.toLowerCase();
  check(!((Number.parseInt(normalized.slice(0, 2), 16) & 1)) && normalized !== '00:00:00:00:00:00',
    'invalid_mac', field + ' 必须为非零单播链路地址');
  return normalized;
}
