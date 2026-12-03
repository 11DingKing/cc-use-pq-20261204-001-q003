import { createHash } from 'node:crypto';

export class InputError extends Error {
  constructor(code, detail) {
    super(detail);
    this.code = code;
  }
}

export function check(expression, code, detail) {
  if (!expression) throw new InputError(code, detail);
}

export function shape(value, label, necessary, extra = []) {
  check(value && typeof value === 'object' && !Array.isArray(value), 'shape', label + ' 必须为对象');
  for (const field of necessary) {
    check(Object.hasOwn(value, field), 'missing_field', label + ' 缺少 ' + field);
  }
  for (const field of Object.keys(value)) {
    check(necessary.includes(field) || extra.includes(field), 'unknown_field', label + ' 不接受 ' + field);
  }
  return value;
}

export function code(value, field) {
  check(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value), 'invalid_id', field + ' 标识无效');
  return value;
}

export function choose(value, choices, label) {
  check(choices.includes(value), 'invalid_choice', label + ' 的值无效');
  return value;
}

export function integer(value, low, high, field) {
  check(Number.isSafeInteger(value) && value >= low && value <= high, 'range', field + ' 数值超出范围');
  return value;
}

export function boolean(value, field) {
  check(typeof value === 'boolean', 'invalid_boolean', field + ' 必须为布尔值');
  return value;
}

export function words(value, field, max = 240) {
  check(typeof value === 'string' && value.length > 0 && value.length <= max && value.trim() === value &&
    !/[\u0000-\u001f\u007f]/u.test(value), 'invalid_text', field + ' 的文字无效');
  return value;
}

export function items(value, field, parse, { min = 1, max = 64, key = (item) => item } = {}) {
  check(Array.isArray(value) && value.length >= min && value.length <= max, 'array_size', field + ' 数量超出范围');
  const out = value.map((item, index) => parse(item, field + '[' + index + ']'));
  check(new Set(out.map(key)).size === out.length, 'duplicate', field + ' 出现重复项');
  return out;
}

export const idKey = (item) => item.id;
export const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
export const iso = (time) => new Date(time).toISOString();
export const hour = 3_600_000;
export const day = 24 * hour;

export function instant(value, field = 'time') {
  check(typeof value === 'string' && /^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value),
    'invalid_time', field + ' 应为带毫秒的 UTC 时间');
  const time = Date.parse(value);
  check(Number.isFinite(time) && iso(time) === value, 'invalid_time', field + ' 时间无效');
  return time;
}

export function hash(value) {
  return createHash('sha256').update(stable(value)).digest('hex');
}

export function stable(value) {
  if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + stable(value[key])).join(',') + '}';
}

export function hexDigest(value, field) {
  check(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), 'invalid_digest', field + ' 摘要无效');
  return value;
}

export async function readRequest(stream) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    bytes += chunk.length;
    check(bytes <= 512 * 1024, 'request_too_large', '输入超过 512 KiB');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks)));
  } catch {
    throw new InputError('invalid_json', '请输入有效的 UTF-8 JSON');
  }
}
