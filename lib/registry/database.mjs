import { DatabaseSync } from 'node:sqlite';
import { check, hash, stable } from '../input.mjs';

const tables = `
  CREATE TABLE IF NOT EXISTS operations(
    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL,
    kind TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL CHECK(json_valid(body)),
    prev TEXT NOT NULL, digest TEXT NOT NULL UNIQUE
  ) STRICT;
  CREATE INDEX IF NOT EXISTS op_subject ON operations(kind,subject,seq);
  CREATE TABLE IF NOT EXISTS policy(
    id TEXT PRIMARY KEY, starts INTEGER NOT NULL UNIQUE,
    seq INTEGER NOT NULL REFERENCES operations(seq), raw TEXT NOT NULL CHECK(json_valid(raw))
  ) STRICT;
  CREATE TABLE IF NOT EXISTS facts(
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, policy TEXT NOT NULL REFERENCES policy(id),
    captured INTEGER NOT NULL, recorded INTEGER NOT NULL, seq INTEGER NOT NULL REFERENCES operations(seq),
    expires INTEGER NOT NULL, body TEXT NOT NULL CHECK(json_valid(body))
  ) STRICT;
  CREATE INDEX IF NOT EXISTS fact_lookup ON facts(scope,policy,captured,recorded);
  CREATE TABLE IF NOT EXISTS delegations(
    id TEXT PRIMARY KEY, site TEXT NOT NULL, cidr TEXT NOT NULL,
    starts INTEGER NOT NULL, until INTEGER, recorded INTEGER NOT NULL,
    seq INTEGER NOT NULL REFERENCES operations(seq), raw TEXT NOT NULL CHECK(json_valid(raw))
  ) STRICT;
  CREATE INDEX IF NOT EXISTS delegation_site ON delegations(site,starts,recorded);
  CREATE TABLE IF NOT EXISTS allocations(
    id TEXT PRIMARY KEY, site TEXT NOT NULL, segment TEXT NOT NULL, vehicle TEXT NOT NULL,
    delegation TEXT NOT NULL, cidr TEXT NOT NULL,
    starts INTEGER NOT NULL, until INTEGER, recorded INTEGER NOT NULL,
    seq INTEGER NOT NULL REFERENCES operations(seq), raw TEXT NOT NULL CHECK(json_valid(raw))
  ) STRICT;
  CREATE INDEX IF NOT EXISTS allocation_site ON allocations(site,segment,starts,recorded);
  CREATE TABLE IF NOT EXISTS delegation_closes(
    id TEXT PRIMARY KEY, delegation TEXT NOT NULL UNIQUE, effective INTEGER NOT NULL,
    recorded INTEGER NOT NULL, seq INTEGER NOT NULL REFERENCES operations(seq),
    raw TEXT NOT NULL CHECK(json_valid(raw))
  ) STRICT;
  CREATE TABLE IF NOT EXISTS allocation_closes(
    id TEXT PRIMARY KEY, allocation TEXT NOT NULL UNIQUE, effective INTEGER NOT NULL,
    recorded INTEGER NOT NULL, seq INTEGER NOT NULL REFERENCES operations(seq),
    raw TEXT NOT NULL CHECK(json_valid(raw))
  ) STRICT;
`;

const zero = '0'.repeat(64);
const parse = (row) => row ? { ...row, body: JSON.parse(row.body) } : null;

export class Registry {
  #db;

  constructor(path) {
    this.#db = new DatabaseSync(path);
    try {
      this.#db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
      this.#db.exec(tables);
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  close() {
    this.#db.close();
  }

  transact(write, action) {
    this.#db.exec(write ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      const result = action();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  head() {
    return parse(this.#db.prepare('SELECT * FROM operations ORDER BY seq DESC LIMIT 1').get());
  }

  operation(kind, subject) {
    return parse(this.#db.prepare('SELECT * FROM operations WHERE kind=? AND subject=? ORDER BY seq DESC LIMIT 1')
      .get(kind, subject));
  }

  append(kind, subject, at, body) {
    const head = this.head();
    check(!head || head.at <= at, 'late_operation', '收录时间早于上一办理动作');
    const seq = (head?.seq ?? 0) + 1;
    const prev = head?.digest ?? zero;
    const digest = hash({ seq, at, kind, subject, body, prev });
    this.#db.prepare('INSERT INTO operations VALUES (?,?,?,?,?,?,?)').run(seq, at, kind, subject, stable(body), prev, digest);
    return parse(this.#db.prepare('SELECT * FROM operations WHERE seq=?').get(seq));
  }

  list(kind, after, limit) {
    return this.#db.prepare('SELECT * FROM operations WHERE seq>? AND (? IS NULL OR kind=?) ORDER BY seq LIMIT ?')
      .all(after, kind, kind, limit).map(parse);
  }

  addPolicy(policy, operation) {
    this.#db.prepare('INSERT INTO policy VALUES (?,?,?,?)')
      .run(policy.id, policy.starts, operation.seq, stable(policy.raw));
  }

  policyExists(id) {
    return Boolean(this.#db.prepare('SELECT 1 FROM policy WHERE id=?').get(id));
  }

  policyAt(instant, known) {
    const result = this.#db.prepare(
      'SELECT p.raw FROM policy p JOIN operations o ON o.seq=p.seq WHERE o.at<=? AND p.starts<=? ORDER BY p.starts DESC LIMIT 1',
    ).get(known, instant);
    return result ? JSON.parse(result.raw) : null;
  }

  nextPolicy(at, known) {
    return this.#db.prepare(
      'SELECT p.id,p.starts FROM policy p JOIN operations o ON o.seq=p.seq WHERE p.starts>? AND o.at<=? ' +
      'ORDER BY p.starts LIMIT 1',
    ).get(at, known);
  }

  policyChanges(start, end) {
    return this.#db.prepare(
      'SELECT MAX(p.starts,o.at) AS effective FROM policy p JOIN operations o ON o.seq=p.seq ' +
      'WHERE MAX(p.starts,o.at)>? AND MAX(p.starts,o.at)<? ORDER BY effective',
    ).all(start, end).map(({ effective }) => effective);
  }

  factExists(id) {
    return Boolean(this.#db.prepare('SELECT 1 FROM facts WHERE id=?').get(id));
  }

  addFact(scope, policy, event, operation) {
    this.#db.prepare('INSERT INTO facts VALUES (?,?,?,?,?,?,?,?)').run(event.item.id, scope, policy,
      event.item.captured, operation.at, operation.seq, event.evidenceUntil, stable(event));
  }

  facts(scope, policy, capture, known) {
    const rows = this.#db.prepare(
      'SELECT body FROM facts WHERE scope=? AND policy=? AND captured<=? AND recorded<=? ORDER BY captured,id LIMIT 12001',
    ).all(scope, policy, capture, known);
    check(rows.length <= 12000, 'evidence_limit', '网段证据超过单次核验上限，请开启更窄的生效版本');
    return rows.map(({ body }) => JSON.parse(body));
  }

  factTimes(scope, recordedAfter, before) {
    return this.#db.prepare('SELECT captured,recorded,expires,body FROM facts WHERE scope=? AND captured<? ' +
      'AND recorded<? AND MAX(recorded,expires)>? LIMIT 3001').all(scope, before, before, recordedAfter)
      .map(parse);
  }

  scopeExists(key, known) {
    return Boolean(this.#db.prepare('SELECT 1 FROM facts WHERE scope=? AND recorded<=? LIMIT 1').get(key, known));
  }

  factsPage({ scope, from, to, known, after, limit, collector, kind, policy }) {
    return this.#db.prepare(
      'SELECT id,policy,captured,recorded,expires,body FROM facts ' +
      'WHERE scope=? AND captured>=? AND captured<? AND recorded<=? AND id>? ' +
      "AND (? IS NULL OR json_extract(body,'$.item.collector')=?) " +
      "AND (? IS NULL OR json_extract(body,'$.item.kind')=?) AND (? IS NULL OR policy=?) " +
      'ORDER BY id LIMIT ?',
    ).all(scope, from, to, known, after, collector, collector, kind, kind, policy, policy, limit + 1).map(parse);
  }

  factById(id) {
    const row = this.#db.prepare('SELECT scope,policy,captured,recorded,seq,body FROM facts WHERE id=?').get(id);
    return parse(row);
  }

  delegationById(id) {
    const row = this.#db.prepare('SELECT * FROM delegations WHERE id=?').get(id);
    return row ? { ...row, raw: JSON.parse(row.raw) } : null;
  }

  addDelegation(record, operation) {
    this.#db.prepare('INSERT INTO delegations VALUES (?,?,?,?,?,?,?,?)').run(record.id, record.site, record.cidr,
      record.starts, record.declaredUntil, operation.at, operation.seq, stable(record.raw));
  }

  addAllocation(record, operation) {
    this.#db.prepare('INSERT INTO allocations VALUES (?,?,?,?,?,?,?,?,?,?,?)').run(record.id, record.site,
      record.segment, record.vehicle, record.delegation, record.cidr, record.starts, record.declaredUntil,
      operation.at, operation.seq, stable(record.raw));
  }

  addClose(kind, record, target, operation) {
    const table = kind === 'delegation-close' ? 'delegation_closes' : 'allocation_closes';
    this.#db.prepare('INSERT INTO ' + table + ' VALUES (?,?,?,?,?,?)').run(record.id, target,
      record.effective, operation.at, operation.seq, stable(record.raw));
  }

  delegations(known) {
    return this.#db.prepare('SELECT * FROM delegations WHERE recorded<=? ORDER BY recorded,id')
      .all(known).map((row) => ({ ...row, raw: JSON.parse(row.raw) }));
  }

  allocations(known) {
    return this.#db.prepare('SELECT * FROM allocations WHERE recorded<=? ORDER BY recorded,id')
      .all(known).map((row) => ({ ...row, raw: JSON.parse(row.raw) }));
  }

  delegationCloses(known) {
    return this.#db.prepare('SELECT * FROM delegation_closes WHERE recorded<=? ORDER BY recorded,id')
      .all(known).map((row) => ({ ...row, raw: JSON.parse(row.raw) }));
  }

  allocationCloses(known) {
    return this.#db.prepare('SELECT * FROM allocation_closes WHERE recorded<=? ORDER BY recorded,id')
      .all(known).map((row) => ({ ...row, raw: JSON.parse(row.raw) }));
  }

  delegationClose(delegation) {
    const row = this.#db.prepare('SELECT * FROM delegation_closes WHERE delegation=?').get(delegation);
    return row ? { ...row, raw: JSON.parse(row.raw) } : null;
  }

  allocationClose(allocation) {
    const row = this.#db.prepare('SELECT * FROM allocation_closes WHERE allocation=?').get(allocation);
    return row ? { ...row, raw: JSON.parse(row.raw) } : null;
  }

  allocationById(id) {
    const row = this.#db.prepare('SELECT * FROM allocations WHERE id=?').get(id);
    return row ? { ...row, raw: JSON.parse(row.raw) } : null;
  }

  projectionPage(table, after) {
    const statement = table === 'policy' ? 'SELECT * FROM policy WHERE id>? ORDER BY id LIMIT 200' :
      table === 'delegations' ? 'SELECT * FROM delegations WHERE id>? ORDER BY id LIMIT 200' :
      table === 'allocations' ? 'SELECT * FROM allocations WHERE id>? ORDER BY id LIMIT 200' :
      table === 'delegation_closes' ? 'SELECT * FROM delegation_closes WHERE id>? ORDER BY id LIMIT 200' :
      table === 'allocation_closes' ? 'SELECT * FROM allocation_closes WHERE id>? ORDER BY id LIMIT 200' :
      'SELECT * FROM facts WHERE id>? ORDER BY id LIMIT 200';
    return this.#db.prepare(statement).all(after);
  }

  projectionCounts() {
    const count = (table) => this.#db.prepare('SELECT COUNT(*) AS total FROM ' + table).get().total;
    return { policy: count('policy'), facts: count('facts'), delegations: count('delegations'),
      allocations: count('allocations'), delegationCloses: count('delegation_closes'),
      allocationCloses: count('allocation_closes') };
  }

  anchor(at) {
    if (at === undefined) return this.anchor(this.head()?.seq ?? 0);
    const row = at === 0 ? { digest: zero } : this.#db.prepare('SELECT digest FROM operations WHERE seq=?').get(at);
    return row ? { sequence: at, digest: row.digest } : null;
  }
}
