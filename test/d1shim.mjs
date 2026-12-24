import { DatabaseSync } from "node:sqlite";
export function makeD1() {
  const db = new DatabaseSync(":memory:");
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    _run() { const st = db.prepare(sql); return st; },
    async first() { const r = db.prepare(sql).get(...args); return r ? { ...r } : null; },
    async all() { return { results: db.prepare(sql).all(...args).map((r) => ({ ...r })) }; },
    async run() { db.prepare(sql).run(...args); return { success: true }; },
    _exec() { const st = db.prepare(sql); return /^\s*(select|insert.*returning)/i.test(sql) ? st.all(...args) : st.run(...args); },
  });
  return { prepare: (sql) => stmt(sql), async batch(list) { db.exec("BEGIN"); try { const r = list.map((s) => s._exec()); db.exec("COMMIT"); return r; } catch (e) { db.exec("ROLLBACK"); throw e; } }, raw: db };
}
