// Ticked server: sync for the Ticked Android app + a remote MCP connector (OAuth) for Claude and ChatGPT.
// One file, no dependencies. Needs a D1 database bound as DB.
// The owner's password is chosen from the Ticked app the first time it connects (stored salted and hashed in D1),
// or can be fixed with a secret named OWNER_PASSWORD.
// Optional variable TZ (default Asia/Jerusalem) decides what "today" means for the AI tools.

const VERSION = "1.2.0";
const OWNER = "owner"; // the person who set the server up; their data came from before accounts existed
const MCP_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const ACCESS_TTL = 30 * 24 * 3600 * 1000;      // AI access token: 30 days
const REFRESH_TTL = 365 * 24 * 3600 * 1000;    // refresh token: a year
const CODE_TTL = 10 * 60 * 1000;
const KINDS = ["tasks", "lists", "habits", "habit_logs", "focus_sessions", "countdowns"];

// ---------------- small helpers ----------------
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const randomToken = (n = 32) => { const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a); };
const now = () => Date.now();
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
};
const json = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...CORS, ...extra } });
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function sameSecret(a, b) {
  const [x, y] = [await sha256("p:" + a), await sha256("p:" + b)];
  let d = 0; for (let i = 0; i < x.length; i++) d |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return d === 0;
}

// ---------------- database ----------------
const schemaReady = new WeakSet();
async function columns(db, table) {
  const { results } = await db.prepare(`PRAGMA table_info(${table})`).all();
  return results.map((r) => r.name);
}
async function ensureSchema(db) {
  if (schemaReady.has(db)) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS records (uid TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT, seq INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (uid, kind, id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT, expires INTEGER NOT NULL, created INTEGER NOT NULL, uid TEXT NOT NULL DEFAULT 'owner')"),
    db.prepare("CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, name TEXT, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL, uid TEXT NOT NULL DEFAULT 'owner')"),
    db.prepare("CREATE TABLE IF NOT EXISTS fails (at INTEGER NOT NULL, who TEXT NOT NULL DEFAULT '')"),
    db.prepare("CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE, name TEXT, pw TEXT, google_sub TEXT UNIQUE, gemini_key TEXT, created INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS invites (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, created INTEGER NOT NULL)"),
  ]);
  await migrate(db);
  await db.prepare("CREATE INDEX IF NOT EXISTS records_useq ON records (uid, seq)").run();
  schemaReady.add(db);
}
// Before 1.2.0 the server had one person and no accounts. Their rows move under the owner's account,
// in one transaction: if any step fails, nothing changes and the old table stays as it was.
async function migrate(db) {
  if (!(await columns(db, "records")).includes("uid")) {
    await db.batch([
      db.prepare("CREATE TABLE records_v2 (uid TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT, seq INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (uid, kind, id))"),
      db.prepare("INSERT INTO records_v2 (uid, kind, id, data, seq, deleted) SELECT 'owner', kind, id, data, seq, deleted FROM records"),
      db.prepare("DROP TABLE records"),
      db.prepare("ALTER TABLE records_v2 RENAME TO records"),
      db.prepare("INSERT INTO meta (k, v) VALUES ('migrated_1_2', ?) ON CONFLICT(k) DO NOTHING").bind(String(now())),
    ]);
  }
  for (const [table, col] of [["tokens", "uid TEXT NOT NULL DEFAULT 'owner'"], ["codes", "uid TEXT NOT NULL DEFAULT 'owner'"], ["fails", "who TEXT NOT NULL DEFAULT ''"]]) {
    if (!(await columns(db, table)).includes(col.split(" ")[0])) await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${col}`).run();
  }
}

async function nextSeq(db, n = 1) {
  const row = await db.prepare("INSERT INTO meta (k, v) VALUES ('seq', ?1) ON CONFLICT(k) DO UPDATE SET v = CAST(v AS INTEGER) + ?1 RETURNING v").bind(n).first();
  return Number(row.v); // the last number of the reserved block
}

// login protection: at most 10 wrong passwords in 15 minutes
async function tooManyFails(db, who = OWNER) {
  await db.prepare("DELETE FROM fails WHERE at < ?").bind(now() - 15 * 60 * 1000).run();
  const r = await db.prepare("SELECT COUNT(*) AS n FROM fails WHERE who = ?").bind(who).first();
  return r.n >= 10;
}
const addFail = (db, who = OWNER) => db.prepare("INSERT INTO fails (at, who) VALUES (?, ?)").bind(now(), who).run();
async function pbkdf2(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 5000 }, key, 256));
}
async function storedPassword(db) { const r = await db.prepare("SELECT v FROM meta WHERE k = 'pw'").first(); return r ? r.v : null; }
async function isClaimed(env) { return !!env.OWNER_PASSWORD || !!(await storedPassword(env.DB)); }
async function checkPassword(env, password) {
  if (await tooManyFails(env.DB)) return "locked";
  if (password && env.OWNER_PASSWORD && await sameSecret(password, env.OWNER_PASSWORD)) return "ok";
  const pw = !env.OWNER_PASSWORD && password ? await storedPassword(env.DB) : null;
  if (pw) { const [salt, h] = pw.split("$"); if (await sameSecret(await pbkdf2(password, salt), h)) return "ok"; }
  await addFail(env.DB);
  return "bad";
}
const hashPw = async (pw) => { const salt = randomToken(16); return salt + "$" + await pbkdf2(pw, salt); };
const normEmail = (e) => String(e || "").trim().toLowerCase();
const goodEmail = (e) => /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(e);
const userRow = (db, id) => db.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
/** Signs in with an email and password. The owner can also sign in by email once they linked one. Returns a user id, "locked" or "bad". */
async function checkEmailLogin(env, email, password) {
  const e = normEmail(email);
  if (await tooManyFails(env.DB, "e:" + e)) return "locked";
  const u = e ? await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(e).first() : null;
  if (u && u.id === OWNER) { const r = await checkPassword(env, password); return r === "ok" ? OWNER : r; }
  if (u && u.pw && password) { const [salt, h] = u.pw.split("$"); if (await sameSecret(await pbkdf2(String(password), salt), h)) return u.id; }
  await addFail(env.DB, "e:" + e);
  return "bad";
}

async function issueToken(db, kind, clientId, ttl, uid = OWNER) {
  const t = randomToken();
  await db.prepare("INSERT INTO tokens (hash, kind, client_id, expires, created, uid) VALUES (?, ?, ?, ?, ?, ?)").bind(await sha256(t), kind, clientId, now() + ttl, now(), uid).run();
  return t;
}
const APP_TTL = 10 * 365 * 24 * 3600 * 1000;
const appToken = (db, uid) => issueToken(db, "app", "app", APP_TTL, uid);
async function tokenRow(db, token, kinds) {
  if (!token) return null;
  const r = await db.prepare("SELECT * FROM tokens WHERE hash = ?").bind(await sha256(token)).first();
  if (!r || !kinds.includes(r.kind) || r.expires < now()) return null;
  return r;
}
const bearer = (req) => (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();

// ---------------- records ----------------
async function getRecords(db, uid, kind) {
  const { results } = await db.prepare("SELECT id, data FROM records WHERE uid = ? AND kind = ? AND deleted = 0").bind(uid, kind).all();
  return results.map((r) => JSON.parse(r.data));
}
async function getRecord(db, uid, kind, id) {
  const r = await db.prepare("SELECT data FROM records WHERE uid = ? AND kind = ? AND id = ? AND deleted = 0").bind(uid, kind, String(id)).first();
  return r ? JSON.parse(r.data) : null;
}
async function putRecord(db, uid, kind, id, data) {
  const seq = await nextSeq(db);
  await db.prepare("INSERT INTO records (uid, kind, id, data, seq, deleted) VALUES (?5, ?1, ?2, ?3, ?4, 0) ON CONFLICT(uid, kind, id) DO UPDATE SET data = ?3, seq = ?4, deleted = 0")
    .bind(kind, String(id), JSON.stringify(data), seq, uid).run();
  return seq;
}

// ---------------- sync API for the app ----------------
async function handleSync(req, env, uid) {
  const body = await req.json().catch(() => null);
  if (!body || typeof body !== "object") return json({ error: "bad_request" }, 400);
  const cursor = Number(body.cursor) || 0;
  const changes = Array.isArray(body.changes) ? body.changes : [];
  if (changes.length > 5000) return json({ error: "too_many_changes" }, 413);
  const pushed = new Set();
  if (changes.length) {
    const last = await nextSeq(env.DB, changes.length);
    let seq = last - changes.length;
    const stmts = [];
    for (const c of changes) {
      if (!KINDS.includes(c.kind) || c.id === undefined || c.id === null) continue;
      seq++;
      const id = String(c.id);
      pushed.add(c.kind + ":" + id + ":" + seq);
      if (c.deleted) stmts.push(env.DB.prepare("INSERT INTO records (uid, kind, id, data, seq, deleted) VALUES (?4, ?1, ?2, NULL, ?3, 1) ON CONFLICT(uid, kind, id) DO UPDATE SET data = NULL, seq = ?3, deleted = 1").bind(c.kind, id, seq, uid));
      else stmts.push(env.DB.prepare("INSERT INTO records (uid, kind, id, data, seq, deleted) VALUES (?5, ?1, ?2, ?3, ?4, 0) ON CONFLICT(uid, kind, id) DO UPDATE SET data = ?3, seq = ?4, deleted = 0").bind(c.kind, id, JSON.stringify(c.data), seq, uid));
    }
    for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
  }
  const { results } = await env.DB.prepare("SELECT kind, id, data, seq, deleted FROM records WHERE uid = ? AND seq > ? ORDER BY seq").bind(uid, cursor).all();
  const out = results.filter((r) => !pushed.has(r.kind + ":" + r.id + ":" + r.seq))
    .map((r) => ({ kind: r.kind, id: r.id, deleted: !!r.deleted, data: r.deleted ? null : JSON.parse(r.data) }));
  const top = await env.DB.prepare("SELECT v FROM meta WHERE k = 'seq'").first();
  return json({ cursor: top ? Number(top.v) : 0, changes: out });
}

// ---------------- dates in the owner's time zone ----------------
function todayEpochDay(tz) {
  const p = new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
  return Math.floor(Date.parse(p + "T00:00:00Z") / 86400000);
}
const dayToIso = (d) => new Date(d * 86400000).toISOString().slice(0, 10);
function isoToDay(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(s))) throw new Error("Use the date format YYYY-MM-DD.");
  const t = Date.parse(s + "T00:00:00Z"); if (isNaN(t)) throw new Error("Invalid date: " + s);
  return Math.floor(t / 86400000);
}
function hmToMin(s) {
  const m = /^(\d{1,2}):(\d{2})$/.exec(String(s)); if (!m || +m[1] > 23 || +m[2] > 59) throw new Error("Use the time format HH:MM (24h).");
  return +m[1] * 60 + +m[2];
}
const minToHm = (m) => String(Math.floor(m / 60)).padStart(2, "0") + ":" + String(m % 60).padStart(2, "0");
const PRI = ["none", "low", "medium", "high"];
function parsePriority(p) {
  if (p === undefined || p === null) return undefined;
  if (typeof p === "number" && p >= 0 && p <= 3) return Math.round(p);
  const i = PRI.indexOf(String(p).toLowerCase()); if (i >= 0) return i;
  throw new Error("priority must be none, low, medium or high.");
}

// ---------------- MCP tools ----------------
// A task is "waiting" while the task it waits for is still open; a "zombie" after 3 postpones,
// or two weeks in the inbox with no date (both counted from the last time the user dealt with it).
const ZOMBIE_POSTPONES = 3, ZOMBIE_INBOX_MS = 14 * 86400000;
const sinceReset = (t) => t.zombieAfter || 0;
const postponesSince = (t) => (t.postpones || []).filter((p) => (p.at || 0) > sinceReset(t)).length;
const isZombie = (t) => t.status === 0 && !t.isNote && (postponesSince(t) >= ZOMBIE_POSTPONES ||
  ((t.listId || 0) === 0 && t.dueDate == null && now() - Math.max(t.createdAt || 0, sinceReset(t)) > ZOMBIE_INBOX_MS));
const REASONS = { info: "חסר מידע", someone: "תלוי במישהו", heavy: "כבד מדי", mood: "לא בא לי" };
function taskView(t, listsById, byId) {
  return {
    id: t.id, title: t.title, description: t.description || undefined,
    list: t.listId ? (listsById.get(t.listId)?.name ?? "רשימה " + t.listId) : "כללי",
    priority: PRI[t.priority || 0], due_date: t.dueDate != null ? dayToIso(t.dueDate) : null,
    due_time: t.dueTime != null ? minToHm(t.dueTime) : null, end_time: t.endTime != null ? minToHm(t.endTime) : undefined,
    status: t.status === 1 ? "done" : t.status === 2 ? "won't do" : "open",
    tags: t.tags?.length ? t.tags : undefined, subtasks: t.subtasks?.length ? t.subtasks.map((s) => (s.done ? "[x] " : "[ ] ") + s.title) : undefined,
    repeats: t.repeat ? true : undefined, is_note: t.isNote || undefined,
    estimate_minutes: t.estimateMin || undefined,
    postponed: postponesSince(t) || undefined, zombie: isZombie(t) || undefined,
  };
}
function applyCommonFields(t, a) {
  if (a.estimate_minutes !== undefined) t.estimateMin = a.estimate_minutes ? Math.max(1, Math.round(Number(a.estimate_minutes))) : null;
}
function addSteps(t, steps) {
  let id = Date.now();
  const clean = (Array.isArray(steps) ? steps : []).map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12);
  return [...(t.subtasks || []), ...clean.map((title) => ({ id: id++, title, done: false }))];
}
function findList(lists, name) {
  if (name === undefined || name === null || name === "") return undefined;
  const n = String(name).trim().toLowerCase();
  if (["כללי", "inbox", "תיבת דואר נכנס"].includes(n)) return 0;
  const l = lists.find((x) => x.name.trim().toLowerCase() === n) || lists.find((x) => x.name.toLowerCase().includes(n));
  if (!l) throw new Error(`No list named "${name}". Lists: כללי, ${lists.map((x) => x.name).join(", ")}`);
  return l.id;
}
const activity = (t, text) => [...(t.activity || []), { at: now(), text }];

const TOOLS = [
  { name: "list_lists", description: "List the user's task lists in Ticked, with how many open tasks each has.", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
  { name: "list_tasks", description: "List tasks from Ticked. Filter by list name and/or by when: today (due today or overdue), tomorrow, week (next 7 days), overdue, nodate, all (all open tasks), zombie (postponed 3 times or stuck two weeks in the inbox), done (completed in the last 30 days).",
    inputSchema: { type: "object", properties: { list: { type: "string", description: "List name, e.g. עבודה. Leave out for all lists." }, when: { type: "string", enum: ["today", "tomorrow", "week", "overdue", "nodate", "all", "zombie", "done"] }, limit: { type: "integer", minimum: 1, maximum: 500 } } }, annotations: { readOnlyHint: true } },
  { name: "search_tasks", description: "Search tasks by words in the title, description, tags or subtasks.", inputSchema: { type: "object", properties: { query: { type: "string" }, include_done: { type: "boolean" } }, required: ["query"] }, annotations: { readOnlyHint: true } },
  { name: "get_task", description: "Get one task by id, with all its details.", inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] }, annotations: { readOnlyHint: true } },
  { name: "create_task", description: "Add a new task to Ticked. Dates are YYYY-MM-DD in the user's time zone, times HH:MM (24h).",
    inputSchema: { type: "object", properties: { title: { type: "string" }, description: { type: "string" }, list: { type: "string", description: "List name; default כללי (inbox)." }, priority: { type: "string", enum: PRI }, due_date: { type: "string" }, due_time: { type: "string" }, tags: { type: "array", items: { type: "string" } }, subtasks: { type: "array", items: { type: "string" } }, estimate_minutes: { type: "integer" } }, required: ["title"] } },
  { name: "update_task", description: "Change a task's title, description, list, priority, tags, date, time or estimate. Send only what changes. Send due_date as an empty string to remove the date. Rewording a stuck (zombie) task as a clear action clears its zombie mark.",
    inputSchema: { type: "object", properties: { id: { type: "integer" }, title: { type: "string" }, description: { type: "string" }, list: { type: "string" }, priority: { type: "string", enum: PRI }, due_date: { type: "string" }, due_time: { type: "string" }, tags: { type: "array", items: { type: "string" } }, estimate_minutes: { type: "integer" } }, required: ["id"] } },
  { name: "break_down_task", description: "Break a big or vague task into 3-5 short concrete steps. Make the first step tiny (2-3 minutes, e.g. open the folder and see what's missing). The steps are added as subtasks. Write the steps in the user's language.",
    inputSchema: { type: "object", properties: { id: { type: "integer" }, steps: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 8 }, replace_subtasks: { type: "boolean", description: "Remove the existing subtasks first." } }, required: ["id", "steps"] } },
  { name: "complete_task", description: "Mark a task as done. A repeating task moves to its next date when the phone syncs.", inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] } },
  { name: "reopen_task", description: "Mark a done task as open again.", inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] } },
  { name: "move_task_date", description: "Move a task to another day: give due_date (YYYY-MM-DD) or days (how many days to push it forward from its current date or from today). Moving it later counts as a postpone; give the reason if the user said why. A zombie task (postponed 3 times) should be reworded, broken down or archived instead, unless the user insists.",
    inputSchema: { type: "object", properties: { id: { type: "integer" }, due_date: { type: "string" }, days: { type: "integer" }, reason: { type: "string", enum: Object.keys(REASONS), description: "info = missing information, someone = waiting on someone, heavy = too big, mood = don't feel like it." } }, required: ["id"] } },
  { name: "archive_task", description: "Archive a task the user no longer wants to do (marked won't do, no penalty). Good for zombie tasks.", inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] } },
];

async function callTool(env, uid, name, a) {
  const db = env.DB, tz = env.TZ || "Asia/Jerusalem";
  const lists = (await getRecords(db, uid, "lists")).sort((x, y) => (x.sortOrder || 0) - (y.sortOrder || 0));
  const listsById = new Map(lists.map((l) => [l.id, l]));
  const today = todayEpochDay(tz);
  const mustTask = async (id) => { const t = await getRecord(db, uid, "tasks", id); if (!t) throw new Error("No task with id " + id); return t; };
  const allTasks = await getRecords(db, uid, "tasks");
  const byId = new Map(allTasks.map((t) => [t.id, t]));
  const view = (t) => taskView(t, listsById, byId);
  const label = env.AI_LABEL || "חיבור AI";
  switch (name) {
    case "list_lists": {
      const tasks = allTasks.filter((t) => t.status === 0 && !t.isNote);
      const count = (id) => tasks.filter((t) => (t.listId || 0) === id).length;
      return { today: dayToIso(today), lists: [{ name: "כללי", open_tasks: count(0) }, ...lists.map((l) => ({ name: l.name, open_tasks: count(l.id) }))] };
    }
    case "list_tasks": case "search_tasks": {
      let tasks = allTasks.filter((t) => !t.isNote);
      if (name === "search_tasks") {
        const q = String(a.query || "").toLowerCase().trim(); if (!q) throw new Error("query is empty");
        tasks = tasks.filter((t) => (a.include_done || t.status === 0) && [t.title, t.description, ...(t.tags || []), ...(t.subtasks || []).map((s) => s.title)].join(" ").toLowerCase().includes(q));
      } else {
        const listId = findList(lists, a.list);
        if (listId !== undefined) tasks = tasks.filter((t) => (t.listId || 0) === listId);
        const w = a.when || "all";
        if (w === "done") tasks = tasks.filter((t) => t.status === 1 && (t.completedAt || 0) > now() - 30 * 86400000);
        else {
          tasks = tasks.filter((t) => t.status === 0);
          const d = (t) => t.dueDate;
          if (w === "today") tasks = tasks.filter((t) => d(t) != null && d(t) <= today);
          else if (w === "zombie") tasks = tasks.filter(isZombie);
          else if (w === "tomorrow") tasks = tasks.filter((t) => d(t) === today + 1);
          else if (w === "week") tasks = tasks.filter((t) => d(t) != null && d(t) <= today + 7);
          else if (w === "overdue") tasks = tasks.filter((t) => d(t) != null && d(t) < today);
          else if (w === "nodate") tasks = tasks.filter((t) => d(t) == null);
        }
      }
      tasks.sort((x, y) => (x.dueDate ?? 1e9) - (y.dueDate ?? 1e9) || (y.priority || 0) - (x.priority || 0) || (x.dueTime ?? 9999) - (y.dueTime ?? 9999));
      const limit = Math.min(Number(a.limit) || 200, 500);
      return { today: dayToIso(today), count: tasks.length, tasks: tasks.slice(0, limit).map(view) };
    }
    case "get_task": { const t = await mustTask(a.id); return { ...view(t), comments: t.comments?.map((c) => c.text), postpone_reasons: (t.postpones || []).map((p) => REASONS[p.reason]).filter(Boolean) }; }
    case "create_task": {
      const title = String(a.title || "").trim(); if (!title) throw new Error("title is empty");
      const seq = await nextSeq(db);
      const t = { id: -seq, title, description: a.description ? String(a.description) : "", listId: findList(lists, a.list) ?? 0, priority: parsePriority(a.priority) ?? 0,
        dueDate: a.due_date ? isoToDay(a.due_date) : null, dueTime: a.due_time ? hmToMin(a.due_time) : null, tags: Array.isArray(a.tags) ? a.tags.map(String) : [],
        status: 0, createdAt: now(), sortOrder: now(), activity: [{ at: now(), text: "נוצרה דרך " + label }] };
      if (t.dueTime != null && t.dueDate == null) t.dueDate = today;
      applyCommonFields(t, a);
      if (a.subtasks) t.subtasks = addSteps(t, a.subtasks);
      await putRecord(db, uid, "tasks", t.id, t);
      return { created: view(t), note: "The task reaches the phone the next time Ticked syncs." };
    }
    case "update_task": {
      const t = await mustTask(a.id);
      if (a.title !== undefined) { const s = String(a.title).trim(); if (!s) throw new Error("title is empty"); t.title = s; }
      if (a.description !== undefined) t.description = String(a.description);
      if (a.list !== undefined) t.listId = findList(lists, a.list) ?? 0;
      if (a.priority !== undefined) t.priority = parsePriority(a.priority);
      if (a.tags !== undefined) t.tags = Array.isArray(a.tags) ? a.tags.map(String) : [];
      if (a.due_date !== undefined) t.dueDate = a.due_date === "" || a.due_date === null ? null : isoToDay(a.due_date);
      if (a.due_time !== undefined) t.dueTime = a.due_time === "" || a.due_time === null ? null : hmToMin(a.due_time);
      if (t.dueDate == null) { t.dueTime = null; t.endTime = null; }
      const wasZombie = isZombie(t);
      applyCommonFields(t, a);
      if (wasZombie && a.title !== undefined) t.zombieAfter = now();
      t.activity = activity(t, "עודכנה דרך " + label);
      await putRecord(db, uid, "tasks", t.id, t);
      return { updated: view(t) };
    }
    case "break_down_task": {
      const t = await mustTask(a.id);
      const steps = (Array.isArray(a.steps) ? a.steps : []).map((x) => String(x || "").trim()).filter(Boolean);
      if (!steps.length) throw new Error("steps is empty");
      if (a.replace_subtasks) t.subtasks = [];
      t.subtasks = addSteps(t, steps);
      if (isZombie(t)) t.zombieAfter = now();
      t.activity = activity(t, "פורקה לצעדים דרך " + label);
      await putRecord(db, uid, "tasks", t.id, t);
      return { updated: view(t) };
    }
    case "archive_task": {
      const t = await mustTask(a.id);
      t.status = 2; t.completedAt = now(); t.activity = activity(t, "הועברה לארכיון דרך " + label);
      await putRecord(db, uid, "tasks", t.id, t);
      return { archived: view(t) };
    }
    case "complete_task": case "reopen_task": {
      const t = await mustTask(a.id);
      const done = name === "complete_task";
      t.status = done ? 1 : 0; t.completedAt = done ? now() : null;
      t.activity = activity(t, (done ? "הושלמה" : "נפתחה מחדש") + " דרך " + label);
      await putRecord(db, uid, "tasks", t.id, t);
      return { [done ? "completed" : "reopened"]: view(t) };
    }
    case "move_task_date": {
      const t = await mustTask(a.id);
      const before = t.dueDate;
      if (a.due_date) t.dueDate = isoToDay(a.due_date);
      else if (Number.isInteger(a.days)) t.dueDate = Math.max(today, t.dueDate ?? today) + a.days;
      else throw new Error("Give due_date or days.");
      if (before != null && t.dueDate > before && t.status === 0) t.postpones = [...(t.postpones || []), { at: now(), reason: REASONS[a.reason] ? a.reason : "" }];
      t.activity = activity(t, "הוזזה ל־" + dayToIso(t.dueDate) + " דרך " + label);
      await putRecord(db, uid, "tasks", t.id, t);
      return { moved: view(t) };
    }
  }
  throw new Error("Unknown tool: " + name);
}

async function handleMcp(req, env, origin) {
  const resourceMeta = `${origin}/.well-known/oauth-protected-resource`;
  const unauthorized = () => new Response(JSON.stringify({ error: "invalid_token" }), { status: 401, headers: { "Content-Type": "application/json", "WWW-Authenticate": `Bearer resource_metadata="${resourceMeta}"`, ...CORS } });
  const tok = await tokenRow(env.DB, bearer(req), ["access"]);
  if (!tok) return unauthorized();
  if (tok.uid !== OWNER && !(await userRow(env.DB, tok.uid))) return unauthorized();
  if (req.method === "GET") return new Response("This server answers MCP over POST.", { status: 405, headers: { Allow: "POST", ...CORS } });
  if (req.method === "DELETE") return new Response(null, { status: 204, headers: CORS });
  let msg; try { msg = await req.json(); } catch { return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400); }
  const handleOne = async (m) => {
    if (!m || m.jsonrpc !== "2.0" || typeof m.method !== "string") return { jsonrpc: "2.0", id: m?.id ?? null, error: { code: -32600, message: "Invalid request" } };
    if (m.id === undefined || m.id === null) return null; // notification
    const ok = (result) => ({ jsonrpc: "2.0", id: m.id, result });
    switch (m.method) {
      case "initialize": {
        const asked = m.params?.protocolVersion;
        return ok({ protocolVersion: MCP_VERSIONS.includes(asked) ? asked : MCP_VERSIONS[0], capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "ticked", title: "Ticked", version: VERSION },
          instructions: "Ticked is the user's personal task app (Hebrew, English or Spanish; answer in the user's language). Dates are YYYY-MM-DD in the user's time zone. Look tasks up with list_tasks or search_tasks before changing them, and use the task id. Ticked fights procrastination: when the user wants to break a task down, use break_down_task with a tiny 2-3 minute first step; tasks marked zombie were postponed again and again, so suggest rewording them as a clear action, keeping only the next step, or archiving them." });
      }
      case "ping": return ok({});
      case "tools/list": return ok({ tools: TOOLS });
      case "tools/call": {
        const tool = TOOLS.find((t) => t.name === m.params?.name);
        if (!tool) return { jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "Unknown tool: " + m.params?.name } };
        try {
          const r = await callTool(env, tok.uid, tool.name, m.params?.arguments || {});
          return ok({ content: [{ type: "text", text: JSON.stringify(r, null, 1) }], structuredContent: r, isError: false });
        } catch (e) {
          return ok({ content: [{ type: "text", text: String(e.message || e) }], isError: true });
        }
      }
      case "resources/list": return ok({ resources: [] });
      case "prompts/list": return ok({ prompts: [] });
      default: return { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "Method not found: " + m.method } };
    }
  };
  if (Array.isArray(msg)) {
    const out = (await Promise.all(msg.map(handleOne))).filter(Boolean);
    return out.length ? json(out) : new Response(null, { status: 202, headers: CORS });
  }
  const r = await handleOne(msg);
  return r ? json(r) : new Response(null, { status: 202, headers: CORS });
}

// ---------------- OAuth (for Claude / ChatGPT custom connectors) ----------------
function authServerMeta(origin) {
  return { issuer: origin, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token`, registration_endpoint: `${origin}/register`,
    response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"], scopes_supported: ["tasks"],
    client_id_metadata_document_supported: true };
}
function goodRedirect(u) {
  let x; try { x = new URL(u); } catch { return false; }
  if (x.protocol === "https:") return true;
  if (x.protocol === "http:") return x.hostname === "localhost" || x.hostname === "127.0.0.1";
  return !["javascript:", "data:", "file:", "vbscript:", "blob:"].includes(x.protocol); // app schemes like claude:// or cursor://
}

// Find the app asking for access. Three ways an app can identify itself:
// 1. it registered through /register (dynamic client registration);
// 2. its client_id is an https URL of a JSON document describing it (Client ID Metadata Document);
// 3. it sends a client_id we have never seen and no document: we register it on the spot with the
//    redirect it asked for. That is no weaker than /register, which anyone can call; the password
//    on the consent page, which shows where access goes, is the real gate.
async function resolveClient(env, p) {
  const id = p.client_id ? String(p.client_id).slice(0, 500) : "";
  if (!id || !p.redirect_uri || !goodRedirect(p.redirect_uri)) return null;
  const row = await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(id).first();
  if (/^https:\/\//i.test(id)) {
    const fresh = row && now() - row.created < 24 * 3600 * 1000;
    if (fresh && JSON.parse(row.redirect_uris).includes(p.redirect_uri)) return row;
    const doc = await fetchClientDoc(id);
    if (!doc) return null;
    const uris = doc.redirect_uris.map(String).filter(goodRedirect);
    if (!uris.includes(p.redirect_uri)) return null;
    const name = String(doc.client_name || new URL(id).host).slice(0, 100);
    await env.DB.prepare("INSERT INTO clients (id, name, redirect_uris, created) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, redirect_uris = excluded.redirect_uris, created = excluded.created")
      .bind(id, name, JSON.stringify(uris), now()).run();
    return { id, name, redirect_uris: JSON.stringify(uris) };
  }
  if (row) return JSON.parse(row.redirect_uris).includes(p.redirect_uri) ? row : null;
  const { n } = await env.DB.prepare("SELECT COUNT(*) AS n FROM clients").first();
  if (n > 200) return null;
  await env.DB.prepare("INSERT INTO clients (id, name, redirect_uris, created) VALUES (?, ?, ?, ?)").bind(id, "", JSON.stringify([String(p.redirect_uri)]), now()).run();
  return { id, name: "", redirect_uris: JSON.stringify([String(p.redirect_uri)]) };
}

async function fetchClientDoc(url) {
  let u; try { u = new URL(url); } catch { return null; }
  if (u.protocol !== "https:" || u.username || u.password || !u.pathname || u.pathname === "/") return null;
  try {
    const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 5000);
    const r = await fetch(u.toString(), { headers: { Accept: "application/json" }, redirect: "manual", signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) return null;
    const text = await r.text();
    if (text.length > 10000) return null;
    const doc = JSON.parse(text);
    if (!doc || doc.client_id !== url || !Array.isArray(doc.redirect_uris) || !doc.redirect_uris.length) return null;
    return doc;
  } catch { return null; }
}

async function handleRegister(req, env) {
  const b = await req.json().catch(() => ({}));
  const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.map(String) : [];
  if (!uris.length || !uris.every(goodRedirect)) return json({ error: "invalid_redirect_uri" }, 400);
  const { n } = await env.DB.prepare("SELECT COUNT(*) AS n FROM clients").first();
  if (n > 200) return json({ error: "too_many_clients" }, 429);
  const id = "c_" + randomToken(16);
  await env.DB.prepare("INSERT INTO clients (id, name, redirect_uris, created) VALUES (?, ?, ?, ?)").bind(id, String(b.client_name || "").slice(0, 100), JSON.stringify(uris), now()).run();
  return json({ client_id: id, client_name: b.client_name, redirect_uris: uris, token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], client_id_issued_at: Math.floor(now() / 1000) }, 201);
}

async function claimPassword(env, pw, code) {
  if (await isClaimed(env)) return "already_set";
  if (env.SETUP_CODE) {
    if (await tooManyFails(env.DB)) return "locked";
    if (!code || !(await sameSecret(String(code).trim(), String(env.SETUP_CODE).trim()))) { await addFail(env.DB); return "bad_code"; }
  }
  if (pw.length < 8) return "short_password";
  const salt = randomToken(16), h = await pbkdf2(pw, salt);
  await env.DB.prepare("INSERT INTO meta (k, v) VALUES ('pw', ?) ON CONFLICT(k) DO NOTHING").bind(salt + "$" + h).run();
  const stored = await storedPassword(env.DB);
  return stored && stored === salt + "$" + h ? "ok" : "already_set";
}
function setupPage(origin, err, env) {
  return page("Ticked", `<h1>הגדרת שרת Ticked</h1><p>בחר סיסמה לשרת. היא תשמש לחיבור האפליקציה ולאישור חיבורי AI.${env && env.SETUP_CODE ? " צריך גם את קוד ההגדרה שקיבלת." : " מי שקובע ראשון את הסיסמה הוא הבעלים, אז כדאי לעשות את זה עכשיו."}</p>
${err ? `<p class="err">${esc(err)}</p>` : ""}<form method="post" action="/setup">${env && env.SETUP_CODE ? '<input name="setup_code" placeholder="קוד הגדרה" autocomplete="off" required>' : ""}<input type="password" name="password" placeholder="סיסמה (8 תווים לפחות)" autocomplete="new-password" required minlength="8">
<input type="password" name="password2" placeholder="שוב את אותה סיסמה" autocomplete="new-password" required minlength="8"><button type="submit">שמור סיסמה</button></form>`);
}
function page(title, body) {
  return new Response(`<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;background:#eef0f3;color:#1c2130;margin:0;padding:24px;display:flex;justify-content:center}
.card{background:#fff;border-radius:18px;padding:24px;max-width:420px;width:100%;box-shadow:0 2px 12px #0001}h1{font-size:22px;margin:0 0 8px}
p{color:#5a5f6a;line-height:1.5}input{width:100%;box-sizing:border-box;font-size:17px;padding:12px;border:1px solid #ccd;border-radius:12px;margin:10px 0}
button{width:100%;font-size:17px;padding:12px;border:0;border-radius:12px;background:#4a7dff;color:#fff;margin-top:6px}button.no{background:#e6e8ee;color:#1c2130}
.err{color:#e5484d}code{direction:ltr;display:inline-block;background:#f2f3f6;padding:2px 6px;border-radius:6px}</style></head><body><div class="card">${body}</div></body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8", "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*", "Referrer-Policy": "no-referrer" } });
}

async function handleAuthorize(req, env, url) {
  const p = req.method === "POST" ? Object.fromEntries(await req.formData()) : Object.fromEntries(url.searchParams);
  if (!(await isClaimed(env))) return page("Ticked", "<h1>השרת עוד לא הוגדר</h1><p>קודם פותחים את כתובת השרת בדפדפן ובוחרים סיסמה. אחר כך מוסיפים את המחבר.</p>");
  const client = await resolveClient(env, p);
  if (!client) return page("שגיאה", "<h1>חיבור לא מוכר</h1><p>האפליקציה שביקשה גישה לא הזדהתה כמו שצריך, אז לא ניתנה גישה. נסה להוסיף את המחבר מחדש.</p>");
  const uris = JSON.parse(client.redirect_uris);
  if (!uris.includes(p.redirect_uri)) return page("שגיאה", "<h1>כתובת חזרה לא תואמת</h1><p>הבקשה לא תואמת את מה שנרשם. לא ניתנה גישה.</p>");
  const back = (params) => { const u = new URL(p.redirect_uri); for (const [k, v] of Object.entries(params)) if (v !== undefined) u.searchParams.set(k, v); return Response.redirect(u.toString(), 302); };
  if (p.response_type !== "code") return back({ error: "unsupported_response_type", state: p.state });
  if (!p.code_challenge || (p.code_challenge_method || "plain") !== "S256") return back({ error: "invalid_request", error_description: "PKCE S256 required", state: p.state });
  const host = new URL(p.redirect_uri).host || p.redirect_uri;
  const hidden = ["client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "state", "scope", "resource"].map((k) => p[k] !== undefined ? `<input type="hidden" name="${k}" value="${esc(p[k])}">` : "").join("");
  const form = (err) => page("חיבור ל־Ticked", `<h1>לתת גישה למשימות שלך?</h1>
<p><b>${esc(client.name || "אפליקציה")}</b> (<code>${esc(host)}</code>) מבקשת לקרוא את המשימות והרשימות שלך ב־Ticked, להוסיף משימות, לעדכן אותן ולסמן אותן כבוצעו.</p>
${err ? `<p class="err">${esc(err)}</p>` : ""}<form method="post" action="/authorize">${hidden}
<input type="email" name="email" placeholder="אימייל (את הבעלים של השרת: להשאיר ריק)" autocomplete="username" value="${esc(p.email || "")}">
<input type="password" name="password" placeholder="סיסמה" autocomplete="current-password" required>
<button type="submit" name="decision" value="allow">אשר גישה</button><button class="no" type="submit" name="decision" value="deny">לא עכשיו</button></form>`);
  if (req.method === "GET") return form();
  if (p.decision !== "allow") return back({ error: "access_denied", state: p.state });
  const r = normEmail(p.email) ? await checkEmailLogin(env, p.email, p.password) : ((await checkPassword(env, p.password)) === "ok" ? OWNER : "bad");
  if (r === "locked") return form("יותר מדי ניסיונות שגויים. נסה שוב בעוד רבע שעה.");
  if (r === "bad") return form(normEmail(p.email) ? "האימייל או הסיסמה לא נכונים." : "הסיסמה לא נכונה.");
  const code = randomToken();
  await env.DB.prepare("INSERT INTO codes (hash, client_id, redirect_uri, challenge, expires, uid) VALUES (?, ?, ?, ?, ?, ?)").bind(await sha256(code), client.id, p.redirect_uri, p.code_challenge, now() + CODE_TTL, r).run();
  return back({ code, state: p.state });
}

async function handleToken(req, env) {
  const ct = req.headers.get("Content-Type") || "";
  const p = ct.includes("application/json") ? await req.json().catch(() => ({})) : Object.fromEntries(await req.formData().catch(() => new FormData()));
  const basic = (req.headers.get("Authorization") || "").match(/^Basic\s+(.+)$/i);
  if (basic && !p.client_id) { try { p.client_id = decodeURIComponent(atob(basic[1]).split(":")[0]); } catch {} }
  const fail = (error, d) => json({ error, error_description: d }, 400, { "Cache-Control": "no-store" });
  const tokens = async (clientId, uid) => ({ access_token: await issueToken(env.DB, "access", clientId, ACCESS_TTL, uid), token_type: "Bearer", expires_in: Math.floor(ACCESS_TTL / 1000),
    refresh_token: await issueToken(env.DB, "refresh", clientId, REFRESH_TTL, uid), scope: "tasks" });
  if (p.grant_type === "authorization_code") {
    const row = p.code ? await env.DB.prepare("SELECT * FROM codes WHERE hash = ?").bind(await sha256(p.code)).first() : null;
    if (row) await env.DB.prepare("DELETE FROM codes WHERE hash = ?").bind(row.hash).run(); // one use only
    if (!row || row.expires < now()) return fail("invalid_grant", "code expired or unknown");
    if (row.client_id !== p.client_id || row.redirect_uri !== p.redirect_uri) return fail("invalid_grant", "client or redirect mismatch");
    const challenge = b64url(await crypto.subtle.digest("SHA-256", enc.encode(String(p.code_verifier || ""))));
    if (challenge !== row.challenge) return fail("invalid_grant", "PKCE check failed");
    return json(await tokens(row.client_id, row.uid || OWNER), 200, { "Cache-Control": "no-store" });
  }
  if (p.grant_type === "refresh_token") {
    const row = await tokenRow(env.DB, p.refresh_token, ["refresh"]);
    if (!row || (p.client_id && p.client_id !== row.client_id)) return fail("invalid_grant", "refresh token unknown or expired");
    await env.DB.prepare("DELETE FROM tokens WHERE hash = ?").bind(row.hash).run(); // rotate
    return json(await tokens(row.client_id, row.uid || OWNER), 200, { "Cache-Control": "no-store" });
  }
  return fail("unsupported_grant_type");
}

// ---------------- Gemini (the owner's own Google AI Studio key, kept on this server) ----------------
const GEMINI = "https://generativelanguage.googleapis.com/v1beta";
// Each person keeps their own key: the owner's stays where 1.1.0 put it, everyone else's is on their account.
const geminiKey = async (db, uid) => uid === OWNER
  ? (await db.prepare("SELECT v FROM meta WHERE k = 'gemini_key'").first())?.v || null
  : (await userRow(db, uid))?.gemini_key || null;
const setGeminiKey = (db, uid, key) => uid === OWNER
  ? (key ? db.prepare("INSERT INTO meta (k, v) VALUES ('gemini_key', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(key) : db.prepare("DELETE FROM meta WHERE k = 'gemini_key'")).run()
  : db.prepare("UPDATE users SET gemini_key = ? WHERE id = ?").bind(key || null, uid).run();
async function handleAi(req, env, what, uid) {
  const db = env.DB;
  if (what === "status") return json({ has_key: !!(await geminiKey(db, uid)) });
  if (what === "key") {
    if (req.method === "DELETE") { await setGeminiKey(db, uid, null); return json({ ok: true }); }
    if (req.method !== "POST") return json({ error: "method" }, 405);
    const b = await req.json().catch(() => ({}));
    const key = String(b.key || "").trim();
    if (key.length < 20 || key.length > 200 || /\s/.test(key)) return json({ error: "bad_key" }, 400);
    const r = await fetch(`${GEMINI}/models?pageSize=1`, { headers: { "x-goog-api-key": key } }).catch(() => null);
    if (!r) return json({ error: "unreachable" }, 502);
    if (r.status === 400 || r.status === 401 || r.status === 403) return json({ error: "bad_key" }, 400);
    if (!r.ok) return json({ error: "gemini_" + r.status }, 502);
    await setGeminiKey(db, uid, key);
    return json({ ok: true });
  }
  // generate: { system, prompt, json, model }
  const key = await geminiKey(db, uid);
  if (!key) return json({ error: "no_key" }, 409);
  const b = await req.json().catch(() => ({}));
  const prompt = String(b.prompt || "").slice(0, 30000), system = String(b.system || "").slice(0, 5000);
  if (!prompt) return json({ error: "empty" }, 400);
  const model = /^[\w.-]{1,60}$/.test(String(b.model || "")) ? b.model : "gemini-2.5-flash";
  const body = { contents: [{ role: "user", parts: [{ text: prompt }] }] };
  if (system) body.systemInstruction = { parts: [{ text: system }] };
  if (b.json) body.generationConfig = { responseMimeType: "application/json" };
  const r = await fetch(`${GEMINI}/models/${encodeURIComponent(model)}:generateContent`, { method: "POST", headers: { "Content-Type": "application/json", "x-goog-api-key": key }, body: JSON.stringify(body) }).catch(() => null);
  if (!r) return json({ error: "unreachable" }, 502);
  if (!r.ok) return json({ error: r.status === 429 ? "quota" : r.status === 404 ? "model" : (r.status === 400 || r.status === 403) ? "bad_key" : "gemini_" + r.status }, r.status === 429 ? 429 : 502);
  const out = await r.json().catch(() => ({}));
  const text = (out.candidates?.[0]?.content?.parts || []).map((p) => p.text || "").join("");
  return json({ text });
}

// ---------------- accounts (1.2.0) ----------------
// The owner set the server up and keeps signing in with the server password. Other people get their own
// account, with an email and password or with Google, and see only their own tasks. New accounts need an
// invite code from the owner unless the owner opened sign-up to everyone.
const setting = async (db, k) => (await db.prepare("SELECT v FROM meta WHERE k = ?").bind("s_" + k).first())?.v ?? null;
const setSetting = (db, k, v) => v === null || v === ""
  ? db.prepare("DELETE FROM meta WHERE k = ?").bind("s_" + k).run()
  : db.prepare("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind("s_" + k, String(v)).run();
const INVITE_TTL = 14 * 86400000;
async function useInvite(db, code) {
  if ((await setting(db, "signup")) === "open") return true;
  const c = String(code || "").replace(/[\s-]/g, "").toUpperCase();
  if (!c) return false;
  const h = await sha256("inv:" + c);
  const row = await db.prepare("SELECT * FROM invites WHERE hash = ?").bind(h).first();
  if (!row || row.expires < now()) return false;
  await db.prepare("DELETE FROM invites WHERE hash = ?").bind(h).run(); // one use only
  return true;
}
async function newInvite(db) {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", a = new Uint8Array(8); crypto.getRandomValues(a);
  const c = [...a].map((x) => abc[x % abc.length]).join("");
  await db.prepare("DELETE FROM invites WHERE expires < ?").bind(now()).run();
  await db.prepare("INSERT INTO invites (hash, expires, created) VALUES (?, ?, ?)").bind(await sha256("inv:" + c), now() + INVITE_TTL, now()).run();
  return { code: c.slice(0, 4) + "-" + c.slice(4), expires: now() + INVITE_TTL };
}
async function me(env, uid) {
  const u = await userRow(env.DB, uid);
  if (uid === OWNER) return { id: OWNER, owner: true, email: u?.email || null, name: u?.name || null, google: !!u?.google_sub, has_password: true };
  return u ? { id: u.id, owner: false, email: u.email, name: u.name, google: !!u.google_sub, has_password: !!u.pw } : null;
}
async function createUser(db, { email, name, pw, google_sub }) {
  const id = "u_" + randomToken(10);
  await db.prepare("INSERT INTO users (id, email, name, pw, google_sub, created) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, email || null, name ? String(name).slice(0, 80) : null, pw || null, google_sub || null, now()).run();
  return id;
}

// Google sign-in: the app gets an ID token from Google and the server checks it here, with Google's
// public keys. Only tokens made for this server's Google client id are accepted.
let googleKeys = null, googleKeysAt = 0;
async function googleKey(kid) {
  if (!googleKeys || now() - googleKeysAt > 3600 * 1000 || !googleKeys.find((k) => k.kid === kid)) {
    const r = await fetch("https://www.googleapis.com/oauth2/v3/certs");
    if (!r.ok) throw new Error("google_keys_" + r.status);
    googleKeys = (await r.json()).keys || []; googleKeysAt = now();
  }
  return googleKeys.find((k) => k.kid === kid) || null;
}
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
async function verifyGoogle(idToken, clientId) {
  const parts = String(idToken || "").split(".");
  if (parts.length !== 3 || !clientId) return null;
  let head, body; try { head = JSON.parse(new TextDecoder().decode(unb64(parts[0]))); body = JSON.parse(new TextDecoder().decode(unb64(parts[1]))); } catch { return null; }
  if (head.alg !== "RS256" || !head.kid) return null;
  const jwk = await googleKey(head.kid); if (!jwk) return null;
  const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const good = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, unb64(parts[2]), enc.encode(parts[0] + "." + parts[1]));
  if (!good) return null;
  const aud = Array.isArray(body.aud) ? body.aud : [body.aud];
  if (!["accounts.google.com", "https://accounts.google.com"].includes(body.iss) || !aud.includes(clientId) || !(body.exp * 1000 > now()) || !body.sub) return null;
  if (body.email && body.email_verified !== true && body.email_verified !== "true") return null;
  return { sub: String(body.sub), email: body.email ? normEmail(body.email) : null, name: body.name || null };
}

async function handleAccounts(req, env, path, origin) {
  if (path !== "/api/signup" && path !== "/api/login/google") return null;
  const db = env.DB;
  const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};
  if (path === "/api/signup" && req.method === "POST") {
    if (!(await isClaimed(env))) return json({ error: "not_claimed" }, 409);
    const email = normEmail(body.email), pw = String(body.password || "");
    if (!goodEmail(email)) return json({ error: "bad_email" }, 400);
    if (pw.length < 8) return json({ error: "short_password" }, 400);
    if (await tooManyFails(db, "signup")) return json({ error: "locked" }, 429);
    if (await db.prepare("SELECT id FROM users WHERE email = ?").bind(email).first()) return json({ error: "email_taken" }, 409);
    if (!(await useInvite(db, body.invite))) { await addFail(db, "signup"); return json({ error: "bad_invite" }, 403); }
    const uid = await createUser(db, { email, name: body.name, pw: await hashPw(pw) });
    return json({ token: await appToken(db, uid), version: VERSION, user: await me(env, uid) });
  }
  if (path === "/api/login/google" && req.method === "POST") {
    const clientId = await setting(db, "google_client_id");
    if (!clientId) return json({ error: "google_off" }, 409);
    const g = await verifyGoogle(body.id_token, clientId).catch(() => null);
    if (!g) return json({ error: "bad_google_token" }, 401);
    let u = await db.prepare("SELECT * FROM users WHERE google_sub = ?").bind(g.sub).first();
    if (!u && g.email) {
      u = await db.prepare("SELECT * FROM users WHERE email = ?").bind(g.email).first();
      if (u) await db.prepare("UPDATE users SET google_sub = ? WHERE id = ?").bind(g.sub, u.id).run(); // same verified email: the same person
    }
    if (!u) {
      if (!(await useInvite(db, body.invite))) return json({ error: "needs_invite", email: g.email }, 403);
      u = await userRow(db, await createUser(db, { email: g.email, name: g.name, google_sub: g.sub }));
    }
    return json({ token: await appToken(db, u.id), version: VERSION, user: await me(env, u.id) });
  }
  return null;
}

// Requests from a signed-in app. Returns null when the path isn't one of these.
async function handleAccountApi(req, env, path, t) {
  if (!(path === "/api/me" || path.startsWith("/api/account") || path.startsWith("/api/admin/"))) return null;
  const db = env.DB, uid = t.uid || OWNER, owner = uid === OWNER;
  const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};
  if (path === "/api/me") return json(await me(env, uid));
  if (path === "/api/account/name" && req.method === "POST") {
    const name = String(body.name || "").trim().slice(0, 80);
    await db.prepare("INSERT INTO users (id, name, created) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name").bind(uid, name || null, now()).run();
    return json(await me(env, uid));
  }
  if (path === "/api/account/password" && req.method === "POST") {
    if (owner) return json({ error: "owner_uses_server_password" }, 409);
    const u = await userRow(db, uid), pw = String(body.password || "");
    if (pw.length < 8) return json({ error: "short_password" }, 400);
    if (u.pw) { const r = await checkEmailLogin(env, u.email, body.old_password); if (r === "locked") return json({ error: "locked" }, 429); if (r !== uid) return json({ error: "bad_password" }, 401); }
    await db.prepare("UPDATE users SET pw = ? WHERE id = ?").bind(await hashPw(pw), uid).run();
    await db.prepare("DELETE FROM tokens WHERE uid = ? AND hash != ?").bind(uid, t.hash).run(); // sign out everywhere else
    return json({ ok: true });
  }
  if (path === "/api/account/email" && req.method === "POST" && owner) {
    // the owner may add an email, so they can also sign in by email or with Google
    const email = normEmail(body.email);
    if (email && !goodEmail(email)) return json({ error: "bad_email" }, 400);
    const other = email ? await db.prepare("SELECT id FROM users WHERE email = ? AND id != ?").bind(email, OWNER).first() : null;
    if (other) return json({ error: "email_taken" }, 409);
    await db.prepare("INSERT INTO users (id, email, created) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET email = excluded.email").bind(OWNER, email || null, now()).run();
    return json(await me(env, uid));
  }
  if (path === "/api/account/google" && req.method === "POST") {
    // link Google to the signed-in account
    const clientId = await setting(db, "google_client_id");
    if (!clientId) return json({ error: "google_off" }, 409);
    const g = await verifyGoogle(body.id_token, clientId).catch(() => null);
    if (!g) return json({ error: "bad_google_token" }, 401);
    const other = await db.prepare("SELECT id FROM users WHERE google_sub = ? AND id != ?").bind(g.sub, uid).first();
    if (other) return json({ error: "google_taken" }, 409);
    await db.prepare("INSERT INTO users (id, google_sub, created) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET google_sub = excluded.google_sub").bind(uid, g.sub, now()).run();
    return json(await me(env, uid));
  }
  if (path === "/api/account" && req.method === "DELETE") {
    if (owner) return json({ error: "owner_cannot_delete" }, 409);
    await db.batch([db.prepare("DELETE FROM records WHERE uid = ?").bind(uid), db.prepare("DELETE FROM tokens WHERE uid = ?").bind(uid), db.prepare("DELETE FROM users WHERE id = ?").bind(uid)]);
    return json({ ok: true });
  }
  // the owner's controls
  if (path.startsWith("/api/admin/")) {
    if (!owner) return json({ error: "owner_only" }, 403);
    if (path === "/api/admin/settings") {
      if (req.method === "POST") {
        if (body.signup !== undefined) await setSetting(db, "signup", body.signup === "open" ? "open" : "invite");
        if (body.google_client_id !== undefined) {
          const id = String(body.google_client_id || "").trim();
          if (id && !/^[\w-]{5,100}\.apps\.googleusercontent\.com$/.test(id)) return json({ error: "bad_client_id" }, 400);
          await setSetting(db, "google_client_id", id);
        }
      }
      return json({ signup: (await setting(db, "signup")) || "invite", google_client_id: (await setting(db, "google_client_id")) || "" });
    }
    if (path === "/api/admin/invite" && req.method === "POST") return json(await newInvite(db));
    if (path === "/api/admin/users") {
      const { results } = await db.prepare("SELECT u.id, u.email, u.name, u.created, u.google_sub IS NOT NULL AS google, (SELECT COUNT(*) FROM records r WHERE r.uid = u.id AND r.kind = 'tasks' AND r.deleted = 0) AS tasks FROM users u WHERE u.id != 'owner' ORDER BY u.created").all();
      return json({ users: results.map((r) => ({ ...r, google: !!r.google })) });
    }
    const m = path.match(/^\/api\/admin\/users\/(u_[0-9a-f]{20})$/);
    if (m && req.method === "DELETE") {
      await db.batch([db.prepare("DELETE FROM records WHERE uid = ?").bind(m[1]), db.prepare("DELETE FROM tokens WHERE uid = ?").bind(m[1]), db.prepare("DELETE FROM users WHERE id = ?").bind(m[1])]);
      return json({ ok: true });
    }
  }
  return null;
}

// ---------------- router ----------------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = url.origin;
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (!env.DB) return page("Ticked", "<h1>חסר מסד נתונים</h1><p>צריך לחבר ל־Worker מסד D1 בשם המשתנה <code>DB</code> (Settings ← Bindings).</p>");
    await ensureSchema(env.DB);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    try {
      if (path === "/" && !(await isClaimed(env))) return setupPage(origin, "", env);
      if (path === "/") return page("Ticked", `<h1>שרת Ticked פועל ✓</h1><p>כתובת לאפליקציה: <code>${esc(origin)}</code></p><p>כתובת מחבר ל־Claude או ChatGPT: <code>${esc(origin)}/mcp</code></p><p>גרסה ${VERSION}</p>`);
      if (path.startsWith("/.well-known/oauth-authorization-server") || path.startsWith("/.well-known/openid-configuration") || path === "/mcp/.well-known/openid-configuration") return json(authServerMeta(origin));
      if (path.startsWith("/.well-known/oauth-protected-resource")) return json({ resource: `${origin}/mcp`, authorization_servers: [origin], scopes_supported: ["tasks"], bearer_methods_supported: ["header"], resource_name: "Ticked" });
      if (path === "/register" && req.method === "POST") return await handleRegister(req, env);
      if (path === "/authorize") return await handleAuthorize(req, env, url);
      if (path === "/token" && req.method === "POST") return await handleToken(req, env);
      if (path === "/mcp" || path === "/sse") return await handleMcp(req, env, origin);
      if (path === "/api/claim" && req.method === "POST") {
        // first connection from the app: the owner chooses the password. Works once.
        const b = await req.json().catch(() => ({}));
        const r = await claimPassword(env, String(b.password || ""), b.setup_code);
        if (r !== "ok") return json({ error: r }, r === "short_password" ? 400 : r === "bad_code" ? 403 : r === "locked" ? 429 : 409);
        return json({ token: await appToken(env.DB, OWNER), version: VERSION });
      }
      if (path === "/setup" && req.method === "POST") {
        const f = Object.fromEntries(await req.formData());
        const pw = String(f.password || "");
        if (pw !== String(f.password2 || "")) return setupPage(origin, "שתי הסיסמאות לא זהות.", env);
        const r = await claimPassword(env, pw, f.setup_code);
        if (r === "bad_code") return setupPage(origin, "קוד ההגדרה שגוי.", env);
        if (r === "locked") return setupPage(origin, "יותר מדי ניסיונות. נסה שוב בעוד רבע שעה.", env);
        if (r === "short_password") return setupPage(origin, "הסיסמה צריכה להיות באורך 8 תווים לפחות.", env);
        if (r !== "ok") return page("Ticked", "<h1>הסיסמה כבר נקבעה</h1><p>לשרת הזה כבר יש סיסמה.</p>");
        return page("Ticked", `<h1>הסיסמה נשמרה ✓</h1><p>השרת מוכן. באפליקציה מתחברים עם הכתובת <code>${esc(origin)}</code> והסיסמה הזו, וב־Claude או ב־ChatGPT מוסיפים מחבר עם הכתובת <code>${esc(origin)}/mcp</code>.</p>`);
      }
      if (path === "/api/info") return json({ version: VERSION, claimed: await isClaimed(env), accounts: true,
        signup: (await setting(env.DB, "signup")) || "invite", google_client_id: (await setting(env.DB, "google_client_id")) || null });
      if (path === "/api/login" && req.method === "POST") {
        const b = await req.json().catch(() => ({}));
        if (normEmail(b.email)) {
          const r = await checkEmailLogin(env, b.email, b.password);
          if (r === "locked") return json({ error: "locked" }, 429);
          if (r === "bad") return json({ error: "bad_password" }, 401);
          return json({ token: await appToken(env.DB, r), version: VERSION, user: await me(env, r) });
        }
        const r = await checkPassword(env, b.password);
        if (r === "locked") return json({ error: "locked" }, 429);
        if (r !== "ok") return json({ error: "bad_password" }, 401);
        return json({ token: await appToken(env.DB, OWNER), version: VERSION, user: await me(env, OWNER) });
      }
      { const r = await handleAccounts(req, env, path, origin); if (r) return r; }
      if (path.startsWith("/api/")) {
        const t = await tokenRow(env.DB, bearer(req), ["app"]);
        if (!t) return json({ error: "unauthorized" }, 401);
        const uid = t.uid || OWNER;
        if (uid !== OWNER && !(await userRow(env.DB, uid))) return json({ error: "unauthorized" }, 401);
        if (path === "/api/sync" && req.method === "POST") return await handleSync(req, env, uid);
        if (path === "/api/logout" && req.method === "POST") { await env.DB.prepare("DELETE FROM tokens WHERE hash = ?").bind(t.hash).run(); return json({ ok: true }); }
        if (path === "/api/disconnect-ai" && req.method === "POST") { await env.DB.prepare("DELETE FROM tokens WHERE kind IN ('access','refresh') AND uid = ?").bind(uid).run(); return json({ ok: true }); }
        if (path === "/api/ai") return await handleAi(req, env, "status", uid);
        if (path === "/api/ai/key") return await handleAi(req, env, "key", uid);
        if (path === "/api/ai/generate" && req.method === "POST") return await handleAi(req, env, "generate", uid);
        if (path === "/api/status") return json({ version: VERSION, records: (await env.DB.prepare("SELECT COUNT(*) AS n FROM records WHERE uid = ? AND deleted = 0").bind(uid).first()).n });
        { const r = await handleAccountApi(req, env, path, t); if (r) return r; }
      }
      return json({ error: "not_found" }, 404);
    } catch (e) {
      return json({ error: "server_error", message: String(e.message || e) }, 500);
    }
  },
};
