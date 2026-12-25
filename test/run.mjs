import worker from "../src/worker.js";
import { makeD1 } from "./d1shim.mjs";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

const BASE = process.env.BASE;
const mkForm = (o) => { const f = new FormData(); for (const [k, v] of Object.entries(o)) f.set(k, v); return f; };
const env = { DB: makeD1(), TZ: "Asia/Jerusalem" };
const O = BASE || "https://ticked.example.workers.dev";
const call = BASE ? (path, init = {}) => fetch(O + path, { redirect: "manual", ...init }) : (path, init = {}) => worker.fetch(new Request(O + path, init), env);
const jpost = (path, body, token) => call(path, { method: "POST", headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) }, body: JSON.stringify(body) });
let n = 0; const ok = (m) => console.log("ok", ++n, m);

// home + metadata
assert.equal((await call("/")).status, 200); ok("home page");
const meta = await (await call("/.well-known/oauth-authorization-server")).json();
assert.equal(meta.token_endpoint, O + "/token"); ok("auth server metadata");
assert.equal((await (await call("/.well-known/oauth-authorization-server/mcp")).json()).registration_endpoint, O + "/register"); ok("auth server metadata at path-suffixed address");
const prm = await (await call("/.well-known/oauth-protected-resource/mcp")).json();
assert.equal(prm.resource, O + "/mcp"); ok("protected resource metadata");

// claim: first app connection sets the password, once
assert.equal((await (await call("/api/info")).json()).claimed, false); ok("unclaimed at start");
assert.match(await (await call("/")).text(), /name="password2"/); ok("setup form shown while unclaimed");
assert.match(await (await call("/setup", { method: "POST", body: mkForm({ password: "abcdefgh1", password2: "different1" }) })).text(), /לא זהות/); ok("setup mismatch refused");
assert.equal((await jpost("/api/claim", { password: "short" })).status, 400); ok("short password refused");
assert.equal((await jpost("/api/claim", { password: "correct horse 7" })).status, 200); ok("claim sets password");
assert.equal((await jpost("/api/claim", { password: "attacker pass" })).status, 409); ok("second claim refused");
// app login
assert.equal((await jpost("/api/login", { password: "nope" })).status, 401); ok("wrong password refused");
const { token: app } = await (await jpost("/api/login", { password: "correct horse 7" })).json();
assert.ok(app); ok("app login");
assert.equal((await jpost("/api/sync", { cursor: 0 })).status, 401); ok("sync needs token");

// first sync: phone pushes lists + tasks
const today = Math.floor(Date.now() / 86400000);
let r = await (await jpost("/api/sync", { cursor: 0, changes: [
  { kind: "lists", id: 1, data: { id: 1, name: "אישי", sortOrder: 0 } },
  { kind: "lists", id: 2, data: { id: 2, name: "עבודה", sortOrder: 1 } },
  { kind: "tasks", id: 5, data: { id: 5, title: "לשלם חשבון חשמל", listId: 1, priority: 2, dueDate: today, status: 0, tags: [] } },
  { kind: "tasks", id: 6, data: { id: 6, title: "מצגת לפגישה", listId: 2, priority: 3, dueDate: today + 1, dueTime: 600, status: 0, tags: ["דחוף"] } },
  { kind: "habit_logs", id: "3:20000", data: { habitId: 3, epochDay: 20000, value: 1 } },
] }, app)).json();
assert.equal(r.changes.length, 0); assert.ok(r.cursor >= 5); const c1 = r.cursor; ok("push, nothing echoed back");

// OAuth: register, authorize, token
const reg = await (await jpost("/register", { client_name: "Claude", redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] })).json();
assert.ok(reg.client_id); ok("dynamic client registration");
assert.equal((await jpost("/register", { redirect_uris: ["javascript:alert(1)"] })).status, 400); ok("bad redirect refused");
const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");
const q = new URLSearchParams({ client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", response_type: "code", code_challenge: challenge, code_challenge_method: "S256", state: "xyz" });
const form = await call("/authorize?" + q); assert.equal(form.status, 200); assert.match(await form.text(), /לתת גישה/); ok("consent page");
const fd = (extra) => { const f = new FormData(); for (const [k, v] of q) f.set(k, v); for (const [k, v] of Object.entries(extra)) f.set(k, v); return f; };
let a = await call("/authorize", { method: "POST", body: fd({ password: "bad", decision: "allow" }) });
assert.equal(a.status, 200); assert.match(await a.text(), /לא נכונה/); ok("consent: wrong password");
a = await call("/authorize", { method: "POST", body: fd({ password: "correct horse 7", decision: "allow" }) });
assert.equal(a.status, 302); const loc = new URL(a.headers.get("Location")); assert.equal(loc.searchParams.get("state"), "xyz");
const code = loc.searchParams.get("code"); ok("consent: code issued");
const tok = (body) => call("/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body) });
assert.equal((await tok({ grant_type: "authorization_code", code, client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_verifier: "wrong" })).status, 400); ok("PKCE wrong verifier refused (and code burned)");
a = await call("/authorize", { method: "POST", body: fd({ password: "correct horse 7", decision: "allow" }) });
const code2 = new URL(a.headers.get("Location")).searchParams.get("code");
const t = await (await tok({ grant_type: "authorization_code", code: code2, client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_verifier: verifier })).json();
assert.ok(t.access_token && t.refresh_token); ok("token exchange");
assert.equal((await tok({ grant_type: "authorization_code", code: code2, client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_verifier: verifier })).status, 400); ok("code works once");
const t2 = await (await tok({ grant_type: "refresh_token", refresh_token: t.refresh_token, client_id: reg.client_id })).json();
assert.ok(t2.access_token); assert.equal((await tok({ grant_type: "refresh_token", refresh_token: t.refresh_token })).status, 400); ok("refresh rotates");

// apps that skip /register
const flow = async (client_id, redirect_uri) => {
  const v = randomBytes(32).toString("base64url"), ch = createHash("sha256").update(v).digest("base64url");
  const qq = new URLSearchParams({ client_id, redirect_uri, response_type: "code", code_challenge: ch, code_challenge_method: "S256", state: "s1" });
  const g = await call("/authorize?" + qq); const html = await g.text();
  if (!/לתת גישה/.test(html)) return { refused: true, html };
  const f = new FormData(); for (const [k, val] of qq) f.set(k, val); f.set("password", "correct horse 7"); f.set("decision", "allow");
  const r2 = await call("/authorize", { method: "POST", body: f });
  const cd = new URL(r2.headers.get("Location")).searchParams.get("code");
  return { html, tok: await (await tok({ grant_type: "authorization_code", code: cd, client_id, redirect_uri, code_verifier: v })).json() };
};
assert.match((await flow(reg.client_id, "https://evil.example/cb")).html, /לא מוכר/); ok("registered client: other redirect refused");
let adhoc = await flow("muse-app", "https://muse.example/oauth/callback");
assert.ok(adhoc.tok.access_token); assert.match(adhoc.html, /muse\.example/); ok("unknown client id without /register works, consent shows its host");
assert.match((await flow("muse-app", "https://evil.example/cb")).html, /לא מוכר/); ok("ad-hoc client: redirect pinned after first use");
assert.match((await flow("x", "javascript:alert(1)")).html, /לא מוכר/); ok("ad-hoc client: bad redirect refused");
assert.ok((await (await call("/.well-known/oauth-authorization-server")).json()).client_id_metadata_document_supported); ok("metadata says CIMD supported");
if (!BASE) {
  const DOC = "https://app.example/oauth/client.json";
  const realFetch = globalThis.fetch;
  let docBody = { client_id: DOC, client_name: "Muse", redirect_uris: ["https://app.example/cb"] };
  globalThis.fetch = async (u) => (String(u) === DOC || String(u).includes("app2.example")) ? new Response(JSON.stringify(docBody), { headers: { "Content-Type": "application/json" } }) : new Response("no", { status: 404 });
  let c = await flow(DOC, "https://app.example/cb");
  assert.ok(c.tok.access_token); assert.match(c.html, /Muse/); ok("CIMD client works");
  assert.match((await flow(DOC, "https://evil.example/cb")).html, /לא מוכר/); ok("CIMD: redirect not in document refused");
  docBody = { client_id: "https://other.example/c.json", redirect_uris: ["https://evil.example/cb"] };
  assert.match((await flow("https://app2.example/c.json", "https://evil.example/cb")).html, /לא מוכר/); ok("CIMD: client_id mismatch refused");
  assert.match((await flow("https://missing.example/c.json", "https://x.example/cb")).html, /לא מוכר/); ok("CIMD: unreachable document refused");
  globalThis.fetch = realFetch;
}

// MCP
const mcp = async (method, params, token = t2.access_token, id = 1) => (await jpost("/mcp", { jsonrpc: "2.0", id, method, params }, token)).json();
const un = await jpost("/mcp", { jsonrpc: "2.0", id: 1, method: "initialize" });
assert.equal(un.status, 401); assert.match(un.headers.get("WWW-Authenticate"), /resource_metadata=/); ok("mcp 401 with resource metadata");
assert.equal((await jpost("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" }, app)).status, 401); ok("app token is not an AI token");
const init = await mcp("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test" } });
assert.equal(init.result.protocolVersion, "2025-06-18"); ok("initialize");
assert.equal((await jpost("/mcp", { jsonrpc: "2.0", method: "notifications/initialized" }, t2.access_token)).status, 202); ok("notification 202");
assert.equal((await mcp("tools/list")).result.tools.length, 11); ok("tools/list");
const tool = async (name, args) => { const x = await mcp("tools/call", { name, arguments: args }); return x.result; };
let x = await tool("list_lists", {}); assert.deepEqual(x.structuredContent.lists.map((l) => l.name), ["כללי", "אישי", "עבודה"]); ok("list_lists");
x = await tool("list_tasks", { when: "today" }); assert.equal(x.structuredContent.count, 1); assert.equal(x.structuredContent.tasks[0].title, "לשלם חשבון חשמל"); ok("list_tasks today");
x = await tool("list_tasks", { list: "עבודה" }); assert.equal(x.structuredContent.tasks[0].due_time, "10:00"); ok("list_tasks by list");
x = await tool("search_tasks", { query: "דחוף" }); assert.equal(x.structuredContent.count, 1); ok("search by tag");
x = await tool("create_task", { title: "להתקשר לאינסטלטור", list: "אישי", priority: "high", due_date: "2026-12-27", due_time: "09:30" });
const newId = x.structuredContent.created.id; assert.ok(newId < 0); ok("create_task (negative id)");
x = await tool("create_task", { title: "x", list: "אין כזו" }); assert.equal(x.isError, true); assert.match(x.content[0].text, /No list/); ok("unknown list -> tool error");
x = await tool("update_task", { id: 6, title: "מצגת לפגישה עם דני", due_date: "" }); assert.equal(x.structuredContent.updated.due_date, null); assert.equal(x.structuredContent.updated.due_time, null); ok("update_task clears date+time");
x = await tool("complete_task", { id: 5 }); assert.equal(x.structuredContent.completed.status, "done"); ok("complete_task");
x = await tool("move_task_date", { id: newId, days: 2 }); assert.equal(x.structuredContent.moved.due_date, "2026-12-29"); ok("move_task_date days");
x = await tool("get_task", { id: 999 }); assert.equal(x.isError, true); ok("get_task missing -> error");

// phone pulls AI changes
r = await (await jpost("/api/sync", { cursor: c1, changes: [] }, app)).json();
const ids = r.changes.map((c) => c.id).sort(); assert.deepEqual(ids, [String(newId), "5", "6"].sort());
assert.equal(r.changes.find((c) => c.id === "5").data.status, 1); assert.match(JSON.stringify(r.changes.find((c) => c.id === String(newId)).data.activity), /חיבור AI/); ok("phone pulls AI changes");
const c2 = r.cursor;
// phone deletes a task, sync again: delete propagates, nothing echoed
r = await (await jpost("/api/sync", { cursor: c2, changes: [{ kind: "tasks", id: 6, deleted: true }] }, app)).json();
assert.equal(r.changes.length, 0); x = await tool("get_task", { id: 6 }); assert.equal(x.isError, true); ok("delete from phone reaches AI side");
// a fresh phone pulls everything (except tombstones as deleted)
r = await (await jpost("/api/sync", { cursor: 0 }, app)).json();
assert.equal(r.changes.filter((c) => !c.deleted).length, 5); ok("fresh pull gets all");
// 1.1.0: zombies, breakdown, archive (first steps and waiting were removed in 1.2.0)
const iso = (d) => new Date(d * 86400000).toISOString().slice(0, 10);
x = await tool("create_task", { title: "להזמין אריזות", due_date: iso(today), subtasks: ["לאסוף מידות"] });
const B = x.structuredContent.created; assert.equal(B.subtasks.length, 1); ok("create with subtasks");
assert.ok(!JSON.stringify((await mcp("tools/list")).result.tools).includes("waiting_for")); ok("tools no longer offer waiting or first step");
for (let i = 0; i < 3; i++) x = await tool("move_task_date", { id: B.id, days: 1, reason: i ? "heavy" : "someone" });
assert.equal(x.structuredContent.moved.postponed, 3); assert.equal(x.structuredContent.moved.zombie, true); ok("3 postpones make a zombie");
assert.deepEqual((await tool("list_tasks", { when: "zombie" })).structuredContent.tasks.map((t) => t.id), [B.id]); ok("list zombies");
assert.deepEqual((await tool("get_task", { id: B.id })).structuredContent.postpone_reasons, ["תלוי במישהו", "כבד מדי", "כבד מדי"]); ok("postpone reasons kept");
x = await tool("update_task", { id: B.id, title: "לשלוח וואטסאפ לספק האריזות" }); assert.equal(x.structuredContent.updated.zombie, undefined); ok("rewording clears zombie");
x = await tool("break_down_task", { id: B.id, steps: ["לפתוח את הצ'אט עם הספק", "לשאול על מחיר ל־500", "להשוות לספק השני"] });
assert.equal(x.structuredContent.updated.subtasks.length, 4); assert.equal(x.structuredContent.updated.first_step, undefined); ok("break_down_task adds subtasks");
x = await tool("archive_task", { id: B.id }); assert.equal(x.structuredContent.archived.status, "won't do"); ok("archive_task");
// Gemini key on the server
assert.equal((await (await call("/api/ai", { headers: { Authorization: "Bearer " + app } })).json()).has_key, false); ok("ai: no key yet");
assert.equal((await jpost("/api/ai/generate", { prompt: "hi" }, app)).status, 409); ok("ai: generate without key refused");
assert.equal((await jpost("/api/ai/key", { key: "x".repeat(30) })).status, 401); ok("ai: key needs app token");
if (!BASE) {
  const realFetch = globalThis.fetch; let sent = null;
  globalThis.fetch = async (u, init = {}) => {
    const k = init.headers?.["x-goog-api-key"];
    if (String(u).includes("/models?")) return new Response("{}", { status: k === "AIzaGOOD_KEY_1234567890" ? 200 : 400 });
    sent = JSON.parse(init.body); return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: '{"steps":["א","ב"]}' }] } }] }), { status: 200 });
  };
  assert.equal((await jpost("/api/ai/key", { key: "AIzaBAD_KEY_12345678901" }, app)).status, 400); ok("ai: bad key refused");
  assert.equal((await jpost("/api/ai/key", { key: "AIzaGOOD_KEY_1234567890" }, app)).status, 200); ok("ai: key saved");
  const g = await (await jpost("/api/ai/generate", { system: "s", prompt: "פרק", json: true }, app)).json();
  assert.equal(g.text, '{"steps":["א","ב"]}'); assert.equal(sent.generationConfig.responseMimeType, "application/json"); assert.equal(sent.systemInstruction.parts[0].text, "s"); ok("ai: generate through the server");
  assert.ok(!JSON.stringify(await (await call("/api/ai", { headers: { Authorization: "Bearer " + app } })).json()).includes("GOOD_KEY")); ok("ai: key never sent back");
  assert.equal((await call("/api/ai/key", { method: "DELETE", headers: { Authorization: "Bearer " + app } })).status, 200); ok("ai: key removed");
  globalThis.fetch = realFetch;
}

// ---------------- 1.2.0: accounts ----------------
const getj = async (path, token) => (await call(path, { headers: token ? { Authorization: "Bearer " + token } : {} })).json();
let info = await getj("/api/info"); assert.equal(info.accounts, true); assert.equal(info.signup, "invite"); assert.equal(info.google_client_id, null); ok("info: accounts, invite-only, no Google yet");
assert.equal((await getj("/api/me", app)).owner, true); ok("owner's old token still signs in as owner");
assert.equal((await jpost("/api/signup", { email: "dana@example.com", password: "dana pass 1" })).status, 403); ok("sign-up without invite refused");
const { code: inv } = await (await jpost("/api/admin/invite", {}, app)).json(); assert.match(inv, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/); ok("owner makes an invite code");
assert.equal((await jpost("/api/signup", { email: "bad", password: "dana pass 1", invite: inv })).status, 400); ok("bad email refused");
assert.equal((await jpost("/api/signup", { email: "dana@example.com", password: "short", invite: inv })).status, 400); ok("short password refused at sign-up");
let su = await (await jpost("/api/signup", { email: "Dana@Example.com", password: "dana pass 1", invite: inv.toLowerCase(), name: "דנה" })).json();
const dana = su.token; assert.ok(dana); assert.equal(su.user.email, "dana@example.com"); assert.equal(su.user.owner, false); ok("sign-up with invite (any case)");
const { code: inv2 } = await (await jpost("/api/admin/invite", {}, app)).json();
assert.equal((await jpost("/api/signup", { email: "eve@example.com", password: "eve pass 12", invite: inv })).status, 403); ok("invite works once");
assert.equal((await jpost("/api/signup", { email: "dana@example.com", password: "other pass 1", invite: inv2 })).status, 409); ok("same email twice refused");
assert.equal((await jpost("/api/admin/invite", {}, dana)).status, 403); ok("only the owner makes invites");
// separate data
r = await (await jpost("/api/sync", { cursor: 0 }, dana)).json(); assert.equal(r.changes.length, 0); ok("new account starts empty");
r = await (await jpost("/api/sync", { cursor: 0, changes: [{ kind: "lists", id: 1, data: { id: 1, name: "של דנה" } }, { kind: "tasks", id: 5, data: { id: 5, title: "משימה של דנה", listId: 1, status: 0, tags: [] } }] }, dana)).json();
const ownerAll = await (await jpost("/api/sync", { cursor: 0 }, app)).json();
assert.ok(!JSON.stringify(ownerAll).includes("של דנה")); assert.equal(ownerAll.changes.find((c) => c.kind === "tasks" && c.id === "5").data.title, "לשלם חשבון חשמל"); ok("same ids, separate data: owner doesn't see Dana's");
const danaAll = await (await jpost("/api/sync", { cursor: 0 }, dana)).json();
assert.equal(danaAll.changes.length, 2); assert.ok(!JSON.stringify(danaAll).includes("חשמל")); ok("Dana doesn't see the owner's");
// login by email
assert.equal((await jpost("/api/login", { email: "dana@example.com", password: "wrong pass" })).status, 401); ok("email login: wrong password");
const dana2 = (await (await jpost("/api/login", { email: "DANA@example.com ", password: "dana pass 1" })).json()).token; assert.ok(dana2); ok("email login");
assert.equal((await getj("/api/me", dana2)).email, "dana@example.com"); ok("me");
// Dana's own AI connection only sees Dana's tasks
{
  const v = randomBytes(32).toString("base64url"), ch = createHash("sha256").update(v).digest("base64url");
  const qq = new URLSearchParams({ client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", response_type: "code", code_challenge: ch, code_challenge_method: "S256", state: "d" });
  const f = new FormData(); for (const [k, val] of qq) f.set(k, val); f.set("email", "dana@example.com"); f.set("password", "nope nope"); f.set("decision", "allow");
  assert.match(await (await call("/authorize", { method: "POST", body: f })).text(), /האימייל או הסיסמה/); ok("consent by email: wrong password");
  f.set("password", "dana pass 1");
  const cd = new URL((await call("/authorize", { method: "POST", body: f })).headers.get("Location")).searchParams.get("code");
  const dt = await (await tok({ grant_type: "authorization_code", code: cd, client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_verifier: v })).json();
  const dx = (await mcp("tools/call", { name: "list_tasks", arguments: {} }, dt.access_token)).result.structuredContent;
  assert.deepEqual(dx.tasks.map((t) => t.title), ["משימה של דנה"]); ok("Dana's AI connector sees only Dana's tasks");
  const cr = (await mcp("tools/call", { name: "create_task", arguments: { title: "חדש מ־AI לדנה" } }, dt.access_token)).result.structuredContent.created;
  const ox = (await mcp("tools/call", { name: "search_tasks", arguments: { query: "AI לדנה" } })).result.structuredContent;
  assert.equal(ox.count, 0); ok("Dana's AI task stays out of the owner's");
  const dt2 = await (await tok({ grant_type: "refresh_token", refresh_token: dt.refresh_token, client_id: reg.client_id })).json();
  assert.equal((await mcp("tools/call", { name: "get_task", arguments: { id: cr.id } }, dt2.access_token)).result.isError, false); ok("refreshed token stays Dana's");
  await jpost("/api/disconnect-ai", {}, dana2);
  assert.equal((await jpost("/mcp", { jsonrpc: "2.0", id: 1, method: "ping" }, dt2.access_token)).status, 401);
  assert.equal((await jpost("/mcp", { jsonrpc: "2.0", id: 1, method: "ping" }, t2.access_token)).status, 200); ok("Dana's disconnect leaves the owner's AI connected");
}
// per-person Gemini key
if (!BASE) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (u, init = {}) => String(u).includes("/models?") ? new Response("{}", { status: 200 }) : new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: "ok" }] } }] }));
  assert.equal((await jpost("/api/ai/key", { key: "AIzaDANA_KEY_1234567890" }, dana)).status, 200);
  assert.equal((await getj("/api/ai", dana)).has_key, true); assert.equal((await getj("/api/ai", app)).has_key, false); ok("Gemini key is per person");
  assert.equal((await jpost("/api/ai/generate", { prompt: "x" }, app)).status, 409); assert.equal((await jpost("/api/ai/generate", { prompt: "x" }, dana)).status, 200); ok("owner can't use Dana's key");
  globalThis.fetch = realFetch;
}
// password change, owner email, admin
assert.equal((await jpost("/api/account/password", { old_password: "bad bad bad", password: "dana pass 2" }, dana2)).status, 401); ok("password change needs the old one");
assert.equal((await jpost("/api/account/password", { old_password: "dana pass 1", password: "dana pass 2" }, dana2)).status, 200);
assert.equal((await jpost("/api/sync", { cursor: 0 }, dana)).status, 401); assert.equal((await jpost("/api/sync", { cursor: 0 }, dana2)).status, 200); ok("password change signs out other phones");
assert.equal((await jpost("/api/account/email", { email: "dana@example.com" }, app)).status, 409); ok("owner can't take Dana's email");
assert.equal((await (await jpost("/api/account/email", { email: "meir@example.com" }, app)).json()).email, "meir@example.com");
assert.equal((await (await jpost("/api/login", { email: "meir@example.com", password: "correct horse 7" })).json()).user.owner, true); ok("owner can also sign in by email");
let ul = await getj("/api/admin/users", app); assert.equal(ul.users.length, 1); assert.equal(ul.users[0].tasks, 2); ok("owner sees who has an account and how many tasks");
assert.equal((await call("/api/admin/users", { headers: { Authorization: "Bearer " + dana2 } })).status, 403); ok("admin is owner-only");
assert.equal((await jpost("/api/admin/settings", { google_client_id: "not-a-client" }, app)).status, 400); ok("bad Google client id refused");
assert.equal((await (await jpost("/api/admin/settings", { google_client_id: "123-abc.apps.googleusercontent.com", signup: "open" }, app)).json()).signup, "open");
info = await getj("/api/info"); assert.equal(info.google_client_id, "123-abc.apps.googleusercontent.com"); ok("Google client id published in info");
const op = await (await jpost("/api/signup", { email: "gal@example.com", password: "gal pass 12" })).json(); assert.ok(op.token); ok("open sign-up needs no invite");
await jpost("/api/admin/settings", { signup: "invite" }, app);
assert.equal((await jpost("/api/login/google", { id_token: "a.b.c" })).status, 401); ok("forged Google token refused");
if (!BASE) {
  // a real RS256 check with our own key standing in for Google's
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const jwk = { ...(await crypto.subtle.exportKey("jwk", publicKey)), kid: "k1" };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (u) => String(u).includes("oauth2/v3/certs") ? new Response(JSON.stringify({ keys: [jwk] })) : new Response("no", { status: 404 });
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const sign = async (claims, kid = "k1") => { const h = b64({ alg: "RS256", kid }) + "." + b64(claims); return h + "." + Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, new TextEncoder().encode(h))).toString("base64url"); };
  const base = { iss: "https://accounts.google.com", aud: "123-abc.apps.googleusercontent.com", exp: Math.floor(Date.now() / 1000) + 600, sub: "g-777", email: "noa@example.com", email_verified: true, name: "נועה" };
  assert.equal((await jpost("/api/login/google", { id_token: await sign({ ...base, aud: "someone-else.apps.googleusercontent.com" }) })).status, 401); ok("Google token for another app refused");
  assert.equal((await jpost("/api/login/google", { id_token: await sign({ ...base, exp: 1000 }) })).status, 401); ok("expired Google token refused");
  const tampered = (await sign(base)).split("."); tampered[1] = b64({ ...base, sub: "g-1" });
  assert.equal((await jpost("/api/login/google", { id_token: tampered.join(".") })).status, 401); ok("tampered Google token refused");
  let gr = await jpost("/api/login/google", { id_token: await sign(base) }); assert.equal(gr.status, 403); assert.equal((await gr.json()).error, "needs_invite"); ok("new Google account needs an invite");
  const { code: inv3 } = await (await jpost("/api/admin/invite", {}, app)).json();
  const g1 = await (await jpost("/api/login/google", { id_token: await sign(base), invite: inv3 })).json(); assert.equal(g1.user.email, "noa@example.com"); assert.equal(g1.user.google, true); ok("Google sign-up with invite");
  const g2 = await (await jpost("/api/login/google", { id_token: await sign(base) })).json(); assert.equal(g2.user.id, g1.user.id); ok("Google sign-in again, same account");
  const gd = await (await jpost("/api/login/google", { id_token: await sign({ ...base, sub: "g-dana", email: "dana@example.com" }) })).json(); assert.equal(gd.user.email, "dana@example.com"); assert.equal(gd.user.google, true); ok("Google with a verified email links to the existing account");
  const go = await (await jpost("/api/account/google", { id_token: await sign({ ...base, sub: "g-meir", email: "meir.other@example.com" }) }, app)).json(); assert.equal(go.google, true);
  assert.equal((await (await jpost("/api/login/google", { id_token: await sign({ ...base, sub: "g-meir", email: "meir.other@example.com" }) })).json()).user.owner, true); ok("owner links Google and signs in with it");
  assert.equal((await jpost("/api/login/google", { id_token: await sign({ ...base, sub: "g-x", email: "x@example.com", email_verified: false }) })).status, 401); ok("unverified Google email refused");
  globalThis.fetch = realFetch;
}
// deleting accounts
const galTok = op.token;
assert.equal((await call("/api/account", { method: "DELETE", headers: { Authorization: "Bearer " + app } })).status, 409); ok("owner can't delete the owner account");
assert.equal((await call("/api/account", { method: "DELETE", headers: { Authorization: "Bearer " + galTok } })).status, 200);
assert.equal((await jpost("/api/sync", { cursor: 0 }, galTok)).status, 401); ok("a person deletes their own account");
const danaId = (await getj("/api/me", dana2)).id;
assert.equal((await call("/api/admin/users/" + danaId, { method: "DELETE", headers: { Authorization: "Bearer " + app } })).status, 200);
assert.equal((await jpost("/api/sync", { cursor: 0 }, dana2)).status, 401);
assert.equal((await (await jpost("/api/sync", { cursor: 0 }, app)).json()).changes.filter((c) => !c.deleted).length, ownerAll.changes.filter((c) => !c.deleted).length); ok("owner removes an account; owner's data untouched");
// disconnect AI
await jpost("/api/disconnect-ai", {}, app); assert.equal((await jpost("/mcp", { jsonrpc: "2.0", id: 1, method: "ping" }, t2.access_token)).status, 401); ok("disconnect AI revokes tokens");
// lockout
for (let i = 0; i < 12; i++) await jpost("/api/login", { password: "x" + i });
assert.equal((await jpost("/api/login", { password: "correct horse 7" })).status, 429); ok("lockout after many wrong passwords");
assert.equal((await jpost("/api/login", { email: "noa@example.com", password: "whatever 1" })).status, 401); ok("owner's lockout doesn't lock others");
if (!BASE) {
  const env2 = { DB: makeD1(), TZ: "Asia/Jerusalem" };
  const c2 = (path, init = {}) => worker.fetch(new Request(O + path, init), env2);
  assert.match(await (await c2("/setup", { method: "POST", body: mkForm({ password: "web pass 123", password2: "web pass 123" }) })).text(), /נשמרה/); ok("setup page saves password");
  assert.equal((await c2("/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ password: "web pass 123" }) })).status, 200); ok("login with web-set password");
  assert.match(await (await c2("/setup", { method: "POST", body: mkForm({ password: "other pass 1", password2: "other pass 1" }) })).text(), /כבר נקבעה/); ok("second setup refused");
}
if (!BASE) {
  const env3 = { DB: makeD1(), TZ: "Asia/Jerusalem", SETUP_CODE: "abc-123-xyz" };
  const c3 = (path, init = {}) => worker.fetch(new Request(O + path, init), env3);
  assert.match(await (await c3("/")).text(), /name="setup_code"/); ok("setup code field shown");
  assert.match(await (await c3("/setup", { method: "POST", body: mkForm({ setup_code: "wrong", password: "pass word 9", password2: "pass word 9" }) })).text(), /שגוי/); ok("wrong setup code refused");
  assert.equal((await c3("/api/claim", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ password: "pass word 9" }) })).status, 403); ok("claim without code refused");
  assert.match(await (await c3("/setup", { method: "POST", body: mkForm({ setup_code: "abc-123-xyz", password: "pass word 9", password2: "pass word 9" }) })).text(), /נשמרה/); ok("right setup code accepted");
}

if (!BASE) {
  // a 1.1.0 database: one person, no accounts. Its rows must come through under the owner, unchanged.
  const old = makeD1();
  old.raw.exec(`CREATE TABLE records (kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT, seq INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (kind, id));
    CREATE INDEX records_seq ON records (seq);
    CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE tokens (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT, expires INTEGER NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE clients (id TEXT PRIMARY KEY, name TEXT, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE codes (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE fails (at INTEGER NOT NULL);`);
  const salt = "abcd", oldTok = "old-phone-token-123";
  const pbk = (await import("node:crypto")).pbkdf2Sync("my old pass", salt, 5000, 32, "sha256").toString("hex");
  old.raw.prepare("INSERT INTO meta VALUES ('pw', ?)").run(salt + "$" + pbk);
  old.raw.prepare("INSERT INTO meta VALUES ('seq', '40')").run();
  old.raw.prepare("INSERT INTO meta VALUES ('gemini_key', 'AIzaOLD_KEY_1234567890')").run();
  old.raw.prepare("INSERT INTO tokens VALUES (?, 'app', 'app', ?, ?)").run(createHash("sha256").update(oldTok).digest("hex"), Date.now() + 1e9, Date.now());
  const rows = [];
  for (let i = 1; i <= 30; i++) rows.push(["tasks", String(i), JSON.stringify({ id: i, title: "משימה ישנה " + i, status: i % 3 === 0 ? 1 : 0, tags: [] }), i, 0]);
  rows.push(["tasks", "31", null, 31, 1], ["lists", "1", JSON.stringify({ id: 1, name: "אישי" }), 32, 0], ["habits", "2", JSON.stringify({ id: 2, name: "מים" }), 33, 0], ["habit_logs", "2:20000", JSON.stringify({ habitId: 2, epochDay: 20000, value: 3 }), 34, 0]);
  for (const r of rows) old.raw.prepare("INSERT INTO records VALUES (?, ?, ?, ?, ?)").run(...r);
  const before = old.raw.prepare("SELECT kind, id, data, seq, deleted FROM records ORDER BY kind, id").all().map((r) => ({ ...r }));
  const envM = { DB: old, TZ: "Asia/Jerusalem" };
  const cm = (path, init = {}) => worker.fetch(new Request(O + path, init), envM);
  const pm = (path, body, token) => cm(path, { method: "POST", headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) }, body: JSON.stringify(body) });
  assert.equal((await (await cm("/api/info")).json()).version, "1.2.0");
  const after = old.raw.prepare("SELECT uid, kind, id, data, seq, deleted FROM records ORDER BY kind, id").all().map((r) => ({ ...r }));
  assert.equal(after.length, before.length); assert.ok(after.every((r) => r.uid === "owner"));
  assert.deepEqual(after.map(({ uid, ...r }) => r), before); ok("migration: every row moved under the owner, byte for byte");
  const pull = await (await pm("/api/sync", { cursor: 0 }, oldTok)).json();
  assert.equal(pull.changes.filter((c) => !c.deleted).length, 33); assert.equal(pull.changes.filter((c) => c.deleted).length, 1); assert.equal(pull.cursor, 40); ok("migration: the owner's phone keeps its token and sees everything");
  assert.equal((await (await pm("/api/sync", { cursor: 34 }, oldTok)).json()).changes.length, 0); ok("migration: the phone's cursor stays valid");
  assert.equal((await pm("/api/login", { password: "my old pass" })).status, 200); ok("migration: the old password still works");
  assert.equal((await (await cm("/api/ai", { headers: { Authorization: "Bearer " + oldTok } })).json()).has_key, true); ok("migration: the owner's Gemini key stays");
  const envAgain = { DB: { ...old }, TZ: "Asia/Jerusalem" }; // a new object, so the schema check and migration run again
  assert.equal((await (await worker.fetch(new Request(O + "/api/info"), envAgain)).json()).version, "1.2.0");
  assert.equal(old.raw.prepare("SELECT COUNT(*) AS n FROM records").get().n, before.length); ok("migration: running again changes nothing");
}
console.log("ALL", n, "PASSED");
