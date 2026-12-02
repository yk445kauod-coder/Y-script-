// NAMES cloud control plane (Workers KV edition).
// Policy, node snapshot, commands and audit live in KV. User traffic never
// leaves the local gateway; this Worker only exchanges policy and metadata.
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,PUT,OPTIONS",
  "access-control-allow-headers": "authorization,content-type,x-names-token,x-node-token",
  "access-control-max-age": "86400",
};
const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...CORS };
const json = (v, status = 200) => new Response(JSON.stringify(v), { status, headers: JSON_HEADERS });
const fail = (msg, status = 400) => json({ error: msg }, status);
const now = () => new Date().toISOString();

function bearer(req) {
  const h = req.headers.get("authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7) : "";
}
function isAdmin(req, env) {
  const got = bearer(req) || req.headers.get("x-names-token") || "";
  return !!env.ADMIN_TOKEN && got === env.ADMIN_TOKEN;
}
function isNode(req, env) {
  const got = req.headers.get("x-node-token") || "";
  return !!env.NODE_TOKEN && got === env.NODE_TOKEN;
}
const requireAdmin = (req, env) => isAdmin(req, env) ? null : fail("unauthorized", 401);
const requireNode = (req, env) => isNode(req, env) ? null : fail("unauthorized", 401);

async function readJSON(req, max = 2 << 20) {
  const text = await req.text();
  if (text.length > max) throw new Error("body too large");
  return JSON.parse(text);
}

function defaultPolicy() {
  return {
    version: "cloud-1",
    tenant: { id: "school-1", name: "مدرسة", kind: "school" },
    settings: {
      timezone: "Africa/Cairo", reset_at: "00:00", default_action: "allow", fail_mode: "open",
      retention_days: 30,
      quota: { daily_down_bytes: 1073741824, daily_up_bytes: 268435456, throttle_at_pct: 80, block_at_pct: 100, throttle_rate_kbps: 512 },
      dns: { upstreams: ["1.1.1.1", "8.8.8.8"], block_response: "nxdomain", strip_ech: true, block_dot: true },
      datapath: { mode: "nftables", lan_interface: "eth0", wan_interface: "eth0", block_quic: true, block_dot: true, force_dns: true },
      api: { listen: "127.0.0.1:8080", token: "" },
      dhcp: { enabled: true, interface: "eth0", range_start: "192.168.50.100", range_end: "192.168.50.200", subnet_mask: "255.255.255.0", gateway: "192.168.50.1", dns_server: "192.168.50.1", lease_hours: 12 },
      zte: { enabled: false, base_url: "http://192.168.1.1", username: "admin", auto_restore_dhcp: false }
    },
    groups: [], devices: [], rules: []
  };
}

async function getPolicy(env) {
  const p = await env.NAMES_KV.get("policy", "json");
  return p || null;
}
async function savePolicy(env, p) {
  p.version = "cloud-" + Date.now() + "-" + Math.random().toString(36).slice(2, 6);
  await env.NAMES_KV.put("policy", JSON.stringify(p));
  return p.version;
}
async function audit(env, kind, detail, actor = "admin") {
  const list = (await env.NAMES_KV.get("audit", "json")) || [];
  list.unshift({ ts: now(), actor, kind, detail });
  await env.NAMES_KV.put("audit", JSON.stringify(list.slice(0, 200)));
}
function validatePolicy(p) {
  if (!p || typeof p !== "object") throw new Error("policy must be an object");
  if (!p.tenant || !p.tenant.id) throw new Error("tenant.id is required");
  if (!p.settings || !p.settings.timezone) throw new Error("settings.timezone is required");
  for (const k of ["groups", "devices", "rules"]) if (p[k] && !Array.isArray(p[k])) throw new Error(k + " must be an array");
  if (p.settings.quota) {
    const q = p.settings.quota;
    if (q.throttle_at_pct <= 0 || q.throttle_at_pct >= 100) throw new Error("throttle_at_pct must be 1..99");
    if (q.block_at_pct < q.throttle_at_pct || q.block_at_pct > 100) throw new Error("block_at_pct must be >= throttle_at_pct");
  }
}
async function latestNode(env) { return await env.NAMES_KV.get("node:node-1", "json"); }
async function enqueue(env, kind, payload) {
  const list = (await env.NAMES_KV.get("commands", "json")) || [];
  list.push({ id: Date.now() * 1000 + Math.floor(Math.random() * 1000), kind, payload: payload || {}, created_at: now() });
  await env.NAMES_KV.put("commands", JSON.stringify(list.slice(-100)));
}
function todayIn(tz) {
  try { return new Intl.DateTimeFormat("en-CA", { timeZone: tz || "UTC" }).format(new Date()); }
  catch { return new Date().toISOString().slice(0, 10); }
}
function statusFrom(policy, node) {
  const snap = node?.status || {};
  const devices = Array.isArray(snap.devices) ? snap.devices : [];
  const fresh = node ? Date.now() - Date.parse(node.last_seen) < 180000 : false;
  return {
    version: "cloud", uptime_seconds: snap.uptime_seconds || 0, mode: snap.mode ? "cloud · " + snap.mode : "cloud",
    fail_mode: policy?.settings?.fail_mode || "open",
    network_blocked: !!snap.network_blocked,
    devices: devices.length,
    blocked: devices.filter(d => d.blocked).length,
    throttled: devices.filter(d => d.stage === "throttle").length,
    datapath_ok: fresh && snap.datapath_ok !== false,
    datapath_error: !fresh ? "node not reporting" : (snap.datapath_error || ""),
    today: todayIn(policy?.settings?.timezone),
    policy_version: policy?.version || "",
    node_last_seen: node?.last_seen || null
  };
}
function extractJSON(s) {
  s = String(s || "").trim();
  const i = s.indexOf("{"), j = s.lastIndexOf("}");
  return i >= 0 && j > i ? s.slice(i, j + 1) : s;
}
async function aiComplete(env, prompt) {
  const errors = [];
  if (env.AI) {
    try {
      const r = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
        messages: [{ role: "system", content: "Return only the requested JSON. No markdown." }, { role: "user", content: prompt }],
        max_tokens: 1024, temperature: 0.1
      });
      const t = r?.response || r?.result?.response;
      if (t) return t;
      errors.push("workers-ai empty");
    } catch (e) { errors.push("workers-ai " + e.message); }
  }
  if (env.GEMINI_API_KEY) {
    try {
      const r = await fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent", {
        method: "POST", headers: { "content-type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
        body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }], generationConfig: { temperature: 0.1, responseMimeType: "application/json" } })
      });
      if (r.ok) {
        const d = await r.json();
        const t = d?.candidates?.[0]?.content?.parts?.[0]?.text;
        if (t) return t;
      } else { errors.push("gemini " + r.status + " " + (await r.text()).slice(0, 160)); }
    } catch (e) { errors.push("gemini " + e.message); }
  }
  for (const p of [
    { url: "https://openrouter.ai/api/v1/chat/completions", key: env.OPENROUTER_API_KEY, model: "google/gemini-3.5-flash-lite" },
    { url: "https://openrouter.ai/api/v1/chat/completions", key: env.OPENROUTER_API_KEY, model: "google/gemma-4-31b-it:free" },
    { url: "https://openrouter.ai/api/v1/chat/completions", key: env.OPENROUTER_API_KEY, model: "nvidia/nemotron-3.5-lightning:free" },
    { url: "https://text.pollinations.ai/openai", key: env.POLLINATIONS_API_KEY, model: "openai-fast" }
  ]) {
    if (!p.key) continue;
    try {
      const r = await fetch(p.url, {
        method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + p.key },
        body: JSON.stringify({ model: p.model, temperature: 0.1, max_tokens: 1024, messages: [{ role: "user", content: prompt }] })
      });
      if (!r.ok) { errors.push(p.model + " " + r.status + " " + (await r.text()).slice(0, 160)); continue; }
      const d = await r.json();
      const t = d?.choices?.[0]?.message?.content;
      if (t) return t;
      errors.push(p.model + " empty content");
    } catch (e) { errors.push(p.model + " " + e.message); }
  }
  throw new Error("no AI provider answered: " + errors.join(" | "));
}

async function handleAPI(req, env, url) {
  const path = url.pathname, method = req.method;

  if (path === "/api/node/policy" && method === "GET") {
    const bad = requireNode(req, env); if (bad) return bad;
    let p = await getPolicy(env);
    if (!p) { p = defaultPolicy(); await savePolicy(env, p); }
    return json({ version: p.version, policy: p });
  }
  if (path === "/api/node/status" && method === "POST") {
    const bad = requireNode(req, env); if (bad) return bad;
    const s = await readJSON(req);
    await env.NAMES_KV.put("node:node-1", JSON.stringify({ last_seen: now(), status: s, policy_version: s.policy_version || "" }));
    return json({ ok: true });
  }
  if (path === "/api/node/commands" && method === "GET") {
    const bad = requireNode(req, env); if (bad) return bad;
    const list = (await env.NAMES_KV.get("commands", "json")) || [];
    const cmds = list.slice(0, 50);
    return json({ commands: cmds.map(c => ({ id: c.id, kind: c.kind, payload: c.payload })) });
  }
  if (path === "/api/node/commands/ack" && method === "POST") {
    const bad = requireNode(req, env); if (bad) return bad;
    const b = await readJSON(req);
    const ids = new Set((b.ids || []).map(String));
    const list = (await env.NAMES_KV.get("commands", "json")) || [];
    await env.NAMES_KV.put("commands", JSON.stringify(list.filter(c => !ids.has(String(c.id)))));
    return json({ ok: true });
  }

  const bad = requireAdmin(req, env); if (bad) return bad;
  let p = await getPolicy(env);
  if (!p) { p = defaultPolicy(); await savePolicy(env, p); }
  const node = await latestNode(env);

  if (path === "/api/status" && method === "GET") return json(statusFrom(p, node));
  if (path === "/api/policy" && method === "GET") return json(p);
  if (path === "/api/policy/validate" && method === "POST") {
    try { validatePolicy(await readJSON(req)); return json({ ok: true }); } catch (e) { return fail(e.message); }
  }
  if (path === "/api/policy" && method === "PUT") {
    try {
      const next = await readJSON(req);
      validatePolicy(next);
      const version = await savePolicy(env, next);
      await audit(env, "policy:save", version);
      return json({ ok: true, version });
    } catch (e) { return fail(e.message); }
  }
  if (path === "/api/devices" && method === "GET") return json(node?.status?.devices || []);
  if (path.match(/^\/api\/devices\/[^/]+$/) && method === "POST") {
    const id = decodeURIComponent(path.split("/")[3]);
    const b = await readJSON(req);
    const payload = { id };
    for (const k of ["name", "group", "user", "ip"]) {
      if (typeof b[k] === "string") payload[k] = b[k];
    }
    if (typeof b.static === "boolean") payload.static = b.static;
    await enqueue(env, "device_update", payload);
    await audit(env, "device:update", id);
    return json({ ok: true, queued: true });
  }
  if (path.match(/^\/api\/devices\/.+\/block$/) && method === "POST") {
    const id = decodeURIComponent(path.split("/")[3]);
    const b = await readJSON(req);
    await enqueue(env, "device_block", { id, blocked: !!b.blocked });
    await audit(env, b.blocked ? "device:block" : "device:unblock", id);
    return json({ ok: true, queued: true });
  }
  if (path === "/api/network/block" && method === "POST") {
    const b = await readJSON(req);
    await enqueue(env, "network_block", { blocked: !!b.blocked });
    await audit(env, b.blocked ? "network:block" : "network:unblock", "queued");
    return json({ ok: true, queued: true });
  }
  if (path === "/api/emergency" && method === "POST") {
    await enqueue(env, "emergency", {});
    await audit(env, "emergency", "queued");
    return json({ ok: true, queued: true });
  }
  if (path === "/api/reports" && method === "GET") {
    const r = node?.status?.reports;
    if (r) return json(r);
    return json({ days: 0, from: "", to: "", total_down: 0, total_up: 0, rows: [] });
  }
  if (path === "/api/events" && method === "GET") return json((await env.NAMES_KV.get("audit", "json")) || []);
  if (path === "/api/blocklist" && method === "GET") {
    const lists = p.lists || {};
    return json({ block: lists.block || [], allow: lists.allow || [] });
  }
  if (path === "/api/blocklist" && method === "POST") {
    const b = await readJSON(req);
    const kind = b.kind === "allow" ? "allow" : "block";
    const domain = String(b.domain || "").trim().toLowerCase();
    if (!domain) return fail("domain is required");
    p.lists = p.lists || {};
    p.lists[kind] = p.lists[kind] || [];
    if (b.remove) p.lists[kind] = p.lists[kind].filter(d => d !== domain);
    else if (!p.lists[kind].includes(domain)) p.lists[kind].push(domain);
    const ruleID = "list-" + kind;
    p.rules = p.rules || [];
    if (!p.rules.find(r => r.id === ruleID)) {
      p.rules.push({ id: ruleID, priority: kind === "block" ? 300 : 120, action: kind, match: { categories: [kind] } });
    }
    await savePolicy(env, p);
    await audit(env, "blocklist:" + (b.remove ? "remove" : "add"), kind + ":" + domain);
    return json({ ok: true });
  }
  if (path === "/api/ai/providers" && method === "GET") {
    const providers = [];
    if (env.AI) providers.push("workers-ai");
    if (env.GEMINI_API_KEY) providers.push("gemini");
    if (env.OPENROUTER_API_KEY) providers.push("openrouter");
    if (env.POLLINATIONS_API_KEY) providers.push("pollinations");
    return json({ providers });
  }
  if (path === "/api/ai/policy" && method === "POST") {
    const b = await readJSON(req);
    const prompt = `You compile network access policy for NAMES. Return ONLY JSON: {"rules":[{"id":"ai-1","priority":200,"action":"block|allow|throttle|verify","match":{"groups":["..."],"domains":["example.com"],"categories":["..."],"ports":[443]},"schedule":{"days":[0,1,2,3,4,5,6],"from":"22:00","to":"06:00"}}],"explanation":"short Arabic explanation"}. Domains lowercase, no scheme. Priority 100..900. If unclear, empty rules and explain. Instruction: ${b.instruction || ""}`;
    try {
      const raw = await aiComplete(env, prompt);
      const out = JSON.parse(extractJSON(raw));
      if (!Array.isArray(out.rules)) out.rules = [];
      for (const [i, r] of out.rules.entries()) {
        if (!r.id) r.id = "ai-" + (i + 1);
        if (!r.priority) r.priority = 200;
        if (!["allow", "block", "throttle", "verify"].includes(r.action)) throw new Error("invalid action " + r.action);
      }
      return json(out);
    } catch (e) { return fail(e.message, 502); }
  }
  if (path === "/api/ai/classify" && method === "POST") {
    const b = await readJSON(req);
    const prompt = `Classify this domain for a school/enterprise filter. Return ONLY JSON: {"category":"education|games|social|video|news|shopping|adult|malware|business|other","confidence":0.0,"reason":"short Arabic reason"}. Domain: ${b.domain || ""}`;
    try { return json(JSON.parse(extractJSON(await aiComplete(env, prompt)))); } catch (e) { return fail(e.message, 502); }
  }
  if (path === "/api/zte" && method === "GET") return json({ error: "ZTE adapter runs on the local node; edit settings.zte in the policy and use the local console to test it." });
  if (path === "/api/zte/test" && method === "POST") return fail("ZTE probe must run on the local node", 501);
  if (path === "/api/zte/dhcp" && method === "POST") {
    const b = await readJSON(req);
    await enqueue(env, "zte_dhcp", { enabled: !!b.enabled });
    return json({ ok: true, queued: true });
  }
  return fail("not found", 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (url.pathname.startsWith("/api/")) {
      try { return await handleAPI(req, env, url); }
      catch (e) { return fail(e.message || "server error", 500); }
    }
    return json({
      service: "names-cloud",
      role: "control-plane API only; the admin UI is deployed separately on Cloudflare Pages",
      health: "/api/status",
    });
  }
};
