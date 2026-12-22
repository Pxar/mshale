const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const cors = require("cors");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const DEMO_MODE = String(process.env.DEMO_MODE || "false") === "true";
const ADMIN_TOKEN = String(process.env.ADMIN_TOKEN || "");
const VERSION = "1.1.0";

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));
app.use(cors({ origin: false }));
app.use(helmet({
  contentSecurityPolicy: false,
  hsts: { maxAge: 31536000, includeSubDomains: true },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" }
}));
app.use("/api/", rateLimit({ windowMs: 60000, max: 240, standardHeaders: true }));

const RESERVED = new Set("www app api admin superadmin login signin signup auth account billing pay payments checkout support help docs blog status security abuse legal privacy terms careers press partners marketplace academy community forum mail smtp ftp dns cdn static staging dev test demo internal ops root system mshale official postmaster hostmaster webmaster ns1 ns2 mx imap pop pop3 ssh vpn proxy gateway google facebook instagram microsoft apple amazon police interpol fbi government gov ministry court bank visa mastercard secure verify".split(" "));
const TAKEN = new Set(["acme", "nairobinews", "sentinel", "kupatana", "rch"]);

function normalizeSlug(slug) {
  return String(slug || "").toLowerCase().trim().normalize("NFKD").replace(/[^\x00-\x7F]/g, "");
}
function validSlug(slug) {
  const s = normalizeSlug(slug);
  if (s.length < 3 || s.length > 63) return false;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(s)) return false;
  if (s.slice(2, 4) === "--") return false;
  return true;
}
function clean(value, max) {
  return String(value == null ? "" : value).trim().slice(0, max || 500);
}
function makeId(prefix) {
  return prefix + "_" + Date.now().toString(36) + crypto.randomBytes(4).toString("hex");
}
function nowIso() { return new Date().toISOString(); }

const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(__dirname, "data");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function dataFile(name) { return path.join(DATA_DIR, name); }
function readJson(name, fallback) {
  const file = dataFile(name);
  if (!fs.existsSync(file)) return fallback;
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (err) { return fallback; }
}
function writeJson(name, value) {
  const file = dataFile(name);
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2));
  fs.renameSync(tmp, file);
}
function audit(action, details) {
  try {
    fs.appendFileSync(dataFile("audit.jsonl"), JSON.stringify({ at: nowIso(), action: action, details: details || {} }) + "\n");
  } catch (err) { /* audit failure must not break the request */ }
}
function requireToken(req, res, next) {
  if (!ADMIN_TOKEN) return next();
  const supplied = String(req.get("x-mshale-token") || "");
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_TOKEN);
  if (a.length === b.length && crypto.timingSafeEqual(a, b)) return next();
  return res.status(401).json({ error: "unauthorized", message: "Enter the workspace access token in Admin." });
}

function seedCases() {
  const created = nowIso();
  return [{
    id: "case_sample_county_procurement",
    title: "County procurement trail",
    summary: "Fictional training case showing how a tender, vendor, payment account, phone, and document connect into one evidence-backed graph.",
    status: "active",
    priority: "high",
    workspace_slug: "",
    created_at: created,
    updated_at: created,
    entities: [
      { id: "ent_tender", type: "document", label: "Tender KE-2026-041", risk: "medium", notes: "Road maintenance tender under review.", x: 450, y: 110 },
      { id: "ent_vendor", type: "organization", label: "Vendor Alpha Ltd", risk: "high", notes: "Winning bidder in the sample records.", x: 230, y: 250 },
      { id: "ent_officer", type: "person", label: "Procurement Officer A", risk: "high", notes: "Role label only. Replace with verified identity before operational use.", x: 670, y: 250 },
      { id: "ent_account", type: "account", label: "County Treasury Account", risk: "medium", notes: "Payment source in sample ledger.", x: 320, y: 430 },
      { id: "ent_phone", type: "phone", label: "+254 7XX XXX 418", risk: "medium", notes: "Masked sample phone number.", x: 590, y: 430 }
    ],
    relationships: [
      { id: "rel_1", from: "ent_vendor", to: "ent_tender", label: "won", confidence: 82 },
      { id: "rel_2", from: "ent_officer", to: "ent_tender", label: "approved", confidence: 76 },
      { id: "rel_3", from: "ent_account", to: "ent_vendor", label: "paid KES 18.4M", confidence: 88 },
      { id: "rel_4", from: "ent_phone", to: "ent_officer", label: "registered to", confidence: 64 },
      { id: "rel_5", from: "ent_phone", to: "ent_vendor", label: "contact on bid", confidence: 71 }
    ],
    evidence: [
      { id: "ev_1", title: "Sample tender award notice", source: "Training dataset", url: "", hash: "sha256:sample-award-notice", confidence: 82, notes: "Replace with the original source document and its real hash.", captured_at: created },
      { id: "ev_2", title: "Sample payment ledger extract", source: "Training dataset", url: "", hash: "sha256:sample-ledger", confidence: 88, notes: "Shows the payment path used in the graph.", captured_at: created }
    ],
    timeline: [
      { id: "tl_1", at: "2026-11-04", title: "Tender published", notes: "Sample event." },
      { id: "tl_2", at: "2026-11-19", title: "Award approved", notes: "Sample event." },
      { id: "tl_3", at: "2026-12-02", title: "First payment released", notes: "Sample event." }
    ],
    tasks: [
      { id: "task_1", title: "Verify vendor directors against registry record", owner: "Analyst", done: false },
      { id: "task_2", title: "Hash and archive original award notice", owner: "Analyst", done: true }
    ]
  }];
}
function loadCases() {
  const file = dataFile("cases.json");
  if (!fs.existsSync(file)) {
    const seeded = seedCases();
    writeJson("cases.json", seeded);
    return seeded;
  }
  const cases = readJson("cases.json", []);
  return Array.isArray(cases) ? cases : [];
}
function saveCases(cases) { writeJson("cases.json", cases); }
function normalizeCase(input, existing) {
  const source = input && typeof input === "object" ? input : {};
  const base = existing || {};
  const title = clean(source.title || base.title, 180);
  if (!title) return null;
  function arr(name, max) {
    const value = Array.isArray(source[name]) ? source[name] : (Array.isArray(base[name]) ? base[name] : []);
    return value.slice(0, max);
  }
  return {
    id: clean(base.id || source.id || makeId("case"), 100),
    title: title,
    summary: clean(source.summary != null ? source.summary : base.summary, 2000),
    status: ["active", "monitoring", "review", "closed"].includes(source.status) ? source.status : (base.status || "active"),
    priority: ["low", "medium", "high", "critical"].includes(source.priority) ? source.priority : (base.priority || "medium"),
    workspace_slug: normalizeSlug(source.workspace_slug != null ? source.workspace_slug : base.workspace_slug),
    created_at: base.created_at || source.created_at || nowIso(),
    updated_at: nowIso(),
    entities: arr("entities", 500),
    relationships: arr("relationships", 1000),
    evidence: arr("evidence", 500),
    timeline: arr("timeline", 500),
    tasks: arr("tasks", 500)
  };
}

app.get("/healthz", (req, res) => res.json({ ok: true, app: "mshale", version: VERSION, demo: DEMO_MODE, time: nowIso() }));
app.get("/api/v1/meta", (req, res) => res.json({
  ok: true,
  app: "mshale",
  version: VERSION,
  demo: DEMO_MODE,
  auth_required: Boolean(ADMIN_TOKEN),
  features: ["workspaces", "subdomain-check", "cases", "graph", "evidence", "timeline", "tasks", "local-extraction", "audit-log"]
}));

app.get("/api/v1/subdomains/check", (req, res) => {
  const slug = normalizeSlug(req.query.slug);
  if (!validSlug(slug)) return res.json({ slug: slug, status: "invalid" });
  if (RESERVED.has(slug)) return res.json({ slug: slug, status: "reserved" });
  const workspaces = readJson("workspaces.json", []);
  const exists = Array.isArray(workspaces) && workspaces.some((w) => normalizeSlug(w.slug) === slug);
  if (TAKEN.has(slug) || exists) return res.json({ slug: slug, status: "taken", suggestions: [slug + "-hq", slug + "-intel", slug + "-team"] });
  return res.json({ slug: slug, status: "available", hold_minutes: 15 });
});

app.get("/api/v1/workspaces", requireToken, (req, res) => {
  const workspaces = readJson("workspaces.json", []);
  res.json({ workspaces: Array.isArray(workspaces) ? workspaces : [] });
});
app.post("/api/v1/workspaces", requireToken, (req, res) => {
  const name = clean(req.body && req.body.name, 120);
  const slug = normalizeSlug(req.body && req.body.slug);
  if (!name || !validSlug(slug) || RESERVED.has(slug) || TAKEN.has(slug)) return res.status(400).json({ error: "invalid_workspace" });
  const list = readJson("workspaces.json", []);
  const workspaces = Array.isArray(list) ? list : [];
  if (workspaces.find((w) => normalizeSlug(w.slug) === slug)) return res.status(409).json({ error: "slug_taken" });
  const ws = {
    id: makeId("ws"),
    name: name,
    slug: slug,
    display_name: name,
    accent: "#7c5cff",
    plan: "trial",
    role: "org_admin",
    created_at: nowIso(),
    updated_at: nowIso()
  };
  workspaces.push(ws);
  writeJson("workspaces.json", workspaces);
  audit("workspace.create", { slug: slug });
  return res.status(201).json(ws);
});
app.patch("/api/v1/workspaces/:slug", requireToken, (req, res) => {
  const slug = normalizeSlug(req.params.slug);
  const list = readJson("workspaces.json", []);
  const workspaces = Array.isArray(list) ? list : [];
  const ws = workspaces.find((w) => normalizeSlug(w.slug) === slug);
  if (!ws) return res.status(404).json({ error: "workspace_not_found" });
  if (req.body && req.body.display_name != null) ws.display_name = clean(req.body.display_name, 120) || ws.name;
  if (req.body && /^#[0-9a-fA-F]{6}$/.test(String(req.body.accent || ""))) ws.accent = String(req.body.accent);
  if (req.body && ["trial", "starter", "pro", "enterprise"].includes(req.body.plan)) ws.plan = req.body.plan;
  ws.updated_at = nowIso();
  writeJson("workspaces.json", workspaces);
  audit("workspace.update", { slug: slug, plan: ws.plan });
  return res.json(ws);
});

app.get("/api/v1/cases", requireToken, (req, res) => res.json({ cases: loadCases() }));
app.post("/api/v1/cases", requireToken, (req, res) => {
  const item = normalizeCase(req.body, null);
  if (!item) return res.status(400).json({ error: "title_required" });
  const cases = loadCases();
  if (cases.some((c) => c.id === item.id)) item.id = makeId("case");
  cases.unshift(item);
  saveCases(cases);
  audit("case.create", { id: item.id, title: item.title });
  return res.status(201).json(item);
});
app.get("/api/v1/cases/:id", requireToken, (req, res) => {
  const item = loadCases().find((c) => c.id === req.params.id);
  if (!item) return res.status(404).json({ error: "case_not_found" });
  return res.json(item);
});
app.put("/api/v1/cases/:id", requireToken, (req, res) => {
  const cases = loadCases();
  const index = cases.findIndex((c) => c.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: "case_not_found" });
  const item = normalizeCase(req.body, cases[index]);
  if (!item) return res.status(400).json({ error: "title_required" });
  cases[index] = item;
  saveCases(cases);
  audit("case.update", { id: item.id });
  return res.json(item);
});
app.delete("/api/v1/cases/:id", requireToken, (req, res) => {
  const cases = loadCases();
  const next = cases.filter((c) => c.id !== req.params.id);
  if (next.length === cases.length) return res.status(404).json({ error: "case_not_found" });
  saveCases(next);
  audit("case.delete", { id: req.params.id });
  return res.json({ ok: true });
});

app.post("/api/v1/analyze", requireToken, (req, res) => {
  const text = clean(req.body && req.body.text, 20000);
  if (!text) return res.status(400).json({ error: "text_required" });
  function unique(values) { return Array.from(new Set(values.map((v) => clean(v, 240)).filter(Boolean))).slice(0, 60); }
  const emails = unique(text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || []);
  const urls = unique(text.match(/https?:\/\/[^\s<>"')]+/gi) || []);
  const domains = unique((text.match(/\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|co\.ke|go\.ke|ac\.ke|ke|au|gov|info|biz)\b/gi) || []).filter((d) => !emails.some((e) => e.toLowerCase().endsWith("@" + d.toLowerCase()))));
  const phones = unique(text.match(/(?:\+?\d[\d\s().-]{7,}\d)/g) || []).filter((p) => p.replace(/\D/g, "").length >= 9 && p.replace(/\D/g, "").length <= 15);
  const money = unique(text.match(/\b(?:KES|KSh|USD|AUD|\$)\s?[\d,]+(?:\.\d+)?\s?(?:M|m|million|billion|B|bn)?\b/g) || []);
  const dates = unique(text.match(/\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4})\b/gi) || []);
  const flags = [];
  if (money.length) flags.push("Money movement mentioned. Link each amount to a payer, payee, date, and source document.");
  if (phones.length && emails.length) flags.push("Phone and email identifiers appear together. Test whether they belong to the same person or organisation.");
  if (urls.length || domains.length) flags.push("Web identifiers found. Archive the source page and record its capture hash.");
  if (!dates.length) flags.push("No clear date found. Add timeline anchors before drawing sequence conclusions.");
  const entities = []
    .concat(emails.map((label) => ({ type: "email", label: label })))
    .concat(phones.map((label) => ({ type: "phone", label: label })))
    .concat(domains.map((label) => ({ type: "domain", label: label })))
    .concat(urls.map((label) => ({ type: "document", label: label })));
  audit("analyze.local", { chars: text.length, entities: entities.length });
  return res.json({ engine: "local-extraction", emails: emails, phones: phones, domains: domains, urls: urls, money: money, dates: dates, entities: entities, flags: flags });
});

app.use("/api/", (req, res) => res.status(404).json({ error: "api_not_found" }));

app.use(express.static(path.join(__dirname, "public"), {
  maxAge: "1h",
  index: false,
  setHeaders: (res, filePath) => {
    if (filePath.endsWith("index.html")) res.setHeader("Cache-Control", "no-store");
  }
}));
app.get("*", (req, res) => {
  const file = path.join(__dirname, "public", "index.html");
  if (!fs.existsSync(file)) return res.status(500).send("public/index.html missing in repo");
  res.setHeader("Cache-Control", "no-store");
  return res.sendFile(file);
});
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  return res.status(500).json({ error: "server_error" });
});

app.listen(PORT, "0.0.0.0", () => console.log("Mshale " + VERSION + " on " + PORT + " demo=" + DEMO_MODE + " auth=" + Boolean(ADMIN_TOKEN)));
