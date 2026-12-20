const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const cors = require("cors");
const path = require("path");
const fs = require("fs");
const app = express();
const PORT = process.env.PORT || 3000;
const DEMO_MODE = String(process.env.DEMO_MODE || "false") === "true";
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
app.use(cors({ origin: false }));
app.use(helmet({ contentSecurityPolicy: false, hsts: { maxAge: 31536000, includeSubDomains: true }, referrerPolicy: { policy: "strict-origin-when-cross-origin" } }));
app.use("/api/", rateLimit({ windowMs: 60000, max: 120, standardHeaders: true }));
const RESERVED = new Set("www app api admin superadmin login signin signup auth account billing pay payments checkout support help docs blog status security abuse legal privacy terms careers press partners marketplace academy community forum mail smtp ftp dns cdn static staging dev test demo internal ops root system mshale official postmaster hostmaster webmaster ns1 ns2 mx imap pop pop3 ssh vpn proxy gateway google facebook 【entity-instagram¦canonical_name=instagram】 【entity-microsoft¦canonical_name=microsoft】 【entity-apple¦canonical_name=apple】 【entity-amazon¦canonical_name=amazon】 police 【entity-interpol¦canonical_name=interpol】 【entity-fbi¦canonical_name=fbi】 government gov ministry court bank 【entity-visa¦canonical_name=visa】 【entity-mastercard¦canonical_name=mastercard】 secure verify".split(" "));
const TAKEN = new Set(["acme","nairobinews","sentinel","kupatana","rch"]);
function validSlug(slug) {
  if (!slug || typeof slug !== "string") return false;
  const s = slug.toLowerCase().trim();
  if (s.length < 3 || s.length > 63) return false;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(s)) return false;
  if (s.slice(2,4) === "--") return false;
  return true;
}
app.get("/healthz", (req,res) => res.json({ ok: true, app: "mshale", demo: DEMO_MODE, time: new Date().toISOString() }));
app.get("/api/v1/subdomains/check", (req,res) => {
  const slug = String(req.query.slug || "").toLowerCase().trim().normalize("NFKD").replace(/[^\x00-\x7F]/g,"");
  if (!validSlug(slug)) return res.json({ slug, status: "invalid" });
  if (RESERVED.has(slug)) return res.json({ slug, status: "reserved" });
  if (TAKEN.has(slug)) return res.json({ slug, status: "taken", suggestions: [slug+"-hq", slug+"-intel", slug+"-team"] });
  return res.json({ slug, status: "available", hold_minutes: 15 });
});
const DATA_DIR = path.join(__dirname, "data");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
app.get("/api/v1/workspaces", (req,res) => {
  const f = path.join(DATA_DIR, "workspaces.json");
  res.json({ workspaces: fs.existsSync(f) ? JSON.parse(fs.readFileSync(f,"utf8")) : [] });
});
app.post("/api/v1/workspaces", (req,res) => {
  const name = req.body && req.body.name;
  const slug = req.body && req.body.slug;
  if (!name || !validSlug(slug) || RESERVED.has(slug)) return res.status(400).json({ error: "invalid_workspace" });
  const f = path.join(DATA_DIR, "workspaces.json");
  const list = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f,"utf8")) : [];
  if (list.find(w => w.slug === slug)) return res.status(409).json({ error: "slug_taken" });
  const ws = { id: Date.now().toString(36), name, slug, created_at: new Date().toISOString() };
  list.push(ws); fs.writeFileSync(f, JSON.stringify(list, null, 2));
  res.status(201).json(ws);
});
app.use(express.static(path.join(__dirname, "public"), { maxAge: "1h", index: false }));
app.get("*", (req,res) => {
  const file = path.join(__dirname, "public", "index.html");
  if (!fs.existsSync(file)) return res.status(500).send("public/index.html missing in repo");
  res.sendFile(file);
});
app.listen(PORT, "0.0.0.0", () => console.log("Mshale on " + PORT + " demo=" + DEMO_MODE));

