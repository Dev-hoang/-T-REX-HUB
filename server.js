const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.env.DATA_DIR || "./data");
const API_KEY = process.env.API_KEY || "";
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";

if (!API_KEY || !ADMIN_USERNAME || !ADMIN_PASSWORD || !SESSION_SECRET) {
  console.error("Missing required environment variables: API_KEY, ADMIN_USERNAME, ADMIN_PASSWORD, SESSION_SECRET");
  process.exit(1);
}
fs.mkdirSync(DATA_DIR, { recursive: true });

const files = {
  config: path.join(DATA_DIR, "webhooks.json"),
  events: path.join(DATA_DIR, "events.json"),
  users: path.join(DATA_DIR, "sessions.json")
};
function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return fallback; }
}
function writeJson(file, value) {
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2));
  fs.renameSync(tmp, file);
}
if (!fs.existsSync(files.config)) writeJson(files.config, { bosses: {}, islands: {} });
if (!fs.existsSync(files.events)) writeJson(files.events, []);

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "32kb" }));
app.use(express.static(path.join(__dirname, "public")));

const apiLimiter = rateLimit({ windowMs: 60_000, limit: 90, standardHeaders: "draft-7", legacyHeaders: false });
const loginLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 8, standardHeaders: "draft-7", legacyHeaders: false });

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function requireApiKey(req, res, next) {
  if (!safeEqual(req.get("x-api-key"), API_KEY)) return res.status(401).json({ error: "Invalid API key" });
  next();
}
function parseCookies(req) {
  return Object.fromEntries((req.headers.cookie || "").split(";").map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf("="); return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
  }));
}
function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("hex");
}
function requireAdmin(req, res, next) {
  const token = parseCookies(req).trex_session || "";
  const [id, sig] = token.split(".");
  if (!id || !sig || !safeEqual(sig, sign(id))) return res.status(401).json({ error: "Please log in" });
  const sessions = readJson(files.users, {});
  const session = sessions[id];
  if (!session || session.expires < Date.now()) {
    delete sessions[id]; writeJson(files.users, sessions);
    return res.status(401).json({ error: "Session expired" });
  }
  next();
}
function cleanName(value) {
  return String(value || "").trim().replace(/[^\w .'-]/g, "").slice(0, 60);
}
function validWebhook(value) {
  try {
    const u = new URL(value);
    return u.protocol === "https:" && u.hostname === "discord.com" &&
      /^\/api\/webhooks\/\d+\/[\w.-]+/.test(u.pathname);
  } catch { return false; }
}
function recordEvent(data) {
  const events = readJson(files.events, []);
  events.unshift({ id: crypto.randomUUID(), receivedAt: new Date().toISOString(), ...data });
  writeJson(files.events, events.slice(0, 500));
}
async function sendDiscord(webhook, event) {
  const response = await fetch(webhook, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      embeds: [{
        title: `${event.type === "boss" ? "Boss" : "Island"} detected: ${event.name}`,
        color: event.type === "boss" ? 15158332 : 3447003,
        fields: [
          { name: "Server Job ID", value: String(event.jobId || "N/A").slice(0, 200), inline: false },
          { name: "Place ID", value: String(event.placeId || "N/A").slice(0, 50), inline: true },
          { name: "Details", value: String(event.details || "No additional details").slice(0, 900), inline: false }
        ],
        timestamp: new Date().toISOString(),
        footer: { text: "T-REX HUB" }
      }]
    })
  });
  if (!response.ok) throw new Error(`Discord returned HTTP ${response.status}`);
}

app.get("/health", (_req, res) => res.json({ ok: true, name: "T-REX HUB", version: "1.0.0" }));

app.post("/api/v1/events", apiLimiter, requireApiKey, async (req, res) => {
  const type = req.body?.type === "boss" ? "boss" : req.body?.type === "island" ? "island" : null;
  const name = cleanName(req.body?.name);
  if (!type || !name) return res.status(400).json({ error: "type must be boss or island, and name is required" });
  const event = {
    type, name,
    jobId: String(req.body?.jobId || "").slice(0, 200),
    placeId: String(req.body?.placeId || "").slice(0, 50),
    details: String(req.body?.details || "").slice(0, 900)
  };
  recordEvent(event);
  const config = readJson(files.config, { bosses: {}, islands: {} });
  const webhook = config[type === "boss" ? "bosses" : "islands"][name];
  let discord = "not_configured";
  if (webhook && validWebhook(webhook)) {
    try { await sendDiscord(webhook, event); discord = "sent"; }
    catch (err) { discord = "failed"; console.error("Discord delivery failed:", err.message); }
  }
  res.status(202).json({ ok: true, saved: true, discord });
});

app.post("/api/admin/login", loginLimiter, async (req, res) => {
  const usernameOk = safeEqual(req.body?.username, ADMIN_USERNAME);
  // Supports a bcrypt hash in ADMIN_PASSWORD_HASH, or a strong plaintext env value for initial setup.
  const hash = process.env.ADMIN_PASSWORD_HASH;
  const passwordOk = hash
    ? await bcrypt.compare(String(req.body?.password || ""), hash)
    : safeEqual(req.body?.password, ADMIN_PASSWORD);
  if (!usernameOk || !passwordOk) return res.status(401).json({ error: "Invalid username or password" });
  const id = crypto.randomBytes(32).toString("hex");
  const sessions = readJson(files.users, {});
  sessions[id] = { expires: Date.now() + 8 * 60 * 60 * 1000 };
  writeJson(files.users, sessions);
  res.setHeader("Set-Cookie", `trex_session=${encodeURIComponent(id + "." + sign(id))}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`);
  res.json({ ok: true });
});
app.post("/api/admin/logout", requireAdmin, (req, res) => {
  const token = parseCookies(req).trex_session || "";
  const id = token.split(".")[0];
  const sessions = readJson(files.users, {});
  delete sessions[id]; writeJson(files.users, sessions);
  res.setHeader("Set-Cookie", "trex_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
  res.json({ ok: true });
});
app.get("/api/admin/config", requireAdmin, (_req, res) => {
  const config = readJson(files.config, { bosses: {}, islands: {} });
  // Never return webhook URLs to the browser after saving; return names and configured status only.
  const safe = {};
  for (const type of ["bosses", "islands"]) safe[type] = Object.keys(config[type] || {}).map(name => ({ name, configured: true }));
  res.json(safe);
});
app.put("/api/admin/webhooks", requireAdmin, (req, res) => {
  const type = req.body?.type;
  const name = cleanName(req.body?.name);
  const url = String(req.body?.url || "").trim();
  if (!["boss", "island"].includes(type) || !name) return res.status(400).json({ error: "Invalid type or name" });
  if (url && !validWebhook(url)) return res.status(400).json({ error: "Enter a valid Discord webhook URL" });
  const config = readJson(files.config, { bosses: {}, islands: {} });
  const group = type === "boss" ? "bosses" : "islands";
  if (url) config[group][name] = url; else delete config[group][name];
  writeJson(files.config, config);
  res.json({ ok: true });
});
app.get("/api/admin/events", requireAdmin, (_req, res) => {
  const events = readJson(files.events, []);
  res.json(events.slice(0, 200));
});

app.get("/admin", (_req, res) => res.sendFile(path.join(__dirname, "public", "admin.html")));
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});
app.listen(PORT, () => console.log(`T-REX HUB listening on ${PORT}`));
