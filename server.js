const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const bcrypt = require("bcryptjs");
const connectSqlite3 = require("connect-sqlite3");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const session = require("express-session");
const helmet = require("helmet");
const { db, dataDirectory } = require("./db");

const app = express();
const SQLiteStore = connectSqlite3(session);
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "127.0.0.1";
const isProduction = process.env.NODE_ENV === "production";

function getSessionSecret() {
  if (process.env.SESSION_SECRET) {
    if (process.env.SESSION_SECRET.length < 32) throw new Error("SESSION_SECRET must contain at least 32 characters.");
    return process.env.SESSION_SECRET;
  }
  if (isProduction) throw new Error("Set SESSION_SECRET before running in production.");

  const secretPath = path.join(dataDirectory, "session-secret");
  try {
    return fs.readFileSync(secretPath, "utf8");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    const secret = crypto.randomBytes(48).toString("base64url");
    try {
      fs.writeFileSync(secretPath, secret, { flag: "wx", mode: 0o600 });
      return secret;
    } catch (writeError) {
      if (writeError.code !== "EEXIST") throw writeError;
      return fs.readFileSync(secretPath, "utf8");
    }
  }
}

app.disable("x-powered-by");
app.set("trust proxy", process.env.TRUST_PROXY === "1");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https://images.unsplash.com"]
    }
  },
  referrerPolicy: { policy: "no-referrer" }
}));
app.use(express.json({ limit: "16kb" }));
app.use(session({
  name: "pupc.sid",
  secret: getSessionSecret(),
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDirectory, table: "sessions" }),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: isProduction,
    maxAge: 8 * 60 * 60 * 1000
  }
}));

app.use("/api", (req, res, next) => {
  res.set("Cache-Control", "no-store");
  res.set("Pragma", "no-cache");
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const supplied = req.get("x-csrf-token");
  const expected = req.session.csrfToken;
  const suppliedBuffer = Buffer.from(supplied || "");
  const expectedBuffer = Buffer.from(expected || "");
  if (!supplied || !expected || suppliedBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(suppliedBuffer, expectedBuffer)) {
    return res.status(403).json({ error: "The request could not be verified. Reload the page and try again." });
  }
  next();
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Please wait and try again." }
});
const accountCreationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many account attempts. Please wait and try again." }
});

function requireUser(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Please sign in." });
  const user = db.prepare("SELECT id, email, role FROM users WHERE id = ?").get(req.session.userId);
  if (!user) {
    req.session.destroy(() => {});
    return res.status(401).json({ error: "Please sign in again." });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin access is required." });
  next();
}

function validText(value, maximum, required = true) {
  if (typeof value !== "string") return false;
  const text = value.trim();
  return (!required && text.length === 0) || (text.length > 0 && text.length <= maximum);
}

function normalizeEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}

function validEmail(email) {
  return email.length <= 254 && /^[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(email);
}

app.get("/", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "index.html"));
});
app.get("/dashboard.html", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "dashboard.html"));
});

app.get("/api/auth/session", (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("base64url");
  const user = req.session.userId
    ? db.prepare("SELECT id, email, role FROM users WHERE id = ?").get(req.session.userId) || null
    : null;
  res.json({ csrfToken: req.session.csrfToken, user });
});

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body.email);
    const password = req.body.password;
    const user = db.prepare("SELECT id, email, role, password_hash FROM users WHERE email = ?").get(email);
    const matches = user && user.role === "admin" && typeof password === "string" && await bcrypt.compare(password, user.password_hash);
    if (!matches) return res.status(401).json({ error: "Email or password is incorrect." });

    req.session.regenerate((error) => {
      if (error) return next(error);
      req.session.userId = user.id;
      req.session.csrfToken = crypto.randomBytes(32).toString("base64url");
      req.session.save((saveError) => {
        if (saveError) return next(saveError);
        res.json({ user: { id: user.id, email: user.email, role: user.role }, csrfToken: req.session.csrfToken });
      });
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", requireUser, (req, res, next) => {
  req.session.destroy((error) => {
    if (error) return next(error);
    res.clearCookie("pupc.sid", { httpOnly: true, sameSite: "strict", secure: isProduction });
    res.status(204).end();
  });
});

app.get("/api/records", requireUser, requireAdmin, (req, res) => {
  const records = db.prepare("SELECT * FROM records ORDER BY updated_at DESC, id DESC").all();
  res.json({ records });
});

app.post("/api/admin/accounts", accountCreationLimiter, requireUser, requireAdmin, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body.email);
    const password = req.body.password;
    if (!validEmail(email)) return res.status(400).json({ error: "Enter a valid email address." });
    if (typeof password !== "string" || password.length < 12 || password.length > 200) {
      return res.status(400).json({ error: "Use a password with at least 12 characters." });
    }
    if (db.prepare("SELECT id FROM users WHERE email = ?").get(email)) {
      return res.status(409).json({ error: "An account already exists for this email." });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const created = db.prepare("INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')").run(email, passwordHash);
    res.status(201).json({ id: Number(created.lastInsertRowid), email, role: "admin" });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/records", requireUser, requireAdmin, (req, res) => {
  const fields = ["personName", "arrestingParty", "captureDate", "custodyLocation", "referenceNumber", "verificationSource", "familyEmail", "subpoenaInfo"];
  const values = fields.map((field) => typeof req.body[field] === "string" ? req.body[field].trim() : "");
  if (!validText(values[0], 120) || !validText(values[1], 180) || !validText(values[2], 40, false) || !validText(values[3], 180) || !validText(values[4], 100, false) || !validText(values[5], 300) || !validText(values[6], 254, false) || !validText(values[7], 300, false)) {
    return res.status(400).json({ error: "Check the fields. Person, capturing officer or unit, location, and verification source are required." });
  }
  if (values[6] && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values[6])) {
    return res.status(400).json({ error: "Enter a valid family email address." });
  }

  const result = db.prepare(`
    INSERT INTO records (person_name, arresting_party, capture_date, custody_location, reference_number, verification_source, family_email, subpoena_info, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).run(...values);
  res.status(201).json({ id: Number(result.lastInsertRowid) });
});

app.put("/api/admin/records/:id", requireUser, requireAdmin, (req, res) => {
  const recordId = Number(req.params.id);
  if (!Number.isSafeInteger(recordId) || recordId < 1) return res.status(400).json({ error: "Invalid record." });
  const fields = ["personName", "arrestingParty", "captureDate", "custodyLocation", "referenceNumber", "verificationSource", "familyEmail", "subpoenaInfo"];
  const values = fields.map((field) => typeof req.body[field] === "string" ? req.body[field].trim() : "");
  if (!validText(values[0], 120) || !validText(values[1], 180) || !validText(values[2], 40, false) || !validText(values[3], 180) || !validText(values[4], 100, false) || !validText(values[5], 300) || !validText(values[6], 254, false) || !validText(values[7], 300, false)) {
    return res.status(400).json({ error: "Check the fields. Person, capturing officer or unit, location, and verification source are required." });
  }
  if (values[6] && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values[6])) {
    return res.status(400).json({ error: "Enter a valid family email address." });
  }

  const result = db.prepare(`
    UPDATE records SET person_name = ?, arresting_party = ?, capture_date = ?, custody_location = ?, reference_number = ?, verification_source = ?, family_email = ?, subpoena_info = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(...values, recordId);
  if (!result.changes) return res.status(404).json({ error: "Record not found." });
  res.status(204).end();
});

app.use((req, res) => res.status(404).json({ error: "Not found." }));
app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: "Something went wrong. Please try again." });
});

app.listen(port, host, () => {
  console.log(`PUPC Family Guide running at http://${host}:${port}`);
  console.log("Local private portal. Do not expose it to the internet without a security review and HTTPS.");
});
