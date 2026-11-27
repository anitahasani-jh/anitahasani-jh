const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD || !SESSION_SECRET) {
  console.error("Set ADMIN_PASSWORD and SESSION_SECRET environment variables before starting.");
  process.exit(1);
}

const dbPath = process.env.DB_PATH || path.join(__dirname, "panah.sqlite");
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  city TEXT NOT NULL,
  product TEXT NOT NULL,
  quantity INTEGER NOT NULL DEFAULT 1,
  size TEXT DEFAULT '',
  finish TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'جدید',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));

const orderLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const sessions = new Map();

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\\s+/i, "");
  const record = sessions.get(token);
  if (!record || record.expires < Date.now()) return res.status(401).json({ error: "ابتدا وارد پنل مدیریت شوید." });
  next();
}
function clean(v, max = 500) { return String(v ?? "").trim().slice(0, max); }

app.post("/api/orders", orderLimiter, (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 100), phone = clean(b.phone, 30), city = clean(b.city, 80);
  const product = clean(b.product, 120), quantity = Number(b.quantity);
  if (!name || !phone || !city || !product || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
    return res.status(400).json({ error: "لطفاً اطلاعات سفارش را کامل و معتبر وارد کنید." });
  }
  if (!/^[0-9۰-۹+() -]{7,30}$/.test(phone)) return res.status(400).json({ error: "شماره تماس معتبر نیست." });
  const info = db.prepare(`INSERT INTO orders (customer_name, phone, city, product, quantity, size, finish, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(name, phone, city, product, quantity, clean(b.size, 100), clean(b.finish, 100), clean(b.notes, 1000));
  res.status(201).json({ ok: true, orderId: info.lastInsertRowid, message: "درخواست شما ثبت شد. برای اعلام قیمت با شما تماس می‌گیریم." });
});

app.post("/api/admin/login", (req, res) => {
  const password = clean(req.body?.password, 200);
  const a = Buffer.from(password), b = Buffer.from(ADMIN_PASSWORD);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: "رمز عبور اشتباه است." });
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, { expires: Date.now() + 8 * 60 * 60 * 1000 });
  res.json({ token, expiresIn: 28800 });
});
app.get("/api/admin/orders", auth, (req, res) => {
  res.json(db.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 500").all());
});
app.patch("/api/admin/orders/:id", auth, (req, res) => {
  const status = clean(req.body?.status, 40);
  const allowed = ["جدید", "در حال بررسی", "در انتظار تأیید", "در حال ساخت", "ارسال شده", "تکمیل شده", "لغو شده"];
  if (!allowed.includes(status)) return res.status(400).json({ error: "وضعیت نامعتبر است." });
  const result = db.prepare("UPDATE orders SET status = ? WHERE id = ?").run(status, Number(req.params.id));
  if (!result.changes) return res.status(404).json({ error: "سفارش پیدا نشد." });
  res.json({ ok: true });
});
app.get("/api/health", (req, res) => res.json({ ok: true, store: "Panah" }));

app.listen(PORT, "0.0.0.0", () => console.log(`Panah store running on port ${PORT}; database: ${dbPath}`));
